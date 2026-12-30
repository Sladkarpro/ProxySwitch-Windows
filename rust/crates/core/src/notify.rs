//! When a hidden window tells the user about the tunnel: lost, restored or never confirmed.
//! Short breaks stay silent, and what the user turned off is not reported.

use crate::Millis;
use crate::ipc::{Desired, Protection, Tunnel};
use crate::view::{Link, Phase, View};

/// A confirmed tunnel that recovers sooner is not worth a notification.
pub const LOST_AFTER_MS: Millis = 15_000;
/// The first confirmation takes longer: the engine starts and the first probe runs.
pub const UNCONFIRMED_AFTER_MS: Millis = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeKind {
    Trouble,
    Restored,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub kind: NoticeKind,
    pub title: String,
    pub text: String,
}

/// Follows the view; the window feeds it every new state and asks when to look again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Notifier {
    confirmed: bool,
    trouble_since: Option<Millis>,
    reported: bool,
}

impl Notifier {
    pub fn observe(
        &mut self,
        link: Link,
        view: &View,
        now: Millis,
        can_notify: bool,
    ) -> Option<Notice> {
        match view.phase {
            Phase::Off => {
                *self = Self::default();
                None
            }
            Phase::On | Phase::Payment => {
                let was_reported = self.reported;
                *self = Self {
                    confirmed: true,
                    ..Self::default()
                };
                // Without addresses: a notification may show on a lock screen or a shared one.
                (was_reported && can_notify).then(|| Notice {
                    kind: NoticeKind::Restored,
                    title: "Соединение восстановлено".into(),
                    text: "Трафик снова идёт через выбранный сервер.".into(),
                })
            }
            // The user's own action or a start of the service: count the break anew after it.
            Phase::Busy => {
                self.trouble_since = None;
                None
            }
            // Windows itself reports a missing network.
            Phase::Attention if waits_for_network(link) => {
                self.trouble_since = None;
                None
            }
            Phase::Attention => {
                // A clock moved back must not postpone the notice.
                let since = self.trouble_since.map_or(now, |since| since.min(now));
                self.trouble_since = Some(since);
                if !can_notify || self.reported || now - since < self.grace() {
                    return None;
                }
                self.reported = true;
                Some(trouble(link, view))
            }
        }
    }

    /// Time until a break turns into a notice, `None` while nothing is wrong.
    pub fn due_in(&self, now: Millis) -> Option<Millis> {
        let since = self.trouble_since.filter(|_| !self.reported)?;
        Some((since + self.grace()).saturating_sub(now))
    }

    /// Sleep breaks the tunnel and lasts longer than any grace period.
    pub fn resumed(&mut self) {
        self.trouble_since = None;
    }

    fn grace(&self) -> Millis {
        if self.confirmed {
            LOST_AFTER_MS
        } else {
            UNCONFIRMED_AFTER_MS
        }
    }
}

fn waits_for_network(link: Link) -> bool {
    matches!(link, Link::Up(s) if session(s.desired) && matches!(s.tunnel, Tunnel::Waiting { .. }))
}

fn session(desired: Desired) -> bool {
    matches!(desired, Desired::Normal | Desired::Payment)
}

fn trouble(link: Link, view: &View) -> Notice {
    let (title, text) = match link {
        Link::Up(s) if session(s.desired) => {
            let blocked = if s.protection == Protection::Active {
                "Прямой трафик заблокирован. "
            } else {
                ""
            };
            let reason = s
                .last_error
                .as_deref()
                .unwrap_or("ProxySwitch восстанавливает соединение.");
            ("Туннель не отвечает".into(), format!("{blocked}{reason}"))
        }
        Link::Up(_) => (view.title.clone(), view.detail.clone()),
        Link::Lost | Link::Checking => (
            "Служба ProxySwitch не отвечает".into(),
            "Откройте окно ProxySwitch, чтобы восстановить сеть.".into(),
        ),
    };
    Notice {
        kind: NoticeKind::Trouble,
        title,
        text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{Action, Snapshot};
    use crate::view::{UiLocal, render, tests::snap};

    const START: Millis = 1_795_176_000_000;

    struct Clock {
        notifier: Notifier,
        now: Millis,
        can_notify: bool,
    }

    impl Clock {
        fn new() -> Self {
            Self {
                notifier: Notifier::default(),
                now: START,
                can_notify: true,
            }
        }

        fn see(&mut self, after_ms: Millis, link: Link) -> Option<Notice> {
            self.now += after_ms;
            let local = UiLocal {
                operation: None,
                link_changed: None,
                now: self.now,
                offset_minutes: 180,
            };
            self.notifier
                .observe(link, &render(link, &local), self.now, self.can_notify)
        }

        fn verified(&mut self, after_ms: Millis) -> Option<Notice> {
            let mut s = normal(Tunnel::Down);
            s.tunnel = Tunnel::Verified {
                at: self.now + after_ms,
                latency_ms: 40,
            };
            self.see(after_ms, Link::Up(&s))
        }
    }

    fn normal(tunnel: Tunnel) -> Snapshot {
        snap(Desired::Normal, Protection::Active, tunnel)
    }

    fn retrying() -> Snapshot {
        normal(Tunnel::Retrying { since: START })
    }

    #[test]
    fn suppressed_breaks_only_report_if_they_are_still_ongoing() {
        let mut clock = Clock::new();
        clock.verified(0);
        clock.can_notify = false;
        clock.see(0, Link::Up(&retrying()));
        assert_eq!(clock.see(LOST_AFTER_MS, Link::Up(&retrying())), None);
        clock.can_notify = true;
        assert_eq!(clock.verified(1), None);

        clock.can_notify = false;
        clock.see(0, Link::Up(&retrying()));
        assert_eq!(clock.see(LOST_AFTER_MS, Link::Up(&retrying())), None);
        clock.can_notify = true;
        let notice = clock.see(1, Link::Up(&retrying())).unwrap();
        assert_eq!(notice.kind, NoticeKind::Trouble);
        assert_eq!(clock.notifier.due_in(clock.now), None);
        assert_eq!(clock.verified(1).unwrap().kind, NoticeKind::Restored);
    }

    #[test]
    fn a_lost_tunnel_is_reported_once_and_then_its_return() {
        let mut clock = Clock::new();
        assert_eq!(clock.verified(0), None);
        assert_eq!(clock.notifier.due_in(clock.now), None);
        assert_eq!(clock.see(1_000, Link::Up(&retrying())), None);
        assert_eq!(clock.notifier.due_in(clock.now), Some(LOST_AFTER_MS));
        assert_eq!(clock.see(LOST_AFTER_MS - 1, Link::Up(&retrying())), None);
        assert_eq!(clock.notifier.due_in(clock.now), Some(1));

        let lost = clock.see(1, Link::Up(&retrying())).unwrap();
        assert_eq!(lost.kind, NoticeKind::Trouble);
        assert_eq!(lost.title, "Туннель не отвечает");
        assert_eq!(
            lost.text,
            "Прямой трафик заблокирован. ProxySwitch восстанавливает соединение."
        );
        assert_eq!(clock.see(600_000, Link::Up(&retrying())), None);
        assert_eq!(clock.notifier.due_in(clock.now), None);

        let back = clock.verified(1_000).unwrap();
        assert_eq!(back.kind, NoticeKind::Restored);
        assert_eq!(back.title, "Соединение восстановлено");
        assert_eq!(clock.verified(15_000), None);
    }

    #[test]
    fn short_breaks_and_the_users_own_actions_stay_silent() {
        let mut clock = Clock::new();
        clock.verified(0);
        assert_eq!(clock.see(1_000, Link::Up(&retrying())), None);
        assert_eq!(clock.verified(LOST_AFTER_MS - 2_000), None);

        // A reconnect the user asked for restarts the count.
        assert_eq!(clock.see(1_000, Link::Up(&retrying())), None);
        let mut busy = retrying();
        busy.busy = Some(Action::Reconnect);
        assert_eq!(clock.see(LOST_AFTER_MS, Link::Up(&busy)), None);
        assert_eq!(clock.notifier.due_in(clock.now), None);
        assert_eq!(clock.see(1_000, Link::Up(&retrying())), None);

        // Turned off after a report: no "restored" for the next connection.
        assert!(clock.see(LOST_AFTER_MS, Link::Up(&retrying())).is_some());
        let off = snap(Desired::Off, Protection::Absent, Tunnel::Down);
        assert_eq!(clock.see(1_000, Link::Up(&off)), None);
        assert_eq!(clock.verified(1_000), None);
    }

    #[test]
    fn the_first_connection_gets_more_time() {
        let mut clock = Clock::new();
        assert_eq!(clock.see(0, Link::Up(&retrying())), None);
        assert_eq!(clock.see(LOST_AFTER_MS, Link::Up(&retrying())), None);
        assert!(
            clock
                .see(UNCONFIRMED_AFTER_MS - LOST_AFTER_MS, Link::Up(&retrying()))
                .is_some()
        );
    }

    #[test]
    fn no_network_and_sleep_do_not_count_as_a_break() {
        let mut clock = Clock::new();
        clock.verified(0);
        let waiting = normal(Tunnel::Waiting { since: START });
        assert_eq!(clock.see(1_000, Link::Up(&waiting)), None);
        assert_eq!(clock.see(3_600_000, Link::Up(&waiting)), None);
        assert_eq!(clock.notifier.due_in(clock.now), None);

        clock.verified(1_000);
        assert_eq!(clock.see(1_000, Link::Up(&retrying())), None);
        clock.now += 8 * 3_600_000;
        clock.notifier.resumed();
        assert_eq!(clock.see(0, Link::Up(&retrying())), None);
        assert_eq!(clock.notifier.due_in(clock.now), Some(LOST_AFTER_MS));
    }

    #[test]
    fn a_clock_set_back_does_not_postpone_or_break_the_notice() {
        let mut clock = Clock::new();
        clock.verified(0);
        clock.see(1_000, Link::Up(&retrying()));
        clock.now -= 3_600_000;
        assert_eq!(clock.see(0, Link::Up(&retrying())), None);
        assert_eq!(clock.notifier.due_in(clock.now), Some(LOST_AFTER_MS));
        assert!(clock.see(LOST_AFTER_MS, Link::Up(&retrying())).is_some());
    }

    #[test]
    fn the_text_names_the_reason_and_never_promises_a_missing_block() {
        let trouble_for = |link: Link| {
            let mut clock = Clock::new();
            clock.see(0, link);
            clock.see(UNCONFIRMED_AFTER_MS, link).unwrap()
        };
        let mut s = retrying();
        s.last_error = Some("Прокси отклонил логин или пароль.".into());
        assert_eq!(
            trouble_for(Link::Up(&s)).text,
            "Прямой трафик заблокирован. Прокси отклонил логин или пароль."
        );
        s.protection = Protection::Absent;
        assert_eq!(
            trouble_for(Link::Up(&s)).text,
            "Прокси отклонил логин или пароль."
        );
        assert_eq!(
            trouble_for(Link::Lost).title,
            "Служба ProxySwitch не отвечает"
        );
        let stranded = snap(Desired::Off, Protection::Active, Tunnel::Down);
        assert_eq!(
            trouble_for(Link::Up(&stranded)).title,
            "Требуется восстановление"
        );
    }
}
