//! The service's state machine (task 1.5): `Watch-Proxy`, `Restart-Proxy`, `Reconnect-Proxy`,
//! `Switch-Payment`, `Repair-MissingUplinkLease` and the order of `Enable-Proxy` and
//! `Disable-Proxy` (`ProxySwitch.ps1:237-271`, `659-1128`), with no system calls and no clock.
//!
//! Contract with the service:
//! - Every effect with an `op` is answered by `Input::Done { op, .. }`, a timer by
//!   `Input::Timer { op }`. Only the answer to the latest op counts. An older one, including any
//!   that arrives after Off, changes nothing and publishes nothing.
//! - The service runs these effects in order on one worker, off the command queue, and may cancel
//!   the wait of an op that is no longer awaited. `Teardown` cancels all of them.
//! - `StartEngine` stops any engine of the service before it starts one. `StopEngine` and a
//!   renewal that was not skipped leave no engine and no TUN permit behind.
//! - Command ids are random per request, so a repeated id is a retry of the same request.

use crate::Millis;
use crate::engine_config::EngineMode;
use crate::ipc::{Action, ConnectMode, Desired, Protection, SettingsSummary, Snapshot, Tunnel};
use crate::journal::{Event, RestartReason};
use crate::settings::ERR_HOST;
use crate::uplink::{Uplink, UplinkError};
use std::collections::VecDeque;
use std::net::Ipv4Addr;

pub const FIRST_RETRY_S: u32 = 4;
pub const HEALTH_RECHECK_MS: Millis = 4_000;
pub const NO_ROUTE_RETRY_MS: Millis = 2_000;
pub const PROBES_AFTER_START: u8 = 3;
pub const PROBE_PAUSE_MS: Millis = 750;
pub const DHCP_AFTER_MS: Millis = 10_000;
pub const LEASE_COOLDOWN_MS: Millis = 90_000;
pub const RECONNECT_ROUTE_TRIES: u32 = 20;
pub const RECONNECT_ROUTE_PAUSE_MS: Millis = 500;
pub const RESTART_AFTER_LOSS_MS: Millis = 5_000;
const PROBE_RESTART_INTERVAL_MS: Millis = 90_000;
const RESTORED_ROUTE_SETTLE_MS: Millis = 3_000;
const REMEMBERED_REPLIES: usize = 64;

pub const ERR_RECONNECT_OFF: &str =
    "Для реконнекта сначала включите ProxySwitch. При ошибке восстановите сеть через «Отключить».";
pub const ERR_PROBE: &str =
    "Туннель запущен, но выход через прокси пока недоступен. Подключение будет повторено.";
pub const ERR_DAMAGED: &str = "Сохранённое состояние ProxySwitch повреждено. Блокировка прямого выхода оставлена: восстановите сеть.";
pub const ERR_PASSWORD_MIGRATION: &str = "Пароль прокси ещё не перенесён. Запустите ProxySwitch от имени владельца или введите пароль в «Настройки».";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HappNode {
    pub ip: Ipv4Addr,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Engine {
    pub pid: u32,
    pub tun_luid: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseRepair {
    pub luid: u64,
    pub utc: Millis,
}

/// The supervisor's part of `state.json`. `Unknown` is never saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Persisted {
    pub desired: Desired,
    pub routing_mode: ConnectMode,
    pub generation: u64,
    pub lease_repairs: Vec<LeaseRepair>,
}

type SaveIntent<'a> = dyn FnMut(&Persisted) -> Result<(), String> + 'a;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BasePolicy {
    Absent,
    /// Previously armed on this installation, but its filters can no longer be read back.
    MissingArmed,
    /// Complete boot and runtime policy plus the two temporary manual-Off permits.
    Paused,
    /// Provider, sublayer or non-blocking remnants exist without an active block filter.
    Remnants,
    /// At least one block filter is active, but the base policy is incomplete.
    Partial,
    Complete,
}

/// A physical adapter as `svc::dhcp` reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpAdapter {
    pub luid: u64,
    pub index: u32,
    pub name: String,
    pub up: bool,
    /// `IfType` 71 or 6.
    pub wifi_or_ethernet: bool,
    pub dhcp_enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Connect(ConnectMode),
    Disconnect,
    Reconnect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lease {
    /// The route came back or the base policy was missing: nothing was stopped or renewed.
    Skipped,
    Returned,
    /// `IpRenewAddress` did not return within 12 s; the outcome on the wire is unknown.
    Unconfirmed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Installed(Result<(), String>),
    TornDown(Result<(), String>),
    Observed {
        uplink: Result<Uplink, UplinkError>,
        /// The expected engine is alive and its TUN is up.
        engine_ready: bool,
        dhcp: Vec<DhcpAdapter>,
    },
    Happ(Result<HappNode, String>),
    HappChanged(String),
    Stopped(Result<(), String>),
    Permitted(Result<(), String>),
    Started(Result<Engine, String>),
    TunPermitted(Result<(), String>),
    /// Latency and exit address of a successful HTTPS probe.
    Probed(Option<(u32, Ipv4Addr)>),
    /// Upstream is rate-limiting new CONNECTs. Existing streams can still carry traffic.
    ProxyCooldown(Millis),
    Lease(Lease),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Input {
    /// Service start, with the reconciliation of task 3.9. `None` means missing or damaged.
    Start {
        saved: Option<Persisted>,
        policy: BasePolicy,
        restore_pending: bool,
    },
    Command {
        id: u64,
        command: Command,
    },
    Settings {
        summary: SettingsSummary,
        max_retry_delay: u32,
    },
    NetworkChanged,
    Suspending,
    Resumed,
    WakeFromSealedSleep {
        restore_manual_off: bool,
    },
    EngineExited {
        pid: u32,
    },
    Done {
        op: u64,
        outcome: Outcome,
    },
    Timer {
        op: u64,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub enum Effect {
    Reply {
        id: u64,
        result: Result<(), String>,
    },
    Journal {
        event: Event,
        seconds: f64,
        restart: Option<RestartReason>,
    },
    InstallBase {
        op: u64,
        apply_system_changes: bool,
    },
    /// Stop the tunnel, restore host changes and permit ordinary traffic for this boot only.
    Teardown {
        op: u64,
    },
    Observe {
        op: u64,
        engine: Option<u32>,
        happ: Option<HappNode>,
        failed_uplinks: Vec<String>,
    },
    CheckHapp {
        op: u64,
    },
    StopEngine {
        op: u64,
    },
    /// Replace the transport (and Happ) permits in one transaction.
    PermitTransport {
        op: u64,
        uplink: Uplink,
        happ: Option<HappNode>,
    },
    /// Build the config once, `check`, `run`, wait for the TUN.
    StartEngine {
        op: u64,
        mode: EngineMode,
        uplink: String,
    },
    PermitTun {
        op: u64,
        tun_luid: u64,
    },
    Probe {
        op: u64,
    },
    RenewLease {
        op: u64,
        luid: u64,
    },
    Timer {
        op: u64,
        after_ms: Millis,
    },
    Publish(Box<Snapshot>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Then {
    Install,
    Observe,
    SettleRoute,
    Probe(u8),
}

/// What the supervisor waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Idle,
    Suspending,
    Installing,
    TearingDown,
    Observing,
    CheckingHapp,
    Stopping,
    StoppingBeforeObserve,
    Permitting,
    Starting,
    PermittingTun,
    /// Probe number n after a start, at most `PROBES_AFTER_START`.
    Probing(u8),
    HealthProbing,
    Renewing,
    Wait(Then),
}

pub struct Supervisor {
    seq: u64,
    op: u64,
    generation: u64,
    session: Option<u64>,
    desired: Desired,
    routing_mode: ConnectMode,
    protection: Protection,
    tunnel: Tunnel,
    step: Step,
    busy: Option<Action>,
    last_error: Option<String>,
    settings: SettingsSummary,
    max_retry_delay: u32,
    /// The uplink and mode of the running engine. The uplink stays after the engine stops, as
    /// the previous uplink of `Repair-MissingUplinkLease`.
    applied: Option<Uplink>,
    applied_mode: Desired,
    /// The uplink of the latest observation.
    candidate: Option<Uplink>,
    /// Oldest failure first. Signatures include the gateway and local IPv4 addresses.
    failed_uplinks: Vec<String>,
    engine: Option<Engine>,
    happ: Option<HappNode>,
    failures: u32,
    retry_delay: u32,
    retry_not_before: Millis,
    health_not_before: Millis,
    route_lost_at: Option<Millis>,
    restart_at: Millis,
    last_probe_restart: Option<Millis>,
    /// Observations left to the manual reconnect's wait for a route.
    reconnect: Option<u32>,
    force_restart: bool,
    stop_after_install: bool,
    network_dirty: bool,
    leases: Vec<LeaseRepair>,
    /// First verification and latest exit address of the running engine.
    up_since: Option<Millis>,
    exit_ip: Option<Ipv4Addr>,
    replies: VecDeque<(u64, Command, Result<(), String>)>,
    out: Vec<Effect>,
}

impl Supervisor {
    pub fn new(settings: SettingsSummary, max_retry_delay: u32) -> Self {
        Self {
            seq: 0,
            op: 0,
            generation: 0,
            session: None,
            desired: Desired::Off,
            routing_mode: ConnectMode::Normal,
            protection: Protection::Absent,
            tunnel: Tunnel::Down,
            step: Step::Idle,
            busy: None,
            last_error: None,
            settings,
            max_retry_delay,
            applied: None,
            applied_mode: Desired::Off,
            candidate: None,
            failed_uplinks: Vec::new(),
            engine: None,
            happ: None,
            failures: 0,
            retry_delay: FIRST_RETRY_S,
            retry_not_before: 0,
            health_not_before: 0,
            route_lost_at: None,
            restart_at: 0,
            last_probe_restart: None,
            reconnect: None,
            force_restart: false,
            stop_after_install: false,
            network_dirty: false,
            leases: Vec::new(),
            up_since: None,
            exit_ip: None,
            replies: VecDeque::new(),
            out: Vec::new(),
        }
    }

    pub fn desired(&self) -> Desired {
        self.desired
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            seq: self.seq,
            desired: self.desired,
            routing_mode: self.routing_mode,
            protection: self.protection,
            tunnel: self.tunnel,
            uplink: self.applied.as_ref().map(|u| u.name.clone()),
            session: self.session,
            engine: self.engine.map(|e| e.pid),
            busy: self.busy,
            settings: self.settings.clone(),
            last_error: self.last_error.clone(),
            connected_since: self.engine.and(self.up_since),
            exit_ip: self.engine.and(self.exit_ip),
        }
    }

    pub fn handle(
        &mut self,
        input: Input,
        now: Millis,
        mut save: impl FnMut(&Persisted) -> Result<(), String>,
    ) -> Vec<Effect> {
        let before = Snapshot {
            seq: 0,
            ..self.snapshot()
        };
        match input {
            Input::Start {
                saved,
                policy,
                restore_pending,
            } => self.start(saved, policy, restore_pending, &mut save),
            Input::Command { id, command } => self.command(id, command, &mut save),
            Input::Settings {
                summary,
                max_retry_delay,
            } => {
                let proxy_endpoint_changed =
                    self.settings.proxy.is_some() && summary.proxy != self.settings.proxy;
                let switch_live = (summary.proxy_profiles.active
                    != self.settings.proxy_profiles.active
                    || proxy_endpoint_changed
                    || summary.bypass_domains != self.settings.bypass_domains)
                    && matches!(self.desired, Desired::Normal | Desired::Payment)
                    && self.protection == Protection::Active
                    && self.step != Step::Installing;
                self.settings = summary;
                self.max_retry_delay = max_retry_delay;
                if switch_live {
                    self.busy = Some(Action::Reconnect);
                    self.retry_not_before = 0;
                    self.failed_uplinks.clear();
                    self.up_since = None;
                    self.exit_ip = None;
                    self.stop_before_observe();
                }
                if !self.settings.password_migration_pending
                    && self.last_error.as_deref() == Some(ERR_PASSWORD_MIGRATION)
                {
                    self.last_error = None;
                }
            }
            Input::NetworkChanged => self.network_changed(),
            Input::Suspending => self.suspending(),
            Input::Resumed => {
                if matches!(self.desired, Desired::Normal | Desired::Payment) {
                    self.install();
                }
            }
            Input::WakeFromSealedSleep { restore_manual_off } => {
                if self.desired == Desired::Off && restore_manual_off {
                    self.protection = Protection::Removing;
                    self.teardown();
                } else if self.desired == Desired::Off {
                    self.begin_boot_session(&mut save);
                } else {
                    self.failed_uplinks.clear();
                    self.retry_delay = FIRST_RETRY_S;
                    self.retry_not_before = 0;
                    self.last_probe_restart = None;
                    self.route_lost_at = None;
                    self.failures = 0;
                    self.force_restart = true;
                    self.install();
                }
            }
            Input::EngineExited { pid } => self.engine_exited(pid, now),
            Input::Done { op, outcome } if op == self.op => self.done(outcome, now, &mut save),
            Input::Timer { op } if op == self.op => self.timer(now),
            Input::Done { .. } | Input::Timer { .. } => {}
        }
        if (Snapshot {
            seq: 0,
            ..self.snapshot()
        }) != before
        {
            self.seq += 1;
            let snapshot = Box::new(self.snapshot());
            self.out.push(Effect::Publish(snapshot));
        }
        std::mem::take(&mut self.out)
    }

    fn start(
        &mut self,
        saved: Option<Persisted>,
        policy: BasePolicy,
        restore_pending: bool,
        save: &mut SaveIntent<'_>,
    ) {
        match saved {
            Some(saved) => {
                self.generation = saved.generation;
                self.leases = saved.lease_repairs;
                self.desired = saved.desired;
                self.routing_mode = saved.desired.routing_mode_or(saved.routing_mode);
                if saved.desired == Desired::Off
                    && matches!(policy, BasePolicy::Absent | BasePolicy::Paused)
                {
                    // A clean upgrade arms next boot without interrupting the current connection.
                    if policy == BasePolicy::Absent || restore_pending {
                        self.protection = Protection::Removing;
                        self.teardown();
                    }
                    return;
                }
                if policy == BasePolicy::Complete {
                    self.protection = Protection::Active;
                }
                self.begin_boot_session(save);
            }
            None if policy != BasePolicy::Absent => {
                self.desired = Desired::Unknown;
                self.last_error = Some(ERR_DAMAGED.into());
                if policy == BasePolicy::Complete {
                    self.protection = Protection::Active;
                } else {
                    self.install();
                }
            }
            None => {
                if let Err(error) = self.persist(Desired::Off, self.generation, Vec::new(), save) {
                    self.desired = Desired::Unknown;
                    self.last_error = Some(error);
                    self.install();
                } else {
                    self.protection = Protection::Removing;
                    self.teardown();
                }
            }
        }
    }

    /// Boot and hybrid resume both revalidate protection before observing a network or starting an engine.
    fn begin_boot_session(&mut self, save: &mut SaveIntent<'_>) {
        let credential_error = if self.settings.password_migration_pending {
            Some(ERR_PASSWORD_MIGRATION)
        } else if !self.settings.configured {
            Some(ERR_HOST)
        } else {
            None
        };
        if let Some(error) = credential_error {
            if self.desired != Desired::Off
                && let Err(err) = self.save_mode(Desired::Off, save)
            {
                self.desired = Desired::Unknown;
                self.last_error = Some(err);
            } else {
                self.last_error = Some(error.into());
            }
        } else if self.desired == Desired::Off
            && let Err(err) = self.save_mode(self.routing_mode.into(), save)
        {
            self.last_error = Some(err);
        }
        if matches!(self.desired, Desired::Normal | Desired::Payment) {
            self.session = Some(self.generation);
        }
        self.install();
    }

    fn command(&mut self, id: u64, command: Command, save: &mut SaveIntent<'_>) {
        if let Some((_, _, result)) = self
            .replies
            .iter()
            .find(|(seen_id, seen_cmd, _)| *seen_id == id && *seen_cmd == command)
        {
            let result = result.clone();
            self.out.push(Effect::Reply { id, result });
            return;
        }
        self.journal(
            match command {
                Command::Connect(ConnectMode::Normal) => Event::ActionOn,
                Command::Connect(ConnectMode::Payment) => Event::ActionPayment,
                Command::Disconnect => Event::ActionOff,
                Command::Reconnect => Event::ActionReconnect,
            },
            0.0,
        );
        let result = match command {
            Command::Connect(mode) => self.connect(mode, save),
            Command::Disconnect => self.disconnect(save),
            Command::Reconnect => self.reconnect(),
        };
        if result.is_err() {
            self.journal(Event::ActionFailed, 0.0);
            if command == Command::Disconnect {
                self.journal(Event::RestorePartial, 0.0);
            }
        }
        if self.replies.len() == REMEMBERED_REPLIES {
            self.replies.pop_front();
        }
        self.replies.push_back((id, command, result.clone()));
        self.out.push(Effect::Reply { id, result });
    }

    fn connect(&mut self, mode: ConnectMode, save: &mut SaveIntent<'_>) -> Result<(), String> {
        if !self.settings.configured {
            return Err(ERR_HOST.into());
        }
        if self.settings.password_migration_pending {
            return Err(ERR_PASSWORD_MIGRATION.into());
        }
        let (target, action) = match mode {
            ConnectMode::Normal => (Desired::Normal, Action::On),
            ConnectMode::Payment => (Desired::Payment, Action::Payment),
        };
        if self.desired == target {
            return Ok(());
        }
        let new_session = matches!(self.desired, Desired::Off | Desired::Unknown);
        self.save_mode(target, save)?;
        self.busy = Some(action);
        if new_session {
            self.journal(Event::SessionOn, 0.0);
            self.session = Some(self.generation);
            self.last_error = None;
            self.failures = 0;
            self.retry_delay = FIRST_RETRY_S;
            self.retry_not_before = 0;
            self.route_lost_at = None;
            self.reconnect = None;
            self.force_restart = false;
            self.install();
        } else if self.protection == Protection::Active && self.step != Step::Installing {
            self.stop_before_observe();
        } else {
            self.stop_after_install = true;
            if self.step != Step::Installing {
                self.install();
            }
        }
        Ok(())
    }

    fn disconnect(&mut self, save: &mut SaveIntent<'_>) -> Result<(), String> {
        self.save_mode(Desired::Off, save)?;
        self.busy = Some(Action::Off);
        self.engine = None;
        self.happ = None;
        self.applied = None;
        self.candidate = None;
        self.failed_uplinks.clear();
        self.reconnect = None;
        self.force_restart = false;
        self.stop_after_install = false;
        self.last_probe_restart = None;
        self.network_dirty = false;
        self.route_lost_at = None;
        self.failures = 0;
        self.retry_delay = FIRST_RETRY_S;
        self.retry_not_before = 0;
        self.tunnel = Tunnel::Down;
        self.protection = Protection::Removing;
        self.teardown();
        Ok(())
    }

    fn reconnect(&mut self) -> Result<(), String> {
        if !matches!(self.desired, Desired::Normal | Desired::Payment) {
            return Err(ERR_RECONNECT_OFF.into());
        }
        self.busy = Some(Action::Reconnect);
        self.retry_not_before = 0;
        self.force_restart = true;
        self.reconnect = Some(0);
        // Until the block is confirmed nothing may stop the engine; the install observes next.
        if self.step != Step::Installing {
            self.observe();
        }
        Ok(())
    }

    fn suspending(&mut self) {
        if !matches!(self.desired, Desired::Normal | Desired::Payment) {
            return;
        }
        self.busy = None;
        self.reconnect = None;
        self.route_lost_at = None;
        self.network_dirty = false;
        if self.engine.is_some()
            || !matches!(self.step, Step::Idle | Step::Suspending | Step::TearingDown)
        {
            self.set_tunnel(Tunnel::Down);
            self.await_op(Step::Suspending, |op| Effect::StopEngine { op });
        }
    }

    fn network_changed(&mut self) {
        if !matches!(self.desired, Desired::Normal | Desired::Payment) {
            return;
        }
        match self.step {
            Step::Wait(Then::Observe)
                if matches!(
                    self.tunnel,
                    Tunnel::Verified { .. } | Tunnel::Waiting { .. } | Tunnel::Retrying { .. }
                ) =>
            {
                self.observe()
            }
            Step::Idle
            | Step::Suspending
            | Step::Installing
            | Step::TearingDown
            | Step::Wait(Then::Observe | Then::Install | Then::SettleRoute) => {}
            _ => self.network_dirty = true,
        }
    }

    fn engine_exited(&mut self, pid: u32, now: Millis) {
        if self.engine.is_none_or(|e| e.pid != pid) {
            return;
        }
        self.engine = None;
        // A network change moves an unproven engine from the start probes to these steps.
        let unproven = self.up_since.is_none()
            && self.reconnect.is_none()
            && (matches!(self.step, Step::Observing | Step::HealthProbing)
                || (self.step == Step::Wait(Then::Observe)
                    && matches!(self.tunnel, Tunnel::Checking { .. })));
        if unproven
            || matches!(
                self.step,
                Step::PermittingTun | Step::Probing(_) | Step::Wait(Then::Probe(_))
            )
        {
            // Engine died before its first probe ever succeeded: back off instead of tight-looping.
            self.mark_failed_uplink(now);
            self.fail(
                "Ядро остановилось. Подробности в engine-stderr.log.".into(),
                now,
            );
            return;
        }
        let running = self.step == Step::HealthProbing
            || (self.step == Step::Wait(Then::Observe)
                && matches!(
                    self.tunnel,
                    Tunnel::Verified { .. } | Tunnel::Checking { .. }
                ));
        if running {
            self.observe();
        }
    }

    fn timer(&mut self, now: Millis) {
        match self.step {
            Step::Wait(Then::Install) => self.install(),
            Step::Wait(Then::SettleRoute) => self.observe(),
            Step::Wait(Then::Observe) => {
                self.retry_not_before = 0;
                self.health_not_before = 0;
                self.observe();
            }
            Step::Wait(Then::Probe(n)) => self.probe(n, now),
            _ => {}
        }
    }

    fn done(&mut self, outcome: Outcome, now: Millis, save: &mut SaveIntent<'_>) {
        match (self.step, outcome) {
            (Step::Installing, Outcome::Installed(result)) => match result {
                Ok(()) => {
                    if self.protection != Protection::Active {
                        self.protection = Protection::Active;
                        self.journal(Event::ProtectionReady, 0.0);
                    }
                    if self.desired == Desired::Unknown {
                        self.step = Step::Idle;
                        self.last_error.get_or_insert_with(|| ERR_DAMAGED.into());
                    } else if self.desired == Desired::Off {
                        self.step = Step::Idle;
                    } else if self.stop_after_install {
                        self.stop_before_observe();
                    } else {
                        self.observe();
                    }
                }
                Err(error) => {
                    self.protection = Protection::Installing;
                    self.busy = None;
                    self.last_error = Some(error);
                    self.wait_retry(Then::Install);
                }
            },
            (Step::TearingDown, Outcome::TornDown(result)) => {
                self.step = Step::Idle;
                self.busy = None;
                match result {
                    Ok(()) => {
                        self.protection = Protection::Absent;
                        let had_session = self.session.take().is_some();
                        if self.settings.password_migration_pending && !had_session {
                            self.last_error = Some(ERR_PASSWORD_MIGRATION.into());
                        } else if !self.settings.configured && !had_session {
                            self.last_error = Some(ERR_HOST.into());
                        } else {
                            self.last_error = None;
                        }
                        self.journal(Event::SessionOff, 0.0);
                    }
                    Err(message) => {
                        self.last_error = Some(message);
                        self.journal(Event::RestorePartial, 0.0);
                    }
                }
            }
            (
                Step::Observing,
                Outcome::Observed {
                    uplink,
                    engine_ready,
                    dhcp,
                },
            ) => match uplink {
                Ok(uplink) => self.observed(uplink, engine_ready, now),
                Err(error) => self.no_uplink(error, &dhcp, now, save),
            },
            (Step::CheckingHapp, Outcome::Happ(result)) => match result {
                Ok(node) => {
                    self.happ = Some(node);
                    self.permit();
                }
                Err(error) => self.fail(error, now),
            },
            (Step::Observing, Outcome::HappChanged(error)) => {
                self.last_error = Some(error);
                self.stop_before_observe();
            }
            (Step::StoppingBeforeObserve, Outcome::Stopped(result)) => {
                self.engine = None;
                self.happ = None;
                match result {
                    Ok(()) => self.observe(),
                    Err(error) => self.fail(error, now),
                }
            }
            (Step::Suspending, Outcome::Stopped(_)) => {
                self.engine = None;
                self.happ = None;
                self.step = Step::Idle;
            }
            (Step::Stopping, Outcome::Stopped(result)) => {
                self.engine = None;
                match result {
                    Ok(()) => self.after_stop(),
                    Err(error) => self.fail(error, now),
                }
            }
            (Step::Permitting, Outcome::Permitted(result)) => match result {
                Ok(()) => self.start_engine(),
                Err(error) => self.fail(error, now),
            },
            (Step::Starting, Outcome::Started(result)) => match result {
                Ok(engine) => {
                    self.engine = Some(engine);
                    self.up_since = None;
                    self.exit_ip = None;
                    self.applied = self.candidate.clone();
                    self.applied_mode = self.desired;
                    self.await_op(Step::PermittingTun, |op| Effect::PermitTun {
                        op,
                        tun_luid: engine.tun_luid,
                    });
                }
                Err(error) => {
                    self.mark_failed_uplink(now);
                    self.fail(error, now);
                }
            },
            (Step::PermittingTun, Outcome::TunPermitted(result)) => match result {
                Ok(()) => {
                    self.journal(Event::RestartReady, seconds(now, self.restart_at));
                    self.busy = None;
                    self.probe(1, now);
                }
                Err(error) => self.fail(error, now),
            },
            (Step::Probing(n), Outcome::Probed(result)) => match result {
                Some((latency, exit_ip)) => self.verified(latency, exit_ip, now),
                None if self.network_dirty => self.observe(),
                None if n < PROBES_AFTER_START => self.wait(Then::Probe(n + 1), PROBE_PAUSE_MS),
                None => {
                    self.failures = 1;
                    self.mark_failed_uplink(now);
                    self.fail(ERR_PROBE.into(), now);
                }
            },
            (Step::Probing(_) | Step::HealthProbing, Outcome::ProxyCooldown(delay)) => {
                // A verified tunnel stays verified: open streams still work during the pause.
                self.failures = 0;
                // Observe the engine and the route even during a long Retry-After.
                // The runner checks the stored deadline before sending a probe.
                self.wait(
                    Then::Observe,
                    delay.min(u64::from(self.settings.health_interval) * 1000),
                );
            }
            (Step::HealthProbing, Outcome::Probed(result)) => match result {
                Some((latency, exit_ip)) => self.verified(latency, exit_ip, now),
                None => {
                    self.failures = self.failures.saturating_add(1);
                    // One failed probe is often a queued CONNECT; only the recheck changes the state
                    // (right after a network blink `observed` counts the blink as the first failure).
                    if self.failures < 2 {
                        // The new TUN itself is a network change, so the probes after a start
                        // usually end up here: keep their pace until the first success.
                        let pause = if self.up_since.is_none() {
                            PROBE_PAUSE_MS
                        } else {
                            HEALTH_RECHECK_MS
                        };
                        self.wait(Then::Observe, pause);
                    } else {
                        self.mark_failed_uplink(now);
                        if self.keep_running_engine(now) {
                            self.fail(ERR_PROBE.into(), now);
                        } else {
                            self.set_tunnel(Tunnel::Checking { since: now });
                            self.last_probe_restart = Some(now);
                            self.force_restart = true;
                            self.observe();
                        }
                    }
                }
            },
            (Step::Renewing, Outcome::Lease(lease)) => {
                if lease != Lease::Skipped {
                    self.engine = None;
                }
                let pause = if self.reconnect.is_some() {
                    RECONNECT_ROUTE_PAUSE_MS
                } else {
                    NO_ROUTE_RETRY_MS
                };
                self.wait(Then::Observe, pause);
            }
            _ => {}
        }
    }

    fn observed(&mut self, uplink: Uplink, engine_ready: bool, now: Millis) {
        // The engine may have exited after the observation saw it running.
        let engine_ready = engine_ready && self.engine.is_some();
        if now < self.retry_not_before
            && (self
                .candidate
                .as_ref()
                .is_some_and(|old| old.signature == uplink.signature)
                || self.failed_uplinks.contains(&uplink.signature))
        {
            // `now` is wall-clock time and may jump back: never wait past the longest retry delay.
            let left = self.retry_not_before - now;
            self.wait(
                Then::Observe,
                left.min(u64::from(self.max_retry_delay) * 1000),
            );
            return;
        }
        self.retry_not_before = 0;
        if let Some(since) = self.route_lost_at.take() {
            self.journal(Event::UplinkRestored, seconds(now, since));
            // Restart at once after a long loss; after a blink, one failed probe is enough.
            if now.saturating_sub(since) >= RESTART_AFTER_LOSS_MS {
                self.force_restart = true;
                if self.engine.is_none()
                    && self.reconnect.is_none()
                    && self
                        .applied
                        .as_ref()
                        .is_some_and(|old| old.luid != uplink.luid)
                {
                    self.wait(Then::SettleRoute, RESTORED_ROUTE_SETTLE_MS);
                    return;
                }
            } else {
                self.failures = 1;
            }
        }
        let manual = self.reconnect.take().is_some();
        let same_binding = engine_ready
            && self.applied_mode == self.desired
            && self
                .applied
                .as_ref()
                .is_some_and(|a| a.luid == uplink.luid && a.name == uplink.name);
        let path_changed = self
            .applied
            .as_ref()
            .is_some_and(|a| a.signature != uplink.signature);
        let next_interface = uplink.index;
        self.candidate = Some(uplink);
        if same_binding && !self.force_restart {
            if path_changed {
                self.set_tunnel(Tunnel::Checking { since: now });
            }
            let remaining = self.health_not_before.saturating_sub(now);
            if matches!(self.tunnel, Tunnel::Verified { .. })
                && (1..=u64::from(self.settings.health_interval) * 1000).contains(&remaining)
            {
                self.wait(Then::Observe, remaining);
            } else {
                self.await_op(Step::HealthProbing, |op| Effect::Probe { op });
            }
        } else {
            let previous_interface = self.applied.as_ref().map(|path| path.index);
            let reason = if manual {
                "manual_reconnect"
            } else if matches!(self.tunnel, Tunnel::Waiting { .. }) {
                "uplink_restored"
            } else if self.engine.is_none() {
                "engine_absent"
            } else if !engine_ready {
                "engine_or_tun_unavailable"
            } else if previous_interface != Some(next_interface) {
                "interface_changed"
            } else if !same_binding {
                "binding_or_mode_changed"
            } else {
                "health_probe_failed"
            };
            self.force_restart = false;
            self.restart(
                now,
                RestartReason {
                    reason,
                    previous_interface,
                    next_interface,
                },
            );
        }
    }

    fn no_uplink(
        &mut self,
        error: UplinkError,
        dhcp: &[DhcpAdapter],
        now: Millis,
        save: &mut SaveIntent<'_>,
    ) {
        self.retry_not_before = 0;
        if self.route_lost_at.is_none() {
            self.route_lost_at = Some(now);
            self.journal(Event::UplinkUnavailable, 0.0);
        }
        let lost = self.route_lost_at.unwrap_or(now);
        self.set_tunnel(Tunnel::Waiting { since: now });
        self.retry_delay = FIRST_RETRY_S;
        self.last_error = Some(error.to_string());
        let elapsed = now.saturating_sub(lost);
        let (pause, lease_due) =
            if let Some(tries) = self.reconnect.filter(|n| n + 1 < RECONNECT_ROUTE_TRIES) {
                self.reconnect = Some(tries + 1);
                (RECONNECT_ROUTE_PAUSE_MS, tries == 0)
            } else {
                self.reconnect = None;
                self.busy = None;
                (NO_ROUTE_RETRY_MS, elapsed >= DHCP_AFTER_MS)
            };
        if lease_due && error == UplinkError::NoDefaultRoute && self.renew_lease(dhcp, now, save) {
            return;
        }
        if elapsed >= RESTART_AFTER_LOSS_MS && self.engine.is_some() {
            self.journal(Event::StopWithoutUplink, seconds(now, lost));
            self.await_op(Step::StoppingBeforeObserve, |op| Effect::StopEngine { op });
        } else {
            self.wait(Then::Observe, pause);
        }
    }

    /// `Repair-MissingUplinkLease`: one renewal per adapter per 90 s, a new adapter before the
    /// previous uplink. The cooldown is saved, so it holds across service restarts.
    fn renew_lease(
        &mut self,
        dhcp: &[DhcpAdapter],
        now: Millis,
        save: &mut SaveIntent<'_>,
    ) -> bool {
        self.leases
            .retain(|l| now >= l.utc && now - l.utc < LEASE_COOLDOWN_MS);
        let previous = self.applied.as_ref().map(|u| u.name.as_str());
        let Some(luid) = dhcp
            .iter()
            .filter(|a| a.up && a.wifi_or_ethernet && a.dhcp_enabled)
            .filter(|a| !self.leases.iter().any(|l| l.luid == a.luid))
            .min_by_key(|a| (Some(a.name.as_str()) == previous, a.index))
            .map(|a| a.luid)
        else {
            return false;
        };
        let mut leases = self.leases.clone();
        leases.push(LeaseRepair { luid, utc: now });
        if self
            .persist(self.desired, self.generation, leases, save)
            .is_err()
        {
            return false;
        }
        self.await_op(Step::Renewing, |op| Effect::RenewLease { op, luid });
        true
    }

    fn restart(&mut self, now: Millis, reason: RestartReason) {
        // The engine never starts without a confirmed block.
        if self.protection != Protection::Active {
            return self.install();
        }
        self.out.push(Effect::Journal {
            event: Event::RestartStart,
            seconds: 0.0,
            restart: Some(reason),
        });
        self.restart_at = now;
        self.set_tunnel(Tunnel::Starting);
        if self.engine.is_some() {
            self.await_op(Step::Stopping, |op| Effect::StopEngine { op });
        } else {
            self.after_stop();
        }
    }

    /// Retire the previous mode's grants even while there is no physical route.
    fn stop_before_observe(&mut self) {
        self.stop_after_install = false;
        self.set_tunnel(Tunnel::Starting);
        self.await_op(Step::StoppingBeforeObserve, |op| Effect::StopEngine { op });
    }

    /// Happ is checked once the engine is stopped: a Payment that is not ready waits under the
    /// block instead of sending Stripe through the main proxy.
    fn after_stop(&mut self) {
        if self.desired == Desired::Payment {
            self.await_op(Step::CheckingHapp, |op| Effect::CheckHapp { op });
        } else {
            self.happ = None;
            self.permit();
        }
    }

    fn permit(&mut self) {
        let Some(uplink) = self.candidate.clone() else {
            return self.observe();
        };
        let happ = self.happ;
        self.await_op(Step::Permitting, |op| Effect::PermitTransport {
            op,
            uplink,
            happ,
        });
    }

    fn start_engine(&mut self) {
        let Some(uplink) = self.candidate.as_ref().map(|u| u.name.clone()) else {
            return self.observe();
        };
        // `happ` is set exactly for Payment: after_stop clears it or checks Happ first.
        let mode = match self.happ {
            Some(node) => EngineMode::Payment { happ_node: node.ip },
            None => EngineMode::Normal,
        };
        self.await_op(Step::Starting, |op| Effect::StartEngine {
            op,
            mode,
            uplink,
        });
    }

    fn probe(&mut self, attempt: u8, now: Millis) {
        self.set_tunnel(Tunnel::Checking { since: now });
        self.await_op(Step::Probing(attempt), |op| Effect::Probe { op });
    }

    fn verified(&mut self, latency_ms: u32, exit_ip: Ipv4Addr, now: Millis) {
        self.up_since.get_or_insert(now);
        self.exit_ip = Some(exit_ip);
        if self.applied != self.candidate {
            self.applied.clone_from(&self.candidate);
        }
        let interval = u64::from(self.settings.health_interval) * 1000;
        self.health_not_before = now.saturating_add(interval);
        if let Some(up) = &self.applied {
            self.failed_uplinks.retain(|sig| sig != &up.signature);
        }
        self.failures = 0;
        self.retry_delay = FIRST_RETRY_S;
        self.last_error = None;
        self.busy = None;
        self.set_tunnel(Tunnel::Verified {
            at: now,
            latency_ms,
        });
        if self.network_dirty {
            self.observe();
        } else {
            self.wait(Then::Observe, interval);
        }
    }

    fn fail(&mut self, error: String, now: Millis) {
        if matches!(
            self.step,
            Step::Stopping
                | Step::CheckingHapp
                | Step::Permitting
                | Step::Starting
                | Step::PermittingTun
        ) {
            self.journal(Event::RestartFailed, seconds(now, self.restart_at));
        }
        self.last_error = Some(error);
        self.busy = None;
        self.set_tunnel(Tunnel::Retrying { since: now });
        self.retry_not_before = now.saturating_add(u64::from(self.retry_delay) * 1000);
        self.wait_retry(Then::Observe);
    }

    fn keep_running_engine(&self, now: Millis) -> bool {
        let restart = if self.up_since.is_none() {
            Some(self.restart_at)
        } else {
            self.last_probe_restart
        };
        self.engine.is_some()
            && restart
                .and_then(|at| now.checked_sub(at))
                .is_some_and(|age| age < PROBE_RESTART_INTERVAL_MS)
    }

    fn mark_failed_uplink(&mut self, now: Millis) {
        if let Some(up) = &self.candidate {
            self.failed_uplinks.retain(|sig| sig != &up.signature);
            if self.failed_uplinks.len() >= 32 {
                self.failed_uplinks.remove(0);
            }
            if self.keep_running_engine(now) {
                self.failed_uplinks.insert(0, up.signature.clone());
            } else {
                self.failed_uplinks.push(up.signature.clone());
            }
        }
    }

    fn install(&mut self) {
        self.health_not_before = 0;
        if self.protection != Protection::Active {
            self.protection = Protection::Installing;
        }
        let apply_system_changes = matches!(self.desired, Desired::Normal | Desired::Payment);
        self.await_op(Step::Installing, |op| Effect::InstallBase {
            op,
            apply_system_changes,
        });
    }

    fn teardown(&mut self) {
        self.await_op(Step::TearingDown, |op| Effect::Teardown { op });
    }

    fn observe(&mut self) {
        self.network_dirty = false;
        let engine = self.engine.map(|e| e.pid);
        let happ = if self.desired == Desired::Payment {
            self.happ
        } else {
            None
        };
        let failed_uplinks = self.failed_uplinks.clone();
        self.await_op(Step::Observing, |op| Effect::Observe {
            op,
            engine,
            happ,
            failed_uplinks,
        });
    }

    fn wait(&mut self, then: Then, after_ms: Millis) {
        self.await_op(Step::Wait(then), |op| Effect::Timer { op, after_ms });
    }

    fn wait_retry(&mut self, then: Then) {
        let delay = self.retry_delay;
        self.retry_delay = (delay * 2).min(self.max_retry_delay);
        self.wait(then, u64::from(delay) * 1000);
    }

    /// Starts a new op: whatever was awaited before is superseded.
    fn await_op(&mut self, step: Step, effect: impl FnOnce(u64) -> Effect) {
        self.op += 1;
        self.step = step;
        self.out.push(effect(self.op));
    }

    /// Stage changes are journaled as `probe-*`, like `Publish-WatchObservation`.
    fn set_tunnel(&mut self, tunnel: Tunnel) {
        let same_stage = std::mem::discriminant(&tunnel) == std::mem::discriminant(&self.tunnel);
        if same_stage && !matches!(tunnel, Tunnel::Verified { .. }) {
            return; // keep `since`
        }
        let event = match tunnel {
            Tunnel::Waiting { .. } => Some(Event::ProbeWaiting),
            Tunnel::Checking { .. } => Some(Event::ProbeChecking),
            Tunnel::Retrying { .. } => Some(Event::ProbeRetrying),
            Tunnel::Verified { .. } => Some(Event::ProbeVerified),
            Tunnel::Down | Tunnel::Starting => None,
        };
        if let (false, Some(event)) = (same_stage, event) {
            self.journal(event, 0.0);
        }
        self.tunnel = tunnel;
    }

    fn save_mode(&mut self, mode: Desired, save: &mut SaveIntent<'_>) -> Result<(), String> {
        self.persist(
            mode,
            self.generation.saturating_add(1),
            self.leases.clone(),
            save,
        )
    }

    fn persist(
        &mut self,
        desired: Desired,
        generation: u64,
        lease_repairs: Vec<LeaseRepair>,
        save: &mut SaveIntent<'_>,
    ) -> Result<(), String> {
        let next = Persisted {
            desired,
            routing_mode: desired.routing_mode_or(self.routing_mode),
            generation,
            lease_repairs,
        };
        if let Err(message) = save(&next) {
            self.last_error = Some(message.clone());
            return Err(message);
        }
        self.desired = next.desired;
        self.routing_mode = next.routing_mode;
        self.generation = next.generation;
        self.leases = next.lease_repairs;
        Ok(())
    }

    fn journal(&mut self, event: Event, seconds: f64) {
        self.out.push(Effect::Journal {
            event,
            seconds,
            restart: None,
        });
    }
}

fn seconds(now: Millis, since: Millis) -> f64 {
    now.saturating_sub(since) as f64 / 1000.0
}

#[cfg(test)]
mod tests;
