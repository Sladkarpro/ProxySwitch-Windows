//! The journal report of the window, as `Get-FeedbackText` (`ConnectionFeedback.ps1:30-103`).
//! It holds fixed labels and times only: no address, SSID, HTTPS reply or engine log.

use crate::Millis;
use crate::ipc::Protection;
use crate::journal::{Event, civil, parse_utc};
use serde::Deserialize;
use std::io;

pub const DAYS: u64 = 7;
pub const MAX_SYSTEM_EVENTS: usize = 2500;

/// The Windows queries of the report: log, provider, event ids. The window asks each for at
/// most `MAX_SYSTEM_EVENTS + 1` newest events of the last `DAYS` days.
pub const SYSTEM_QUERIES: [(&str, Option<&str>, &[u32]); 4] = [
    ("System", Some("Microsoft-Windows-WLAN-AutoConfig"), &[4003]),
    (
        "Microsoft-Windows-WLAN-AutoConfig/Operational",
        None,
        &[8001, 8002, 8003],
    ),
    ("Microsoft-Windows-NCSI/Operational", None, &[4042]),
    ("Microsoft-Windows-Dhcp-Client/Admin", None, &[1001, 1003]),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemEvent {
    pub id: u32,
    pub time: Millis,
    /// `EventData/Data` names and texts; only NCSI 4042 reads them.
    pub data: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemLog {
    pub name: String,
    /// `None`: the log could not be read.
    pub events: Option<Vec<SystemEvent>>,
}

pub fn label(event: Event) -> &'static str {
    match event {
        Event::SessionOn => "Начато включение защиты",
        Event::SessionOff => "Зарегистрирована отметка Off",
        Event::RestorePartial => "Неполное восстановление",
        Event::UplinkUnavailable => "Нет физического подключения или маршрута",
        Event::UplinkRestored => "Физическое подключение и маршрут доступны",
        Event::RestartStart => "Начат перезапуск",
        Event::RestartReady => "Ядро запущено",
        Event::RestartFailed => "Ошибка перезапуска",
        Event::ProbeVerified => "HTTPS через туннель подтверждён",
        Event::ProbeWaiting => "Ожидание сети",
        Event::ProbeChecking => "Проверяется туннель",
        Event::ProbeRetrying => "Повтор восстановления",
        Event::FeedbackMark => "Пользователь отметил сбой",
        Event::ActionOn => "Нажато включение",
        Event::ActionOff => "Запрошено отключение",
        Event::ActionReconnect => "Запрошено переподключение",
        Event::ActionPayment => "Запрошена смена режима оплаты",
        Event::ActionProfileNy => "Выбран английский профиль",
        Event::ActionProfileStandard => "Выбран стандартный профиль",
        Event::ActionFailed => "Операция завершилась ошибкой",
        Event::DhcpRenewStart => "Запрошено обновление аренды DHCP на физическом адаптере",
        Event::DhcpRenewReturned => "DHCP-клиент подтвердил выполнение запроса",
        Event::DhcpRenewUnconfirmed => "Результат запроса DHCP пока не подтверждён",
        Event::ProtectionReady => "Блокировка прямого выхода установлена",
        Event::StopWithoutUplink => "Остановка движка из-за потери физической сети",
        Event::ProbeEndpointFailed => "Контрольный HTTPS-запрос завершился ошибкой",
    }
}

/// Replaces the firewall line of the PowerShell report.
pub fn protection_line(protection: Protection) -> &'static str {
    match protection {
        Protection::Active => "Защита: блокировка прямого выхода установлена",
        Protection::Installing => "Защита: блокировка устанавливается",
        Protection::Removing => "Защита: блокировка снимается",
        Protection::Absent => "Защита: блокировка снята",
    }
}

/// `app_logs` are `recovery.jsonl.previous` and `recovery.jsonl` with their read results; a
/// missing file is skipped. `protection` is `None` when no snapshot is available.
/// `offset_minutes` gives the local offset east of UTC at an instant.
pub fn build(
    app_logs: &[(&str, io::Result<Vec<u8>>)],
    system_logs: &[SystemLog],
    protection: Option<Protection>,
    now: Millis,
    offset_minutes: &dyn Fn(Millis) -> i32,
) -> String {
    let start = now.saturating_sub(DAYS * 86_400_000);
    let in_window = |time: Millis| time >= start && time <= now;
    let mut notes = Vec::new();
    let mut rows: Vec<(Millis, String)> = Vec::new();
    let mut damaged = false;
    for (name, content) in app_logs {
        let bytes = match content {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                notes.push(format!("Недоступен журнал приложения ({name})."));
                continue;
            }
        };
        let text = String::from_utf8_lossy(bytes);
        for line in text
            .trim_start_matches('\u{feff}')
            .lines()
            .filter(|l| !l.trim().is_empty())
        {
            match app_row(line) {
                Some(Some((time, event))) if in_window(time) => {
                    rows.push((time, label(event).into()))
                }
                Some(_) => {}
                None => damaged = true,
            }
        }
    }
    if damaged {
        notes.push("Пропущены повреждённые записи приложения.".into());
    }
    for log in system_logs {
        let Some(events) = &log.events else {
            notes.push(format!("Не удалось прочитать {}.", log.name));
            continue;
        };
        let mut events: Vec<&SystemEvent> = events.iter().filter(|e| in_window(e.time)).collect();
        events.sort_by_key(|e| std::cmp::Reverse(e.time));
        if events.len() > MAX_SYSTEM_EVENTS {
            notes.push(format!(
                "Для {} показаны последние {MAX_SYSTEM_EVENTS} событий.",
                log.name
            ));
            events.truncate(MAX_SYSTEM_EVENTS);
        }
        rows.extend(
            events
                .into_iter()
                .filter_map(|e| Some((e.time, system_label(e)?))),
        );
    }
    rows.sort_by_key(|(time, _)| *time);
    let mut cached_bucket: Option<(u64, i32)> = None;
    let mut cached_offset = |ms: Millis| {
        let bucket = ms / 900_000;
        if let Some((prev_bucket, prev_offset)) = cached_bucket
            && prev_bucket == bucket
        {
            return prev_offset;
        }
        let offset = offset_minutes(ms);
        cached_bucket = Some((bucket, offset));
        offset
    };
    let mut out = vec![
        format!(
            "ProxySwitch · журнал за {DAYS} дней до {}",
            local(now, &mut cached_offset, false)
        ),
        "Время местное. В промежутках без записей состояние неизвестно.".to_owned(),
    ];
    out.extend(protection.map(|p| protection_line(p).to_owned()));
    out.extend(notes);
    out.push(String::new());
    out.extend(
        rows.into_iter()
            .map(|(time, text)| format!("{}  {text}", local(time, &mut cached_offset, true))),
    );
    out.join("\r\n")
}

#[derive(Deserialize)]
struct JournalRow<'a> {
    utc: &'a str,
    #[serde(default)]
    event: Option<&'a str>,
}

fn app_row(line: &str) -> Option<Option<(Millis, Event)>> {
    let row: JournalRow<'_> = serde_json::from_str(line).ok()?;
    let time = parse_utc(row.utc)?;
    Some(row.event.and_then(Event::from_name).map(|e| (time, e)))
}

fn system_label(event: &SystemEvent) -> Option<String> {
    let text = match event.id {
        1001 => "DHCP 1001 · не удалось получить аренду (системное событие)",
        1003 => "DHCP 1003 · не удалось продлить аренду (системное событие)",
        4003 => "WLAN 4003 · автоматическое восстановление",
        8001 => "WLAN 8001 · Wi-Fi подключён",
        8002 => "WLAN 8002 · ошибка подключения",
        8003 => "WLAN 8003 · Wi-Fi отключён",
        4042 => {
            let field = |name: &str| {
                event
                    .data
                    .iter()
                    .find(|(n, _)| n == name)
                    .map_or("", |(_, v)| v.as_str())
            };
            let capability = field("Capability");
            // IPv4 (Family 0) of a Wi-Fi interface: the LUID's top 16 bits are IfType 71.
            let wifi = field("IfLuid")
                .trim()
                .parse::<u64>()
                .is_ok_and(|luid| luid >> 48 == 71);
            if field("Family") != "0" || !matches!(capability, "0" | "1" | "2") || !wifi {
                return None;
            }
            return Some(format!("NCSI 4042 · Wi-Fi IPv4 · Capability={capability}"));
        }
        _ => return None,
    };
    Some(text.to_owned())
}

fn local(ms: Millis, offset_minutes: &mut dyn FnMut(Millis) -> i32, with_ms: bool) -> String {
    let offset = offset_minutes(ms);
    let (y, mo, d, h, mi, s, frac) = civil(ms as i64 + i64::from(offset) * 60_000);
    let sign = if offset < 0 { '-' } else { '+' };
    let (oh, om) = (offset.unsigned_abs() / 60, offset.unsigned_abs() % 60);
    let fraction = if with_ms {
        format!(".{frac:03}")
    } else {
        String::new()
    };
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}{fraction} {sign}{oh:02}:{om:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::line;
    use crate::test_util::{JOURNAL_EVENTS, fixture};

    // 2026-11-20T12:00:00Z
    const NOW: Millis = 1_795_176_000_000;
    const MOSCOW: &dyn Fn(Millis) -> i32 = &|_| 180;

    fn missing() -> io::Result<Vec<u8>> {
        Err(io::ErrorKind::NotFound.into())
    }

    fn event(id: u32, time: Millis, data: &[(&str, &str)]) -> SystemEvent {
        let data = data
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        SystemEvent { id, time, data }
    }

    fn rows(report: &str) -> Vec<&str> {
        report
            .split("\r\n")
            .skip_while(|l| !l.is_empty())
            .skip(1)
            .collect()
    }

    #[test]
    fn journal_labels_match_the_saved_reference() {
        assert_eq!(JOURNAL_EVENTS.lines().count(), Event::ALL.len());
        for line in JOURNAL_EVENTS.lines() {
            let (name, text) = line.split_once('\t').unwrap();
            assert_eq!(label(Event::from_name(name).unwrap()), text, "{name}");
        }
    }

    #[test]
    fn fixture_journal_gives_the_expected_report() {
        let logs = [
            ("recovery.jsonl.previous", missing()),
            ("recovery.jsonl", Ok(fixture("recovery.jsonl"))),
        ];
        let report = build(&logs, &[], Some(Protection::Absent), NOW, MOSCOW);
        let expected = [
            "ProxySwitch · журнал за 7 дней до 2026-11-20 15:00:00 +03:00",
            "Время местное. В промежутках без записей состояние неизвестно.",
            "Защита: блокировка снята",
            "Пропущены повреждённые записи приложения.",
            "",
            "2026-11-20 13:00:00.000 +03:00  Начато включение защиты",
            "2026-11-20 13:00:01.250 +03:00  Нажато включение",
            "2026-11-20 13:05:00.000 +03:00  Нет физического подключения или маршрута",
            "2026-11-20 13:05:15.840 +03:00  Ядро запущено",
            "2026-11-20 13:05:16.910 +03:00  HTTPS через туннель подтверждён",
            "2026-11-20 14:00:00.000 +03:00  Зарегистрирована отметка Off",
        ];
        assert_eq!(report, expected.join("\r\n"));
    }

    // ps: exports only fixed labels and timestamps, including the previous log
    #[test]
    fn exports_only_fixed_labels_and_times_including_the_previous_log() {
        let when = crate::journal::format_utc(NOW - 5 * 60_000);
        let previous = format!(
            "{{\"utc\":\"{when}\",\"event\":\"feedback-mark\",\"secret\":\"never-export-this\"}}\r\n{{\"utc\":\"{when}\",\"event\":\"unknown-private-name\"}}\r\n"
        );
        let logs = [
            ("recovery.jsonl.previous", Ok(previous.into_bytes())),
            ("recovery.jsonl", missing()),
        ];
        let report = build(&logs, &[], None, NOW, MOSCOW);
        assert!(report.contains("Пользователь отметил сбой"));
        assert!(!report.contains("never-export-this") && !report.contains("unknown-private-name"));
        assert!(!report.contains("повреждённые"));
    }

    #[test]
    fn rows_hold_only_times_and_fixed_labels() {
        let mut journal = line(Event::SessionOn, 0.0, NOW - 60_000);
        journal += "{\"utc\":\"2026-11-20T11:59:30.0000000Z\",\"event\":\"probe-verified\",\"ssid\":\"HomeNet\",\"ip\":\"192.0.2.10\"}\r\n";
        let ncsi = [
            ("Family", "0"),
            ("Capability", "2"),
            ("IfLuid", "19984723346456576"),
            ("InterfaceName", "HomeNet"),
            ("ProbeAddress", "192.0.2.10"),
        ];
        let system = [
            SystemLog {
                name: "Microsoft-Windows-NCSI/Operational".into(),
                events: Some(vec![event(4042, NOW - 1000, &ncsi)]),
            },
            SystemLog {
                name: "Microsoft-Windows-WLAN-AutoConfig/Operational".into(),
                events: Some(vec![event(
                    8001,
                    NOW - 2000,
                    &[("SSID", "HomeNet"), ("BSSID", "02:00:00:00:00:01")],
                )]),
            },
        ];
        let report = build(
            &[("recovery.jsonl", Ok(journal.into_bytes()))],
            &system,
            Some(Protection::Active),
            NOW,
            MOSCOW,
        );
        for secret in [
            "HomeNet",
            "192.0.2.10",
            "02:00:00:00:00:01",
            "19984723346456576",
        ] {
            assert!(!report.contains(secret), "{secret}");
        }
        let fixed: Vec<String> = Event::ALL.iter().map(|e| label(*e).to_owned()).collect();
        let lines = rows(&report);
        assert_eq!(lines.len(), 4);
        for row in lines {
            let (time, text) = row.split_once("  ").unwrap();
            assert_eq!(time.len(), "2026-11-20 13:00:00.000 +03:00".len(), "{row}");
            assert!(
                fixed.iter().any(|l| l == text)
                    || text.starts_with("NCSI 4042 · Wi-Fi IPv4 · Capability=")
                    || text.starts_with("WLAN "),
                "{row}"
            );
        }
        assert!(report.contains("NCSI 4042 · Wi-Fi IPv4 · Capability=2"));
        assert!(report.contains("Защита: блокировка прямого выхода установлена"));
    }

    #[test]
    fn ncsi_4042_only_for_wifi_ipv4_with_capability_up_to_two() {
        let wifi_luid = (71u64 << 48).to_string();
        let ethernet_luid = (6u64 << 48).to_string();
        let cases = [
            (
                vec![
                    ("Family", "0"),
                    ("Capability", "0"),
                    ("IfLuid", wifi_luid.as_str()),
                ],
                true,
            ),
            (
                vec![
                    ("Family", "0"),
                    ("Capability", "1"),
                    ("IfLuid", wifi_luid.as_str()),
                ],
                true,
            ),
            (
                vec![
                    ("Family", "1"),
                    ("Capability", "2"),
                    ("IfLuid", wifi_luid.as_str()),
                ],
                false,
            ),
            (
                vec![
                    ("Family", "0"),
                    ("Capability", "3"),
                    ("IfLuid", wifi_luid.as_str()),
                ],
                false,
            ),
            (
                vec![
                    ("Family", "0"),
                    ("Capability", "2"),
                    ("IfLuid", ethernet_luid.as_str()),
                ],
                false,
            ),
            (
                vec![
                    ("Family", "0"),
                    ("Capability", "2"),
                    ("IfLuid", "not a number"),
                ],
                false,
            ),
            (
                vec![("Capability", "2"), ("IfLuid", wifi_luid.as_str())],
                false,
            ),
        ];
        for (data, shown) in cases {
            let log = SystemLog {
                name: "NCSI".into(),
                events: Some(vec![event(4042, NOW - 1, &data)]),
            };
            assert_eq!(
                rows(&build(&[], &[log], None, NOW, MOSCOW)).len(),
                usize::from(shown),
                "{data:?}"
            );
        }
    }

    #[test]
    fn notes_for_unreadable_logs_and_the_2500_limit() {
        let many: Vec<SystemEvent> = (0..2501)
            .map(|i| event(8003, NOW - 10_000 + i, &[]))
            .collect();
        let system = [
            SystemLog {
                name: "Microsoft-Windows-WLAN-AutoConfig/Operational".into(),
                events: Some(many),
            },
            SystemLog {
                name: "Microsoft-Windows-Dhcp-Client/Admin".into(),
                events: None,
            },
        ];
        let logs = [
            (
                "recovery.jsonl.previous",
                Err(io::ErrorKind::PermissionDenied.into()),
            ),
            ("recovery.jsonl", missing()),
        ];
        let report = build(&logs, &system, None, NOW, MOSCOW);
        assert!(report.contains("Недоступен журнал приложения (recovery.jsonl.previous)."));
        assert!(!report.contains("(recovery.jsonl)."));
        assert!(report.contains(
            "Для Microsoft-Windows-WLAN-AutoConfig/Operational показаны последние 2500 событий."
        ));
        assert!(report.contains("Не удалось прочитать Microsoft-Windows-Dhcp-Client/Admin."));
        let lines = rows(&report);
        assert_eq!(lines.len(), 2500);
        // The oldest of the 2501 is the one left out.
        assert!(lines[0].starts_with("2026-11-20 14:59:50.001 +03:00"));
    }

    #[test]
    fn keeps_only_the_last_seven_days_up_to_now() {
        let week = DAYS * 86_400_000;
        let journal = [NOW - week - 1, NOW - week, NOW, NOW + 1]
            .into_iter()
            .map(|t| line(Event::FeedbackMark, 0.0, t))
            .collect::<String>();
        let report = build(
            &[("recovery.jsonl", Ok(journal.into_bytes()))],
            &[],
            None,
            NOW,
            MOSCOW,
        );
        assert_eq!(rows(&report).len(), 2);
    }

    #[test]
    fn each_row_uses_the_offset_of_its_own_instant() {
        // New York before and after the switch to standard time on 2026-11-01 06:00 UTC.
        let switch = 1_793_512_800_000;
        let new_york = |t: Millis| if t < switch { -240 } else { -300 };
        let journal = line(Event::SessionOn, 0.0, switch - 3_600_000)
            + &line(Event::SessionOff, 0.0, switch + 3_600_000);
        let report = build(
            &[("recovery.jsonl", Ok(journal.into_bytes()))],
            &[],
            None,
            switch + 86_400_000,
            &new_york,
        );
        assert_eq!(
            rows(&report),
            [
                "2026-11-01 01:00:00.000 -04:00  Начато включение защиты",
                "2026-11-01 02:00:00.000 -05:00  Зарегистрирована отметка Off",
            ]
        );
    }
}
