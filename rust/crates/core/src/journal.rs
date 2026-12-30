//! `recovery.jsonl`: one line `{"utc":"<ISO 8601, format o>","event":"<name>","seconds":<2 places>}`
//! per event, as `Write-RecoveryEvent` writes it (`ProxySwitch.ps1:784-797`). Only the service
//! writes, so the cross-process mutex of the PowerShell version is not needed.

use crate::Millis;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// `-gt 1MB` in PowerShell: a file of exactly 1 MiB is not rotated yet.
pub const ROTATE_ABOVE: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestartReason {
    pub reason: &'static str,
    pub previous_interface: Option<u32>,
    pub next_interface: u32,
}

/// The `ValidateSet` of `Write-RecoveryEvent` plus `protection-ready`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    SessionOn,
    SessionOff,
    UplinkUnavailable,
    UplinkRestored,
    RestartStart,
    RestartReady,
    RestartFailed,
    ProbeWaiting,
    ProbeChecking,
    ProbeRetrying,
    ProbeVerified,
    RestorePartial,
    DhcpRenewStart,
    DhcpRenewReturned,
    DhcpRenewUnconfirmed,
    FeedbackMark,
    ActionOn,
    ActionOff,
    ActionPayment,
    ActionReconnect,
    ActionProfileNy,
    ActionProfileStandard,
    ActionFailed,
    ProtectionReady,
    StopWithoutUplink,
    ProbeEndpointFailed,
}

impl Event {
    pub const ALL: [Self; 26] = [
        Self::SessionOn,
        Self::SessionOff,
        Self::UplinkUnavailable,
        Self::UplinkRestored,
        Self::RestartStart,
        Self::RestartReady,
        Self::RestartFailed,
        Self::ProbeWaiting,
        Self::ProbeChecking,
        Self::ProbeRetrying,
        Self::ProbeVerified,
        Self::RestorePartial,
        Self::DhcpRenewStart,
        Self::DhcpRenewReturned,
        Self::DhcpRenewUnconfirmed,
        Self::FeedbackMark,
        Self::ActionOn,
        Self::ActionOff,
        Self::ActionPayment,
        Self::ActionReconnect,
        Self::ActionProfileNy,
        Self::ActionProfileStandard,
        Self::ActionFailed,
        Self::ProtectionReady,
        Self::StopWithoutUplink,
        Self::ProbeEndpointFailed,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::SessionOn => "session-on",
            Self::SessionOff => "session-off",
            Self::UplinkUnavailable => "uplink-unavailable",
            Self::UplinkRestored => "uplink-restored",
            Self::RestartStart => "restart-start",
            Self::RestartReady => "restart-ready",
            Self::RestartFailed => "restart-failed",
            Self::ProbeWaiting => "probe-waiting",
            Self::ProbeChecking => "probe-checking",
            Self::ProbeRetrying => "probe-retrying",
            Self::ProbeVerified => "probe-verified",
            Self::RestorePartial => "restore-partial",
            Self::DhcpRenewStart => "dhcp-renew-start",
            Self::DhcpRenewReturned => "dhcp-renew-returned",
            Self::DhcpRenewUnconfirmed => "dhcp-renew-unconfirmed",
            Self::FeedbackMark => "feedback-mark",
            Self::ActionOn => "action-On",
            Self::ActionOff => "action-Off",
            Self::ActionPayment => "action-Payment",
            Self::ActionReconnect => "action-Reconnect",
            Self::ActionProfileNy => "action-ProfileNY",
            Self::ActionProfileStandard => "action-ProfileStandard",
            Self::ActionFailed => "action-failed",
            Self::ProtectionReady => "protection-ready",
            Self::StopWithoutUplink => "engine-stop-no-uplink",
            Self::ProbeEndpointFailed => "probe-endpoint-failed",
        }
    }

    /// PowerShell's hashtable lookup ignores case, so does this.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|e| e.name().eq_ignore_ascii_case(name))
    }
}

pub fn line(event: Event, seconds: f64, now: Millis) -> String {
    format!("{}\r\n", entry(event, seconds, now))
}

fn entry(event: Event, seconds: f64, now: Millis) -> serde_json::Value {
    serde_json::json!({
        "utc": format_utc(now),
        "event": event.name(),
        "seconds": (seconds * 100.0).round() / 100.0,
    })
}

pub fn append_probe_failure(
    path: &Path,
    endpoint: &str,
    reason: &str,
    seconds: f64,
    now: Millis,
) -> bool {
    let mut record = entry(Event::ProbeEndpointFailed, seconds, now);
    record["endpoint"] = endpoint.into();
    record["reason"] = reason.into();
    append_line(path, &format!("{record}\r\n"))
}

pub fn append_restart(path: &Path, restart: RestartReason, now: Millis) -> bool {
    let mut record = entry(Event::RestartStart, 0.0, now);
    record["reason"] = restart.reason.into();
    record["previousInterface"] = restart.previous_interface.into();
    record["nextInterface"] = restart.next_interface.into();
    append_line(path, &format!("{record}\r\n"))
}

pub fn append(path: &Path, event: Event, seconds: f64, now: Millis) -> bool {
    append_line(path, &line(event, seconds, now))
}

pub struct JournalWriter {
    path: PathBuf,
    file: Option<File>,
    current_size: u64,
}

impl JournalWriter {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            file: None,
            current_size: 0,
        }
    }

    pub fn append(&mut self, event: Event, seconds: f64, now: Millis) -> bool {
        self.write_record(&line(event, seconds, now))
    }

    pub fn append_restart(&mut self, restart: RestartReason, now: Millis) -> bool {
        let mut record = entry(Event::RestartStart, 0.0, now);
        record["reason"] = restart.reason.into();
        record["previousInterface"] = restart.previous_interface.into();
        record["nextInterface"] = restart.next_interface.into();
        self.write_record(&format!("{record}\r\n"))
    }

    pub fn append_probe_failure(
        &mut self,
        endpoint: &str,
        reason: &str,
        seconds: f64,
        now: Millis,
    ) -> bool {
        let mut record = entry(Event::ProbeEndpointFailed, seconds, now);
        record["endpoint"] = endpoint.into();
        record["reason"] = reason.into();
        self.write_record(&format!("{record}\r\n"))
    }

    fn write_record(&mut self, record: &str) -> bool {
        if self.current_size > ROTATE_ABOVE {
            self.file = None;
            let mut previous = self.path.as_os_str().to_owned();
            previous.push(".previous");
            if std::fs::rename(&self.path, previous).is_err() {
                return false;
            }
            self.current_size = 0;
        }
        if self.file.is_none() {
            if std::fs::metadata(&self.path).is_ok_and(|m| m.len() > ROTATE_ABOVE) {
                let mut previous = self.path.as_os_str().to_owned();
                previous.push(".previous");
                if std::fs::rename(&self.path, previous).is_err() {
                    return false;
                }
            }
            let Ok(opened) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
            else {
                return false;
            };
            self.current_size = opened.metadata().map_or(0, |m| m.len());
            self.file = Some(opened);
        }
        let bytes = record.as_bytes();
        let Some(file) = self.file.as_mut() else {
            return false;
        };
        if file.write_all(bytes).is_err() {
            self.file = None;
            return false;
        }
        self.current_size = self.current_size.saturating_add(bytes.len() as u64);
        true
    }
}

fn append_line(path: &Path, record: &str) -> bool {
    static WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = WRITER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let write = || -> std::io::Result<()> {
        if std::fs::metadata(path).is_ok_and(|m| m.len() > ROTATE_ABOVE) {
            let mut previous = path.as_os_str().to_owned();
            previous.push(".previous");
            std::fs::rename(path, previous)?;
        }
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        file.write_all(record.as_bytes())
    };
    write().is_ok()
}

/// `[DateTime]::UtcNow.ToString('o')`: seven fraction digits, `Z`.
pub fn format_utc(ms: Millis) -> String {
    let (y, mo, d, h, mi, s, frac) = civil(ms as i64);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{frac:03}0000Z")
}

/// ISO 8601 with a fraction of any length and `Z` or `±HH:MM`, as `[DateTimeOffset]::Parse`
/// reads the lines of both versions. Times before 1970 are rejected.
pub fn parse_utc(text: &str) -> Option<Millis> {
    let digits = |from: usize, len: usize| -> Option<i64> {
        let part = text.get(from..from + len)?;
        part.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    let b = text.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let (y, mo, d) = (digits(0, 4)?, digits(5, 2)?, digits(8, 2)?);
    let (h, mi, s) = (digits(11, 2)?, digits(14, 2)?, digits(17, 2)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    let mut rest = &text[19..];
    let mut ms = 0;
    if let Some(fraction) = rest.strip_prefix('.') {
        let len = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if len == 0 {
            return None;
        }
        let first3 = format!("{:0<3}", &fraction[..len.min(3)]);
        ms = first3.parse::<i64>().ok()?;
        rest = &fraction[len..];
    }
    let offset_min = match rest.as_bytes() {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let minutes = digits(text.len() - 5, 2)? * 60 + digits(text.len() - 2, 2)?;
            if *sign == b'-' { -minutes } else { minutes }
        }
        _ => return None,
    };
    let total = (days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s) * 1000 + ms
        - offset_min * 60_000;
    u64::try_from(total).ok()
}

/// Year, month, day, hour, minute, second and millisecond of Unix milliseconds (UTC, or
/// local after adding the offset).
pub fn civil(ms: i64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let days = ms.div_euclid(86_400_000);
    let of_day = ms.rem_euclid(86_400_000);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    let secs = of_day / 1000;
    (
        year,
        month,
        day,
        (secs / 3600) as u32,
        (secs / 60 % 60) as u32,
        (secs % 60) as u32,
        (of_day % 1000) as u32,
    )
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::JOURNAL_EVENTS;
    use serde_json::Value;

    // 2026-11-20T10:00:00.250Z
    const NOW: Millis = 1_795_168_800_250;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("proxyswitch-journal-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn persisted_event_names_are_stable() {
        let names: Vec<_> = JOURNAL_EVENTS
            .lines()
            .map(|line| line.split_once('\t').unwrap().0)
            .collect();
        let rust: Vec<&str> = Event::ALL.iter().map(|e| e.name()).collect();
        assert_eq!(rust, names);
        for event in Event::ALL {
            assert_eq!(Event::from_name(&event.name().to_uppercase()), Some(event));
        }
    }

    // ps: records only event, UTC time and elapsed seconds
    #[test]
    fn records_only_event_utc_time_and_seconds() {
        let text = line(Event::RestartReady, 12.346, NOW);
        assert!(text.ends_with("\r\n"));
        let entry: Value = serde_json::from_str(text.trim_end()).unwrap();
        let mut keys: Vec<&str> = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort();
        assert_eq!(keys, ["event", "seconds", "utc"]);
        assert_eq!(entry["event"], "restart-ready");
        assert_eq!(entry["seconds"], 12.35);
        assert_eq!(entry["utc"], "2026-11-20T10:00:00.2500000Z");
        assert_eq!(parse_utc(entry["utc"].as_str().unwrap()), Some(NOW));
    }

    // ps: does not interrupt recovery if the log directory is unavailable
    #[test]
    fn a_missing_directory_only_returns_false() {
        let path = temp_dir("missing").join("missing").join("recovery.jsonl");
        assert!(!append(&path, Event::UplinkUnavailable, 0.0, NOW));
    }

    #[test]
    fn rotates_above_one_mebibyte_into_previous() {
        let dir = temp_dir("rotate");
        let path = dir.join("recovery.jsonl");
        let previous = dir.join("recovery.jsonl.previous");
        std::fs::write(&path, vec![b'x'; ROTATE_ABOVE as usize]).unwrap();
        std::fs::write(&previous, b"old previous").unwrap();
        assert!(append(&path, Event::SessionOn, 0.0, NOW));
        assert_eq!(std::fs::read(&previous).unwrap(), b"old previous");
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"y")
            .unwrap();
        let rotated_len = std::fs::metadata(&path).unwrap().len();
        assert!(append(&path, Event::SessionOff, 0.0, NOW));
        assert_eq!(std::fs::metadata(&previous).unwrap().len(), rotated_len);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            line(Event::SessionOff, 0.0, NOW)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn journal_writer_reuses_handle_and_rotates_above_limit() {
        let dir = temp_dir("writer-rotate");
        let path = dir.join("recovery.jsonl");
        let previous = dir.join("recovery.jsonl.previous");
        std::fs::write(&path, vec![b'x'; ROTATE_ABOVE as usize]).unwrap();

        let mut writer = JournalWriter::new(path.clone());
        assert!(writer.append(Event::SessionOn, 0.0, NOW));
        assert!(!previous.exists());
        assert!(writer.append(Event::SessionOff, 0.0, NOW + 1));
        assert!(previous.exists());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            line(Event::SessionOff, 0.0, NOW + 1)
        );
        drop(writer);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn utc_round_trip_and_powershell_forms() {
        for ms in [
            0,
            NOW,
            951_782_400_000,   /* 2000-02-29 */
            4_102_444_799_999, /* 2099-12-31 */
        ] {
            assert_eq!(parse_utc(&format_utc(ms)), Some(ms), "{ms}");
        }
        assert_eq!(parse_utc("2026-11-20T10:00:00Z"), Some(NOW - 250));
        assert_eq!(parse_utc("2026-11-20T13:00:00.25+03:00"), Some(NOW));
        assert_eq!(parse_utc("2026-11-20T05:00:00.2500000-05:00"), Some(NOW));
        for bad in [
            "",
            "2026-11-20",
            "2026-13-20T10:00:00Z",
            "2026-11-20T10:00:00",
            "2026-11-20T10:00:00.Z",
            "1969-12-31T23:59:59Z",
            "2026-11-20T10:00:00+0300",
        ] {
            assert_eq!(parse_utc(bad), None, "{bad}");
        }
    }
}
