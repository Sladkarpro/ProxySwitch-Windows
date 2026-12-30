//! Durable intent, last routing mode, boot protection and reversible host changes in state.json.

use proxyswitch_core::Millis;
use proxyswitch_core::ipc::{ConnectMode, Desired};
use proxyswitch_core::journal::{format_utc, parse_utc};
use proxyswitch_core::supervisor::{LeaseRepair, Persisted};
use serde::{Deserialize, Serialize};
use std::fs::{File, TryLockError};
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
use windows::core::PCWSTR;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    pub format: u32,
    pub desired: Desired,
    #[serde(default)]
    pub routing_mode: ConnectMode,
    #[serde(default)]
    pub boot_armed: bool,
    pub generation: u64,
    pub lease_repairs: Vec<LeaseEntry>,
    /// Adapters ProxySwitch disabled (`happ-xray`), re-enabled by Off.
    pub disabled_adapters: Vec<String>,
    /// Hyper-V firewall rules ProxySwitch added, removed by Off.
    pub hyper_v_rules: Vec<String>,
    pub updated_utc: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseEntry {
    pub luid: u64,
    pub utc: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Loaded {
    Missing,
    Damaged,
    Ok(State),
}

impl State {
    pub fn needs_restore(&self) -> bool {
        !self.disabled_adapters.is_empty() || !self.hyper_v_rules.is_empty()
    }

    pub fn merge_recovery(&mut self, previous: &Self) {
        for name in &previous.disabled_adapters {
            if !self
                .disabled_adapters
                .iter()
                .any(|a| a.eq_ignore_ascii_case(name))
            {
                self.disabled_adapters.push(name.clone());
            }
        }
        for rule in &previous.hyper_v_rules {
            if !self.hyper_v_rules.contains(rule) {
                self.hyper_v_rules.push(rule.clone());
            }
        }
    }

    /// The supervisor's part; `None` for a state the supervisor would call damaged.
    pub fn persisted(&self) -> Option<Persisted> {
        let lease_repairs = self
            .lease_repairs
            .iter()
            .map(|l| {
                Some(LeaseRepair {
                    luid: l.luid,
                    utc: parse_utc(&l.utc)?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Persisted {
            desired: self.desired,
            routing_mode: self.desired.routing_mode_or(self.routing_mode),
            generation: self.generation,
            lease_repairs,
        })
    }

    /// Off after `previous`: a new generation, the lists Off still has to undo kept.
    pub fn off(previous: Option<&State>, now: Millis) -> State {
        State {
            format: 1,
            desired: Desired::Off,
            boot_armed: previous.is_some_and(|s| s.boot_armed),
            routing_mode: previous.map_or(ConnectMode::Normal, |s| {
                s.desired.routing_mode_or(s.routing_mode)
            }),
            generation: previous.map_or(0, |p| p.generation.saturating_add(1)),
            lease_repairs: previous
                .map(|p| p.lease_repairs.clone())
                .unwrap_or_default(),
            disabled_adapters: previous
                .map(|p| p.disabled_adapters.clone())
                .unwrap_or_default(),
            hyper_v_rules: previous
                .map(|p| p.hyper_v_rules.clone())
                .unwrap_or_default(),
            updated_utc: format_utc(now),
        }
    }
}

/// Serializes intent and recovery records in one file. No system operation runs under this lock.
pub struct Store {
    path: PathBuf,
    current: Mutex<State>,
}

impl Store {
    pub fn new(path: PathBuf, initial: State) -> Self {
        Self {
            path,
            current: Mutex::new(initial),
        }
    }

    pub fn snapshot(&self) -> State {
        self.current
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn record_boot_policy(&self) -> io::Result<()> {
        if !self.snapshot().boot_armed {
            self.update(|s| s.boot_armed = true)?;
        }
        Ok(())
    }

    pub fn update(&self, edit: impl FnOnce(&mut State)) -> io::Result<()> {
        let mut current = self
            .current
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *current = update_saved(&self.path, &current, edit)?;
        Ok(())
    }

    pub fn save_intent(&self, intent: &Persisted, now: Millis) -> io::Result<()> {
        self.update(|state| {
            state.desired = intent.desired;
            state.routing_mode = intent.routing_mode;
            state.generation = intent.generation;
            state.lease_repairs = intent
                .lease_repairs
                .iter()
                .map(|l| LeaseEntry {
                    luid: l.luid,
                    utc: format_utc(l.utc),
                })
                .collect();
            state.updated_utc = format_utc(now);
        })
    }
}

/// The service and the standalone Off process must preserve each other's recovery records.
/// The lock file survives renames of state.json. A process exit releases its lock automatically.
pub fn update_saved(
    path: &Path,
    fallback: &State,
    edit: impl FnOnce(&mut State),
) -> io::Result<State> {
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(suffixed(path, ".lock"))?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(err) => return Err(err.into()),
        }
    }
    let mut next = match try_load(path)? {
        Loaded::Ok(state) => state,
        Loaded::Missing => fallback.clone(),
        Loaded::Damaged => {
            std::fs::copy(path, suffixed(path, ".damaged"))?;
            fallback.clone()
        }
    };
    edit(&mut next);
    save(path, &next)?;
    Ok(next)
}

pub fn parse(bytes: &[u8]) -> Option<State> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let state: State = serde_json::from_slice(bytes).ok()?;
    let valid =
        state.format == 1 && state.desired != Desired::Unknown && state.persisted().is_some();
    valid.then_some(state)
}

pub fn load(path: &Path) -> Loaded {
    try_load(path).unwrap_or(Loaded::Damaged)
}

pub fn try_load(path: &Path) -> io::Result<Loaded> {
    match std::fs::read(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Loaded::Missing),
        Err(e) => Err(e),
        Ok(bytes) => Ok(parse(&bytes).map_or(Loaded::Damaged, Loaded::Ok)),
    }
}

pub fn save(path: &Path, state: &State) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(state).map_err(io::Error::other)?;
    write_atomic(path, &bytes)
}

/// Keeps a damaged file beside the new one as `<name>.damaged` for recovery.
pub fn keep_damaged(path: &Path) -> io::Result<()> {
    move_replace(path, &suffixed(path, ".damaged"))
}

/// A temporary file flushed to disk, then `MoveFileExW` with `MOVEFILE_WRITE_THROUGH`, so a
/// crash leaves either the old or the new content (plan, task 3.8).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = suffixed(path, ".tmp");
    let mut file = File::create(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    move_replace(&temporary, path)
}

fn move_replace(from: &Path, to: &Path) -> io::Result<()> {
    let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<u16>>();
    let (from, to) = (wide(from), wide(to));
    // SAFETY: both paths are NUL-terminated and live through the call.
    unsafe {
        MoveFileExW(
            PCWSTR(from.as_ptr()),
            PCWSTR(to.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    }
    .map_err(io::Error::from)
}

pub(crate) fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Millis = 1_795_176_000_000;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("proxyswitch-state-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn normal() -> State {
        State {
            format: 1,
            desired: Desired::Normal,
            routing_mode: ConnectMode::Normal,
            boot_armed: false,
            generation: 4,
            lease_repairs: vec![LeaseEntry {
                luid: 3,
                utc: format_utc(NOW - 1000),
            }],
            disabled_adapters: vec!["happ-xray".into()],
            hyper_v_rules: vec![],
            updated_utc: format_utc(NOW - 1000),
        }
    }

    #[test]
    fn matches_the_plan_format() {
        let text = String::from_utf8(serde_json::to_vec(&normal()).unwrap()).unwrap();
        assert!(
            text.starts_with(
                r#"{"format":1,"desired":"normal","routingMode":"normal","bootArmed":false,"generation":4,"leaseRepairs":[{"luid":3,"utc":""#
            ),
            "{text}"
        );
        assert!(
            text.contains(r#""disabledAdapters":["happ-xray"],"hyperVRules":[],"updatedUtc":""#),
            "{text}"
        );
        let persisted = normal().persisted().unwrap();
        assert_eq!(
            persisted.lease_repairs,
            [LeaseRepair {
                luid: 3,
                utc: NOW - 1000
            }]
        );
    }

    #[test]
    fn legacy_payment_mode_survives_manual_off_and_disk_roundtrip() {
        let mut legacy = serde_json::to_value(normal()).unwrap();
        legacy.as_object_mut().unwrap().remove("routingMode");
        legacy.as_object_mut().unwrap().remove("bootArmed");
        legacy["desired"] = serde_json::json!("payment");
        let mut old: State = serde_json::from_value(legacy).unwrap();
        assert!(!old.boot_armed);
        old.boot_armed = true;
        let direct = State::off(Some(&old), NOW);
        let decoded: State = serde_json::from_slice(&serde_json::to_vec(&direct).unwrap()).unwrap();
        assert_eq!(decoded.desired, Desired::Off);
        assert!(decoded.boot_armed);
        assert_eq!(
            decoded.persisted().unwrap().routing_mode,
            ConnectMode::Payment
        );
        assert_eq!(
            State::off(Some(&decoded), NOW).routing_mode,
            ConnectMode::Payment
        );
    }

    #[test]
    fn off_raises_the_generation_and_keeps_what_off_must_undo() {
        let off = State::off(Some(&normal()), NOW);
        assert_eq!(
            (off.desired, off.generation, off.updated_utc.as_str()),
            (Desired::Off, 5, "2026-11-20T12:00:00.0000000Z")
        );
        assert_eq!(
            (off.disabled_adapters, off.lease_repairs.len()),
            (vec!["happ-xray".to_owned()], 1)
        );
        assert_eq!(State::off(None, NOW).generation, 0);
    }

    #[test]
    fn damaged_forms() {
        let good = serde_json::to_vec(&normal()).unwrap();
        assert!(parse(&good).is_some());
        let mut bom = b"\xEF\xBB\xBF".to_vec();
        bom.extend(&good);
        assert!(parse(&bom).is_some());
        for bad in [
            &b"{}"[..],
            b"not json",
            br#"{"format":2,"desired":"off","generation":0,"leaseRepairs":[],"disabledAdapters":[],"hyperVRules":[],"updatedUtc":""}"#,
            br#"{"format":1,"desired":"unknown","generation":0,"leaseRepairs":[],"disabledAdapters":[],"hyperVRules":[],"updatedUtc":""}"#,
            br#"{"format":1,"desired":"off","generation":0,"leaseRepairs":[{"luid":1,"utc":"yesterday"}],"disabledAdapters":[],"hyperVRules":[],"updatedUtc":""}"#,
        ] {
            assert_eq!(parse(bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn atomic_save_load_and_keep_damaged() {
        let dir = temp_dir("save");
        let path = dir.join("state.json");
        assert_eq!(load(&path), Loaded::Missing);
        save(&path, &normal()).unwrap();
        assert_eq!(load(&path), Loaded::Ok(normal()));
        assert!(!dir.join("state.json.tmp").exists());
        std::fs::write(&path, b"{broken").unwrap();
        assert_eq!(load(&path), Loaded::Damaged);
        keep_damaged(&path).unwrap();
        assert_eq!(
            std::fs::read(dir.join("state.json.damaged")).unwrap(),
            b"{broken"
        );
        assert_eq!(load(&path), Loaded::Missing);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn intent_and_recovery_records_survive_separate_writers() {
        let dir = temp_dir("intent-and-recovery");
        let path = dir.join("state.json");
        let initial = State::off(None, NOW);
        let service = Store::new(path.clone(), initial.clone());
        let mut intent = normal().persisted().unwrap();
        service.save_intent(&intent, NOW).unwrap();
        service
            .update(|s| s.disabled_adapters.push("happ-xray".into()))
            .unwrap();
        intent.desired = Desired::Off;
        service.save_intent(&intent, NOW + 1).unwrap();
        let Loaded::Ok(after_off) = load(&path) else {
            panic!("saved Off")
        };
        assert_eq!(after_off.desired, Desired::Off);
        assert_eq!(after_off.disabled_adapters, ["happ-xray"]);
        update_saved(&path, &initial, |s| {
            s.generation = 27;
        })
        .unwrap();
        service
            .update(|s| s.hyper_v_rules.push("ProxySwitchSvc-vm".into()))
            .unwrap();
        let final_state = service.snapshot();
        assert_eq!(final_state.generation, 27);
        assert_eq!(final_state.disabled_adapters, ["happ-xray"]);
        assert_eq!(final_state.hyper_v_rules, ["ProxySwitchSvc-vm"]);
        assert_eq!(load(&path), Loaded::Ok(final_state));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_disk_update_keeps_previous_state_and_recovery_evidence() {
        let dir = temp_dir("failed-intent");
        let path = dir.join("state.json");
        let store = Store::new(path.clone(), normal());
        save(&path, &normal()).unwrap();
        std::fs::create_dir(suffixed(&path, ".tmp")).unwrap();
        assert!(
            store
                .update(|s| {
                    s.desired = Desired::Off;
                    s.disabled_adapters.clear();
                })
                .is_err()
        );
        assert_eq!(store.snapshot(), normal());
        assert_eq!(load(&path), Loaded::Ok(normal()));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
