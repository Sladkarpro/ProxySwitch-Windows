//! First-run owner setup and legacy migration helpers (task 4.5).

use crate::pipe::{PipeClient, SERVICE_NAME};
use proxyswitch_core::ipc::Command;
use proxyswitch_core::settings;
use proxyswitch_core::win::dpapi;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UiState {
    pub first_run_done: bool,
    /// Tray notifications about a lost and restored tunnel; written only when turned off.
    #[serde(skip_serializing_if = "is_true")]
    pub notifications: bool,
    /// Fields of other versions survive a change made by this one.
    #[serde(flatten)]
    pub other: serde_json::Map<String, serde_json::Value>,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            first_run_done: false,
            notifications: true,
            other: Default::default(),
        }
    }
}

fn is_true(value: &bool) -> bool {
    *value
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationInfo {
    pub owner_sid: String,
    pub legacy_root: String,
}

pub fn load_ui_state(path: &Path) -> UiState {
    std::fs::read(path)
        .ok()
        .and_then(|b| {
            let clean = b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&b);
            serde_json::from_slice(clean).ok()
        })
        .unwrap_or_default()
}

pub fn save_ui_state(path: &Path, state: &UiState) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(state).map_err(io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(tmp, path)
}

pub fn read_migration(path: &Path) -> Option<MigrationInfo> {
    let bytes = std::fs::read(path).ok()?;
    let clean = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    serde_json::from_slice(clean).ok()
}

pub fn setup_local_state(ui_state_path: &Path) -> io::Result<()> {
    let mut state = load_ui_state(ui_state_path);
    if !state.first_run_done {
        state.first_run_done = true;
        save_ui_state(ui_state_path, &state)?;
    }
    Ok(())
}

pub fn set_notifications(ui_state_path: &Path, enabled: bool) -> io::Result<()> {
    let mut state = load_ui_state(ui_state_path);
    state.notifications = enabled;
    save_ui_state(ui_state_path, &state)
}

pub fn migrate_legacy_password(legacy_root: &Path) -> Result<(), String> {
    let legacy_settings = legacy_root.join("private").join("settings.json");
    let bytes = std::fs::read(&legacy_settings)
        .map_err(|_| "Не найден прежний settings.json для переноса пароля.".to_owned())?;
    let legacy = settings::read_legacy(&bytes).map_err(|e| e.to_string())?;
    if legacy.password_blob.trim().is_empty() {
        return Err("В прежнем settings.json нет пароля прокси.".into());
    }
    let secret = dpapi::decode_legacy_password(&legacy.password_blob).map_err(|e| e.to_string())?;
    let mut client = PipeClient::connect_default()?;
    client.verify_service_pid(SERVICE_NAME)?;
    client.request(Command::MigratePassword { value: secret })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn first_run_preserves_migration_info_and_existing_local_state() {
        let root =
            std::env::temp_dir().join(format!("proxyswitch-firstrun-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let legacy = root.join("legacy");
        let legacy_priv = legacy.join("private");
        let local = root.join("local");
        std::fs::create_dir_all(&legacy_priv).unwrap();
        std::fs::write(legacy_priv.join("settings.json"), b"{}").unwrap();
        assert_eq!(
            migrate_legacy_password(&legacy).unwrap_err(),
            "В прежнем settings.json нет пароля прокси."
        );

        let sid = "S-1-5-21-1000000000-2000000000-3000000000-1001";
        let mig = root.join("migration.json");
        std::fs::write(
            &mig,
            serde_json::to_vec(&json!({"ownerSid": sid, "legacyRoot": legacy})).unwrap(),
        )
        .unwrap();

        let migration = read_migration(&mig).unwrap();
        assert_eq!(migration.owner_sid, sid);
        assert_eq!(Path::new(&migration.legacy_root), legacy);

        let ui_json = local.join("ui.json");
        setup_local_state(&ui_json).unwrap();
        let state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&ui_json).unwrap()).unwrap();
        assert_eq!(state, json!({"firstRunDone": true}));
        let existing = br#"{"firstRunDone":true,"legacyField":"value"}"#;
        std::fs::write(&ui_json, existing).unwrap();
        setup_local_state(&ui_json).unwrap();
        assert_eq!(std::fs::read(&ui_json).unwrap(), existing);

        let saved = || -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(&ui_json).unwrap()).unwrap()
        };
        assert!(load_ui_state(&ui_json).notifications);
        set_notifications(&ui_json, false).unwrap();
        assert_eq!(
            saved(),
            json!({"firstRunDone": true, "notifications": false, "legacyField": "value"})
        );
        assert!(!load_ui_state(&ui_json).notifications);
        set_notifications(&ui_json, true).unwrap();
        assert_eq!(
            saved(),
            json!({"firstRunDone": true, "legacyField": "value"})
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
