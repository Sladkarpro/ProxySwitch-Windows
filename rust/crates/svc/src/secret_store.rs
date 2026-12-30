//! Machine settings and DPAPI-protected service secret storage (task 3.8).

use crate::state::{suffixed, write_atomic};
use proxyswitch_core::secret::Secret;
use proxyswitch_core::settings::{self, ERR_UNREADABLE, Legacy, Machine, Settings, SettingsError};
use proxyswitch_core::win::dpapi;
use std::io;
use std::path::Path;
use std::time::Duration;

pub fn load_machine(path: &Path) -> Result<Machine, SettingsError> {
    let bytes = std::fs::read(path).map_err(|_| SettingsError(ERR_UNREADABLE))?;
    settings::read_machine(&bytes)
}

pub fn save_machine(path: &Path, machine: &Machine) -> io::Result<()> {
    let bytes = settings::write_machine(machine);
    let backup = suffixed(path, ".bak");
    let previous = match std::fs::read(&backup) {
        Ok(previous) => {
            std::fs::remove_file(&backup)?;
            Some(previous)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if let Err(error) = write_atomic(path, &bytes) {
        if let Some(previous) = previous {
            let _ = write_atomic(&backup, &previous);
        }
        return Err(error);
    }
    let _ = write_atomic(&backup, &bytes);
    Ok(())
}

/// Reads the settings when the service starts; `None` when there are none to restore.
/// An unreadable file is an error: starting without it would drop every profile at the next save.
pub fn load_or_restore_machine(path: &Path) -> Result<Option<Machine>, String> {
    let backup = suffixed(path, ".bak");
    let damaged = match read_patiently(path) {
        Ok(bytes) => {
            if let Ok(machine) = settings::read_machine(&bytes) {
                if std::fs::read(&backup).as_deref().ok() != Some(bytes.as_slice()) {
                    let _ = write_atomic(&backup, &bytes);
                }
                return Ok(Some(machine));
            }
            let _ = std::fs::copy(path, suffixed(path, ".damaged"));
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("Не удалось прочитать {}: {e}", path.display())),
    };
    let bytes = match read_patiently(&backup) {
        Ok(bytes) => bytes,
        Err(e) if !damaged && e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Не удалось прочитать {}: {e}", backup.display())),
    };
    let machine = settings::read_machine(&bytes)
        .map_err(|e| format!("Не удалось прочитать {}: {e}", backup.display()))?;
    write_atomic(path, &bytes)
        .map_err(|e| format!("Не удалось восстановить {}: {e}", path.display()))?;
    Ok(Some(machine))
}

/// An antivirus or a backup program can hold the file for a moment after a boot.
fn read_patiently(path: &Path) -> io::Result<Vec<u8>> {
    for _ in 0..20 {
        match std::fs::read(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                std::thread::sleep(Duration::from_millis(100));
            }
            result => return result,
        }
    }
    std::fs::read(path)
}

/// Validates raw settings JSON from the UI dialog and saves `settings.json` atomically without
/// touching the password.
pub fn update_settings(
    path: &Path,
    owner_sid: &str,
    raw_value: &serde_json::Value,
) -> Result<Machine, String> {
    let existing = match std::fs::read(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("Не удалось прочитать {}: {e}", path.display())),
        Ok(bytes) => Some(settings::read_machine(&bytes).map_err(|e| e.to_string())?),
    };
    let parsed = settings::parse(raw_value).map_err(|e| e.to_string())?;
    let Some(valid) = parsed else {
        return Err(settings::ERR_HOST.to_owned());
    };
    if valid.proxy_type == settings::ProxyType::Tsubasa {
        return Err("Добавьте Tsubasa отдельным профилем с паролем.".into());
    }
    let next_version = existing.as_ref().map_or(1, |m| m.settings_version + 1);
    let sid = existing
        .as_ref()
        .map_or_else(|| owner_sid.to_owned(), |m| m.owner_sid.clone());
    let pending = existing
        .as_ref()
        .is_some_and(|m| m.password_migration_pending);
    let bypass_domains = match raw_value.get("bypassDomains") {
        Some(serde_json::Value::Array(entries)) => {
            let mut raw_domains = Vec::with_capacity(entries.len());
            for entry in entries {
                let text = entry
                    .as_str()
                    .ok_or_else(|| settings::ERR_BYPASS_DOMAIN.to_owned())?;
                raw_domains.push(text.to_owned());
            }
            settings::normalize_bypass_domains(&raw_domains).map_err(|e| e.to_string())?
        }
        _ => existing
            .as_ref()
            .map(|m| m.bypass_domains.clone())
            .unwrap_or_default(),
    };
    let machine = Machine {
        profiles: Default::default(),
        settings_version: next_version,
        owner_sid: sid,
        password_migration_pending: pending,
        bypass_domains,
        settings: Some(valid),
    };
    save_machine(path, &machine).map_err(|e| format!("Не удалось сохранить настройки: {e}"))?;
    Ok(machine)
}

pub fn save_secret(path: &Path, secret: &Secret) -> io::Result<()> {
    write_atomic(path, &protect_password(secret)?)
}

pub fn protect_password(secret: &Secret) -> io::Result<Vec<u8>> {
    match dpapi::protect(secret.expose().as_bytes()) {
        Ok(b) => Ok(b),
        Err(first_err) => {
            // Under LocalSystem (S-1-5-18), user-scope DPAPI needs the systemprofile Protect
            // directory to exist on disk; create it best-effort and retry once.
            if ensure_local_system_protect_dir() {
                dpapi::protect(secret.expose().as_bytes()).map_err(|_| first_err)
            } else {
                Err(first_err)
            }
        }
    }
}

fn ensure_local_system_protect_dir() -> bool {
    let is_system = crate::commands::current_process_sid()
        .is_some_and(|sid| sid.eq_ignore_ascii_case("S-1-5-18"));
    if !is_system {
        return false;
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let dir = std::path::PathBuf::from(root)
        .join("System32")
        .join("config")
        .join("systemprofile")
        .join("AppData")
        .join("Roaming")
        .join("Microsoft")
        .join("Protect");
    std::fs::create_dir_all(&dir).is_ok()
}

pub fn read_secret(path: &Path) -> io::Result<Option<Secret>> {
    match std::fs::read(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
        Ok(blob) => {
            let plain = dpapi::unprotect(&blob)?;
            match String::from_utf8(plain) {
                Ok(text) => Ok(Some(Secret::new(text))),
                Err(utf8_error) => {
                    let valid_error = utf8_error.utf8_error();
                    let mut rejected_bytes = utf8_error.into_bytes();
                    proxyswitch_core::secret::zeroize_vec(&mut rejected_bytes);
                    Err(io::Error::new(io::ErrorKind::InvalidData, valid_error))
                }
            }
        }
    }
}

pub fn delete_secret(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

pub fn remove_cleared_legacy_password(machine: &Machine, path: &Path) -> io::Result<()> {
    let entries = &machine.profiles.entries;
    let cleared = match entries.get(settings::MAIN_PROFILE) {
        Some(profile) => profile.protected.is_none(),
        None => !entries.is_empty() && entries.values().all(|profile| profile.protected.is_none()),
    };
    if cleared { delete_secret(path) } else { Ok(()) }
}

/// After a profile is deleted, `secret.bin` may still hold its password: the first profile takes a
/// copy of that file. The file stays only while one of the remaining profiles has the same copy.
pub fn remove_orphaned_legacy_password(machine: &Machine, path: &Path) -> io::Result<()> {
    let blob = match std::fs::read(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    let in_use = machine.profiles.selected().is_none()
        || machine
            .profiles
            .entries
            .values()
            .any(|profile| profile.protected.as_deref() == Some(blob.as_slice()));
    if in_use { Ok(()) } else { delete_secret(path) }
}

pub fn update_password(
    machine: &Machine,
    settings_path: &Path,
    secret_path: &Path,
    password: Option<&Secret>,
) -> Result<Machine, String> {
    let mut next = machine.clone();
    next.settings_version += 1;
    next.password_migration_pending = false;
    if let Some(profile) = next.profiles.entries.get_mut(&next.profiles.active) {
        profile.protected = password
            .map(protect_password)
            .transpose()
            .map_err(|e| format!("Не удалось обновить пароль: {e}"))?;
        save_machine(settings_path, &next)
            .map_err(|e| format!("Не удалось сохранить настройки: {e}"))?;
        return Ok(next);
    }
    let previous = match std::fs::read(secret_path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("Не удалось прочитать прежний пароль: {e}")),
    };
    match password {
        Some(secret) => save_secret(secret_path, secret),
        None => delete_secret(secret_path),
    }
    .map_err(|e| format!("Не удалось обновить пароль: {e}"))?;
    let result = read_secret(secret_path)
        .map_err(|e| format!("Не удалось повторно прочитать пароль службы: {e}"))
        .and_then(|verified| {
            if verified.as_ref().map(Secret::expose) != password.map(Secret::expose) {
                return Err("Проверка сохранённого пароля не совпала.".into());
            }
            save_machine(settings_path, &next)
                .map_err(|e| format!("Не удалось сохранить настройки: {e}"))
        });
    if let Err(error) = result {
        match previous {
            Some(bytes) => write_atomic(secret_path, &bytes),
            None => delete_secret(secret_path),
        }
        .map_err(|e| format!("{error}. Не удалось восстановить прежний пароль: {e}"))?;
        return Err(error);
    }
    Ok(next)
}

/// Saves the migrated password under the service account, confirms it by reading and decrypting
/// it back, and clears `passwordMigrationPending` in machine `settings.json` (task 3.8).
pub fn migrate_secret(
    secret_path: &Path,
    settings_path: &Path,
    secret: &Secret,
) -> Result<Machine, String> {
    let mut machine = load_machine(settings_path).map_err(|e| e.to_string())?;
    if !machine.password_migration_pending {
        return Ok(machine);
    }
    let Some(profile) = machine.profiles.entries.get_mut(&machine.profiles.active) else {
        return update_password(&machine, settings_path, secret_path, Some(secret));
    };
    profile.protected = Some(
        protect_password(secret).map_err(|e| format!("Не удалось сохранить пароль службы: {e}"))?,
    );
    save_machine(settings_path, &machine)
        .map_err(|e| format!("Не удалось сохранить настройки: {e}"))?;
    machine = load_machine(settings_path).map_err(|e| e.to_string())?;
    let verified = crate::profiles::active_password(&machine, secret_path)
        .map_err(|e| format!("Не удалось повторно прочитать пароль службы: {e}"))?;
    if verified.as_ref().map(Secret::expose) != Some(secret.expose()) {
        return Err("Проверка сохранённого пароля не совпала.".into());
    }
    machine.password_migration_pending = false;
    machine.settings_version += 1;
    save_machine(settings_path, &machine)
        .map_err(|e| format!("Не удалось обновить settings.json: {e}"))?;
    Ok(machine)
}

/// Imports legacy `private\settings.json` into `%ProgramData%\ProxySwitch\settings.json` without
/// copying the password blob (task 5.1). Sets `passwordMigrationPending` when a legacy password exists.
pub fn import_legacy_settings(
    legacy_path: &Path,
    settings_path: &Path,
    owner_sid: &str,
) -> Result<Machine, String> {
    let bytes = std::fs::read(legacy_path)
        .map_err(|e| format!("Не удалось прочитать {}: {e}", legacy_path.display()))?;
    let Legacy {
        settings: parsed,
        password_blob,
    } = settings::read_legacy(&bytes).map_err(|e| e.to_string())?;
    let existing = match std::fs::read(settings_path) {
        Ok(bytes) => Some(settings::read_machine(&bytes).map_err(|e| e.to_string())?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if suffixed(settings_path, ".bak")
                .try_exists()
                .map_err(|e| e.to_string())?
            {
                return Err("Сначала восстановите настройки из резервной копии.".into());
            }
            None
        }
        Err(e) => {
            return Err(format!(
                "Не удалось прочитать {}: {e}",
                settings_path.display()
            ));
        }
    };
    if existing
        .as_ref()
        .is_some_and(|m| !m.profiles.entries.is_empty())
    {
        return Err("Импорт отменён, чтобы не удалить сохранённые профили.".into());
    }
    let existing_version = existing.as_ref().map_or(0, |m| m.settings_version);
    let bypass_domains = existing.map(|m| m.bypass_domains).unwrap_or_default();
    let machine = Machine {
        settings_version: existing_version + 1,
        profiles: Default::default(),
        owner_sid: owner_sid.to_owned(),
        password_migration_pending: !password_blob.trim().is_empty(),
        bypass_domains,
        settings: parsed,
    };
    save_machine(settings_path, &machine)
        .map_err(|e| format!("Не удалось записать {}: {e}", settings_path.display()))?;
    Ok(machine)
}

#[allow(dead_code)]
fn _keep_settings_type(_: Option<Settings>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("proxyswitch-secret-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const SID: &str = "S-1-5-21-1000000000-2000000000-3000000000-1001";

    #[test]
    fn secret_and_migration_round_trip() {
        let dir = temp_dir("migrate");
        let legacy_path = dir.join("legacy-settings.json");
        let settings_path = dir.join("settings.json");
        let secret_path = dir.join("secret.bin");

        let legacy = json!({
            "proxyHost": "192.0.2.10",
            "proxyPort": 8080,
            "proxyType": "http",
            "proxyPassword": "01000000deadbeef"
        });
        std::fs::write(&legacy_path, serde_json::to_vec(&legacy).unwrap()).unwrap();

        let imported = import_legacy_settings(&legacy_path, &settings_path, SID).unwrap();
        assert!(imported.password_migration_pending);
        assert!(imported.settings.is_some());
        let raw = std::fs::read_to_string(&settings_path).unwrap();
        assert!(!raw.contains("deadbeef"));

        let secret = Secret::new("test-пароль".into());
        let migrated = migrate_secret(&secret_path, &settings_path, &secret).unwrap();
        assert!(!migrated.password_migration_pending);
        assert_eq!(
            read_secret(&secret_path).unwrap().unwrap().expose(),
            "test-пароль"
        );
        delete_secret(&secret_path).unwrap();
        assert_eq!(read_secret(&secret_path).unwrap(), None);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_import_preserves_profiles_and_their_only_recoverable_copy() {
        let dir = temp_dir("import-profiles");
        let path = dir.join("settings.json");
        let backup = dir.join("settings.json.bak");
        let legacy = dir.join("legacy.json");
        std::fs::write(&legacy, br#"{"proxyHost":"192.0.2.10"}"#).unwrap();
        let saved = machine_with_profile();
        save_machine(&path, &saved).unwrap();
        assert!(import_legacy_settings(&legacy, &path, SID).is_err());
        assert_eq!(load_machine(&path).unwrap(), saved);
        std::fs::remove_file(&path).unwrap();
        assert!(import_legacy_settings(&legacy, &path, SID).is_err());
        assert!(!path.exists());
        assert_eq!(load_machine(&backup).unwrap(), saved);
        std::fs::write(&path, b"{").unwrap();
        assert!(import_legacy_settings(&legacy, &path, SID).is_err());
        assert_eq!(load_machine(&backup).unwrap(), saved);
        assert_eq!(load_or_restore_machine(&path), Ok(Some(saved)));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_settings_save_rolls_back_legacy_password_changes_and_migration() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = temp_dir("password-rollback");
        let settings = dir.join("settings.json");
        let secret = dir.join("secret.bin");
        let mut machine = machine_with_profile();
        machine.profiles = Default::default();
        machine.password_migration_pending = true;
        save_machine(&settings, &machine).unwrap();
        let holder = std::fs::File::options()
            .read(true)
            .share_mode(0)
            .open(dir.join("settings.json.bak"))
            .unwrap();
        let replacement = Secret::new("replacement".into());
        assert!(migrate_secret(&secret, &settings, &replacement).is_err());
        assert!(!secret.exists());
        save_secret(&secret, &Secret::new("original".into())).unwrap();
        let original = std::fs::read(&secret).unwrap();
        for change in [None, Some(&replacement)] {
            assert!(update_password(&machine, &settings, &secret, change).is_err());
            assert_eq!(std::fs::read(&secret).unwrap(), original);
        }
        assert!(migrate_secret(&secret, &settings, &replacement).is_err());
        assert_eq!(std::fs::read(&secret).unwrap(), original);
        assert_eq!(load_machine(&settings).unwrap(), machine);
        drop(holder);
        let migrated = migrate_secret(&secret, &settings, &replacement).unwrap();
        assert!(!migrated.password_migration_pending);
        assert_eq!(read_secret(&secret).unwrap(), Some(replacement));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn deleting_the_last_owner_of_the_legacy_password_removes_its_file() {
        let dir = temp_dir("orphan");
        let secret_path = dir.join("secret.bin");
        let machine = settings::read_machine(
            &serde_json::to_vec(&json!({
                "settingsVersion": 3, "ownerSid": SID, "proxyHost": "192.0.2.1",
                "profiles": {"active": "Work", "entries": {
                    "Work": {"proxyHost": "192.0.2.1", "proxyType": "http", "proxyPort": 8080,
                        "proxyUser": "", "expectedExitIp": null, "protected": [9, 9]},
                    "мейн": {"proxyHost": "192.0.2.2", "proxyType": "http", "proxyPort": 8080,
                        "proxyUser": "", "expectedExitIp": null, "protected": [1, 2, 3]}
                }}
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(&secret_path, [1, 2, 3]).unwrap();
        remove_orphaned_legacy_password(&machine, &secret_path).unwrap();
        assert!(secret_path.exists());
        let after = crate::profiles::delete(&machine, settings::MAIN_PROFILE, 3).unwrap();
        remove_orphaned_legacy_password(&after, &secret_path).unwrap();
        assert!(!secret_path.exists());
        remove_orphaned_legacy_password(&after, &secret_path).unwrap();

        // Without saved profiles the file is the only copy of the password.
        let single = settings::read_machine(
            &serde_json::to_vec(&json!({"settingsVersion": 1, "ownerSid": SID})).unwrap(),
        )
        .unwrap();
        std::fs::write(&secret_path, [1, 2, 3]).unwrap();
        remove_orphaned_legacy_password(&single, &secret_path).unwrap();
        assert!(secret_path.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn machine_with_profile() -> Machine {
        settings::read_machine(
            &serde_json::to_vec(&json!({
                "settingsVersion": 3, "ownerSid": SID, "proxyHost": "192.0.2.1",
                "profiles": {"active": "Work", "entries": {
                    "Work": {"proxyHost": "192.0.2.1", "proxyType": "http", "proxyPort": 8080,
                        "proxyUser": "", "expectedExitIp": null, "protected": [9, 9]}
                }}
            }))
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn damaged_settings_come_back_from_the_last_save() {
        let dir = temp_dir("restore");
        let path = dir.join("settings.json");
        assert_eq!(load_or_restore_machine(&path), Ok(None));

        let saved = machine_with_profile();
        save_machine(&path, &saved).unwrap();
        // A power loss can leave a file of zeros.
        std::fs::write(&path, [0; 64]).unwrap();
        assert_eq!(load_or_restore_machine(&path), Ok(Some(saved.clone())));
        assert_eq!(load_machine(&path).unwrap(), saved);
        assert_eq!(
            std::fs::read(dir.join("settings.json.damaged")).unwrap(),
            [0; 64]
        );

        std::fs::write(&path, b"{").unwrap();
        std::fs::remove_file(dir.join("settings.json.bak")).unwrap();
        assert!(load_or_restore_machine(&path).is_err());
        std::fs::write(dir.join("settings.json.bak"), b"{").unwrap();
        assert!(load_or_restore_machine(&path).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_settings_are_restored_from_the_backup() {
        let dir = temp_dir("missing");
        let path = dir.join("settings.json");
        let saved = machine_with_profile();
        save_machine(&path, &saved).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(load_or_restore_machine(&path), Ok(Some(saved.clone())));
        assert_eq!(load_machine(&path).unwrap(), saved);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_locked_backup_cannot_undo_a_successful_save_or_cause_a_reset() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = temp_dir("locked-backup");
        let path = dir.join("settings.json");
        let backup = dir.join("settings.json.bak");
        let saved = machine_with_profile();
        save_machine(&path, &saved).unwrap();
        let mut changed = saved.clone();
        changed.profiles = Default::default();
        let holder = std::fs::File::options()
            .read(true)
            .share_mode(1)
            .open(&backup)
            .unwrap();
        assert!(save_machine(&path, &changed).is_err());
        assert_eq!(load_machine(&path).unwrap(), saved);
        drop(holder);
        let holder = std::fs::File::options()
            .read(true)
            .share_mode(0)
            .open(&backup)
            .unwrap();
        std::fs::write(&path, b"{").unwrap();
        assert!(load_or_restore_machine(&path).is_err());
        drop(holder);
        assert_eq!(load_or_restore_machine(&path), Ok(Some(saved)));
        save_machine(&path, &changed).unwrap();
        std::fs::write(&path, b"{").unwrap();
        assert_eq!(load_or_restore_machine(&path), Ok(Some(changed)));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_backup_follows_every_save() {
        let dir = temp_dir("backup");
        let path = dir.join("settings.json");
        let backup = dir.join("settings.json.bak");
        let mut machine = machine_with_profile();
        // Settings written by an older version get a copy at the first start.
        write_atomic(&path, &settings::write_machine(&machine)).unwrap();
        load_or_restore_machine(&path).unwrap();
        assert_eq!(load_machine(&backup).unwrap(), machine);

        machine.profiles = Default::default();
        write_atomic(&path, &settings::write_machine(&machine)).unwrap();
        load_or_restore_machine(&path).unwrap();
        assert_eq!(load_machine(&backup).unwrap(), machine);
        machine.settings_version += 1;
        save_machine(&path, &machine).unwrap();
        assert_eq!(
            std::fs::read(&backup).unwrap(),
            std::fs::read(&path).unwrap()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn settings_held_by_another_program_are_waited_for() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = temp_dir("held");
        let path = dir.join("settings.json");
        let machine = machine_with_profile();
        save_machine(&path, &machine).unwrap();
        let holder = std::fs::File::options()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        assert!(load_machine(&path).is_err());
        assert!(update_settings(&path, SID, &json!({"proxyHost": "192.0.2.9"})).is_err());
        let mut changed = machine.clone();
        changed.profiles = Default::default();
        assert!(save_machine(&path, &changed).is_err());
        assert_eq!(
            load_machine(&dir.join("settings.json.bak")).unwrap(),
            machine
        );
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(holder);
        });
        assert_eq!(load_or_restore_machine(&path), Ok(Some(machine)));
        release.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn update_settings_validates_and_increments_version() {
        let dir = temp_dir("update");
        let settings_path = dir.join("settings.json");
        let machine = update_settings(
            &settings_path,
            SID,
            &json!({"proxyHost": "192.0.2.20", "proxyPort": "3128"}),
        )
        .unwrap();
        assert_eq!(machine.settings_version, 1);
        let machine2 = update_settings(
            &settings_path,
            SID,
            &json!({"proxyHost": "192.0.2.21", "proxyPort": 8080}),
        )
        .unwrap();
        assert_eq!(machine2.settings_version, 2);
        assert!(update_settings(&settings_path, SID, &json!({"proxyHost": ""})).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
