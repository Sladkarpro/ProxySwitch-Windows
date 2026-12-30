//! Paths used by `proxyswitch-ui.exe` in the owner's session (plan reference "Файлы").

use std::path::PathBuf;
use std::sync::OnceLock;

static LOCAL_DATA_DIR_CACHE: OnceLock<PathBuf> = OnceLock::new();
static PROGRAM_DATA_DIR_CACHE: OnceLock<PathBuf> = OnceLock::new();
static SELF_EXE_CACHE: OnceLock<PathBuf> = OnceLock::new();

pub fn local_data_dir() -> PathBuf {
    LOCAL_DATA_DIR_CACHE
        .get_or_init(|| {
            let base = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    std::env::var_os("USERPROFILE")
                        .map(|p| PathBuf::from(p).join("AppData").join("Local"))
                        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Default\AppData\Local"))
                });
            base.join("ProxySwitch")
        })
        .clone()
}

pub fn program_data_dir() -> PathBuf {
    PROGRAM_DATA_DIR_CACHE
        .get_or_init(|| {
            let base = std::env::var_os("ProgramData")
                .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
            base.join("ProxySwitch")
        })
        .clone()
}

pub fn ui_state_file() -> PathBuf {
    local_data_dir().join("ui.json")
}

pub fn migration_file() -> PathBuf {
    program_data_dir().join("migration.json")
}

pub fn recovery_journal_file() -> PathBuf {
    program_data_dir().join("logs").join("recovery.jsonl")
}

pub fn recovery_journal_previous_file() -> PathBuf {
    program_data_dir()
        .join("logs")
        .join("recovery.jsonl.previous")
}

pub fn self_exe() -> std::io::Result<PathBuf> {
    if let Some(cached) = SELF_EXE_CACHE.get() {
        return Ok(cached.clone());
    }
    let exe = std::env::current_exe()?;
    let _ = SELF_EXE_CACHE.set(exe.clone());
    Ok(exe)
}

pub fn svc_exe() -> std::io::Result<PathBuf> {
    Ok(self_exe()?.with_file_name("proxyswitch-svc.exe"))
}
