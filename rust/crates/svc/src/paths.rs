//! Where the service finds its files (plan reference "Файлы"). Binaries come from the install
//! directory of the running executable, data from `%ProgramData%\ProxySwitch`, never from
//! settings.

use std::path::PathBuf;
use std::sync::OnceLock;

pub const SERVICE_NAME: &str = "ProxySwitchSvc";

static DATA_DIR_CACHE: OnceLock<PathBuf> = OnceLock::new();
static INSTALL_DIR_CACHE: OnceLock<PathBuf> = OnceLock::new();
static SING_BOX_PATH_CACHE: OnceLock<PathBuf> = OnceLock::new();

pub fn data_dir() -> PathBuf {
    DATA_DIR_CACHE
        .get_or_init(|| {
            let base = std::env::var_os("ProgramData")
                .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
            base.join("ProxySwitch")
        })
        .clone()
}

pub fn state_file() -> PathBuf {
    data_dir().join("state.json")
}

pub fn settings_file() -> PathBuf {
    data_dir().join("settings.json")
}

pub fn secret_file() -> PathBuf {
    data_dir().join("secret.bin")
}

pub fn precheck_file() -> PathBuf {
    data_dir().join("precheck.json")
}

pub fn migration_file() -> PathBuf {
    data_dir().join("migration.json")
}

pub fn journal_file() -> PathBuf {
    data_dir().join("logs").join("recovery.jsonl")
}

pub fn engine_log() -> PathBuf {
    data_dir().join("logs").join("engine.log")
}

pub fn engine_stderr_log() -> PathBuf {
    data_dir().join("logs").join("engine-stderr.log")
}

/// A provider's Retry-After survives engine restarts. Only the service can write here.
pub fn http_retry_file(settings: &proxyswitch_core::settings::Settings) -> Option<PathBuf> {
    (settings.proxy_type == proxyswitch_core::settings::ProxyType::Http).then(|| {
        data_dir().join(format!(
            "http-{}-{}.retry",
            settings.proxy_host, settings.proxy_port
        ))
    })
}

pub fn install_dir() -> std::io::Result<PathBuf> {
    if let Some(cached) = INSTALL_DIR_CACHE.get() {
        return Ok(cached.clone());
    }
    let exe = std::env::current_exe()?;
    let parent = exe
        .parent()
        .map(PathBuf::from)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "missing parent dir"))?;
    let _ = INSTALL_DIR_CACHE.set(parent.clone());
    Ok(parent)
}

pub fn sing_box() -> std::io::Result<PathBuf> {
    if let Some(cached) = SING_BOX_PATH_CACHE.get() {
        return Ok(cached.clone());
    }
    let path = std::env::current_exe()?.with_file_name("sing-box.exe");
    let _ = SING_BOX_PATH_CACHE.set(path.clone());
    Ok(path)
}
