//! `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` autostart helper (task 4.10).

use std::path::Path;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
    RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows::core::{PCWSTR, w};

pub const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const VALUE_NAME: &str = "ProxySwitch";

pub fn format_run_command(ui_exe: &Path) -> String {
    format!("\"{}\" --startup", ui_exe.display())
}

struct RegKey(HKEY);
impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: opened via `RegOpenKeyExW`.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

pub fn is_enabled() -> bool {
    let mut key = HKEY::default();
    // SAFETY: `HKEY_CURRENT_USER` is predefined.
    let err = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            w!(r"Software\Microsoft\Windows\CurrentVersion\Run"),
            Some(0),
            KEY_READ,
            &mut key,
        )
    };
    if err.0 != 0 {
        return false;
    }
    let key = RegKey(key);
    let mut ty = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    // SAFETY: querying existence of `ProxySwitch`.
    let err = unsafe {
        RegQueryValueExW(
            key.0,
            w!("ProxySwitch"),
            None,
            Some(&mut ty),
            None,
            Some(&mut size),
        )
    };
    err.0 == 0 && ty == REG_SZ && size > 2
}

pub fn set_enabled(enabled: bool, ui_exe: &Path) -> Result<(), String> {
    let mut key = HKEY::default();
    // SAFETY: `HKEY_CURRENT_USER` is predefined.
    let err = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            w!(r"Software\Microsoft\Windows\CurrentVersion\Run"),
            Some(0),
            KEY_WRITE,
            &mut key,
        )
    };
    if err.0 != 0 {
        return Err("Не удалось открыть ключ автозапуска Windows.".into());
    }
    let key = RegKey(key);
    if !enabled {
        // SAFETY: `key.0` is open with write access.
        let err = unsafe { RegDeleteValueW(key.0, w!("ProxySwitch")) };
        if err.0 == 0 || err.0 == ERROR_FILE_NOT_FOUND.0 || err.0 == ERROR_PATH_NOT_FOUND.0 {
            return Ok(());
        }
        return Err("Не удалось удалить запись автозапуска.".into());
    }
    let cmd = format_run_command(ui_exe);
    let wide: Vec<u16> = cmd.encode_utf16().chain([0]).collect();
    // SAFETY: `wide` is NUL-terminated UTF-16.
    let bytes = unsafe { std::slice::from_raw_parts(wide.as_ptr().cast::<u8>(), wide.len() * 2) };
    let err = unsafe {
        RegSetValueExW(
            key.0,
            PCWSTR(w!("ProxySwitch").as_ptr()),
            Some(0),
            REG_SZ,
            Some(bytes),
        )
    };
    if err.0 == 0 {
        Ok(())
    } else {
        Err("Windows не сохранила автозапуск.".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_startup_command_matching_plan() {
        let cmd = format_run_command(Path::new(
            r"C:\Program Files\ProxySwitch\proxyswitch-ui.exe",
        ));
        assert_eq!(
            cmd,
            r#""C:\Program Files\ProxySwitch\proxyswitch-ui.exe" --startup"#
        );
    }
}
