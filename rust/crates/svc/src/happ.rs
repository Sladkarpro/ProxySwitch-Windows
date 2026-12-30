//! Happ readiness checks and `happ-xray` adapter control (`Assert-HappReady`, task 3.6).

use crate::state::Store;
use crate::{commands, netwatch};
use proxyswitch_core::happ::{self, ERR_NODE};
use proxyswitch_core::supervisor::HappNode;
use std::net::Ipv4Addr;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::Path;
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_PATH_NOT_FOUND, GlobalFree, HGLOBAL,
    NO_ERROR, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_PROXY_INFO, WinHttpGetDefaultProxyConfiguration,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::Registry::{
    HKEY, HKEY_USERS, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
    RegOpenKeyExW, RegQueryValueExW,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::PCWSTR;

pub const HAPP_ADAPTER: &str = "happ-xray";
const ERR_ADAPTER: &str = "Не удалось проверить состояние адаптера Happ.";
const ERR_WININET: &str = "Не удалось проверить настройки системного прокси владельца.";

/// Verifies `Assert-HappReady` (`ProxySwitch.ps1:287-324`) and reads `N3` from `precheck.json`.
pub fn assert_ready(
    owner_sid: &str,
    happ_path: &str,
    happ_port: u16,
    precheck_path: &Path,
    main_proxy: Ipv4Addr,
) -> Result<HappNode, String> {
    if netwatch::adapter_state(HAPP_ADAPTER)
        .map_err(|_| ERR_ADAPTER)?
        .is_some()
    {
        return Err("Переключите Happ в режим прокси без TUN.".into());
    }
    check_owner_wininet(owner_sid)?;
    if !winhttp_is_direct() {
        return Err("Отключите системный прокси WinHTTP перед включением оплаты.".into());
    }
    check_listener(happ_path, happ_port)?;
    let bytes = std::fs::read(precheck_path).map_err(|_| ERR_NODE.to_owned())?;
    happ::endpoint(&bytes, main_proxy).map_err(str::to_owned)
}

/// Disables `happ-xray` if it is up, recording its name in `state.json` first so Off can undo it.
pub fn disable_happ_xray_if_up(store: &Store) -> Result<(), String> {
    if netwatch::adapter_state(HAPP_ADAPTER).map_err(|_| ERR_ADAPTER)? != Some(true) {
        return Ok(());
    }
    store
        .update(|state| {
            if !state
                .disabled_adapters
                .iter()
                .any(|a| a.eq_ignore_ascii_case(HAPP_ADAPTER))
            {
                state.disabled_adapters.push(HAPP_ADAPTER.to_owned());
            }
        })
        .map_err(|e| format!("Не удалось сохранить состояние адаптера Happ: {e}"))?;
    let script = format!(
        "Disable-NetAdapter -Name '{}' -Confirm:$false -ErrorAction Stop",
        HAPP_ADAPTER
    );
    if !commands::powershell(&script) {
        return Err("Не удалось отключить адаптер happ-xray.".into());
    }
    Ok(())
}

/// Re-enables adapters recorded in `state.disabled_adapters`.
pub fn enable_disabled_adapters(names: &[String]) -> Vec<&'static str> {
    let mut errors = Vec::new();
    for name in names {
        if !name.eq_ignore_ascii_case(HAPP_ADAPTER) {
            errors.push("восстановить адаптер Happ");
            continue;
        }
        if matches!(netwatch::adapter_state(HAPP_ADAPTER), Ok(None | Some(true))) {
            continue;
        }
        let script = format!(
            "$ErrorActionPreference = 'Stop'; $n = '{HAPP_ADAPTER}'; if (Get-NetAdapter -IncludeHidden | Where-Object Name -eq $n) {{ Enable-NetAdapter -Name $n -Confirm:$false }}"
        );
        if !commands::powershell(&script) {
            errors.push("восстановить адаптер Happ");
        }
    }
    errors.dedup();
    errors
}

fn winhttp_is_direct() -> bool {
    struct ProxyStrings(WINHTTP_PROXY_INFO);
    impl Drop for ProxyStrings {
        fn drop(&mut self) {
            for ptr in [self.0.lpszProxy.0, self.0.lpszProxyBypass.0] {
                if !ptr.is_null() {
                    // SAFETY: allocated by `WinHttpGetDefaultProxyConfiguration` via GlobalAlloc.
                    unsafe {
                        let _ = GlobalFree(Some(HGLOBAL(ptr.cast())));
                    }
                }
            }
        }
    }
    let mut info = ProxyStrings(WINHTTP_PROXY_INFO::default());
    // SAFETY: `info.0` is an out-parameter populated by WinHTTP.
    let ok = unsafe { WinHttpGetDefaultProxyConfiguration(&mut info.0) }.is_ok();
    ok && info.0.dwAccessType == WINHTTP_ACCESS_TYPE_NO_PROXY
}

fn check_owner_wininet(owner_sid: &str) -> Result<(), String> {
    struct RegKey(HKEY);
    impl Drop for RegKey {
        fn drop(&mut self) {
            // SAFETY: `self.0` was opened by `RegOpenKeyExW`.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
    let subkey = wide(&format!(
        r"{owner_sid}\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    ));
    let mut key = HKEY::default();
    // SAFETY: `HKEY_USERS` is a predefined root key and `subkey` is NUL-terminated.
    let err = unsafe {
        RegOpenKeyExW(
            HKEY_USERS,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &mut key,
        )
    };
    if err.0 == ERROR_FILE_NOT_FOUND.0 || err.0 == ERROR_PATH_NOT_FOUND.0 {
        return Err("Профиль владельца ещё не вошёл в Windows; ожидание Happ.".into());
    }
    if err.0 != 0 {
        return Err(ERR_WININET.into());
    }
    let key = RegKey(key);
    let proxy_enable = reg_dword(key.0, "ProxyEnable")?;
    let pac_url = reg_string(key.0, "AutoConfigURL")?;
    if proxy_enable.is_some_and(|v| v != 0) || pac_url.is_some_and(|u| !u.trim().is_empty()) {
        return Err("Отключите системный прокси и PAC в Windows перед включением оплаты.".into());
    }
    Ok(())
}

fn value_present(status: WIN32_ERROR) -> Result<bool, &'static str> {
    match status {
        NO_ERROR => Ok(true),
        ERROR_FILE_NOT_FOUND => Ok(false),
        _ => Err(ERR_WININET),
    }
}

fn reg_dword(key: HKEY, name: &str) -> Result<Option<u32>, &'static str> {
    let name = wide(name);
    let mut ty = REG_VALUE_TYPE::default();
    let mut val = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: `val` is 4 writable bytes for `REG_DWORD`.
    let err = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(name.as_ptr()),
            None,
            Some(&mut ty),
            Some((&raw mut val).cast()),
            Some(&mut size),
        )
    };
    if !value_present(err)? {
        return Ok(None);
    }
    if ty != REG_DWORD || size != 4 {
        return Err(ERR_WININET);
    }
    Ok(Some(val))
}

fn reg_string(key: HKEY, name: &str) -> Result<Option<String>, &'static str> {
    let name = wide(name);
    let mut ty = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    // SAFETY: query required byte count first.
    let err = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(name.as_ptr()),
            None,
            Some(&mut ty),
            None,
            Some(&mut size),
        )
    };
    if !value_present(err)? {
        return Ok(None);
    }
    if (ty != REG_SZ && ty != REG_EXPAND_SZ) || !size.is_multiple_of(2) {
        return Err(ERR_WININET);
    }
    if size == 0 {
        return Ok(Some(String::new()));
    }
    let mut buf = vec![0u16; (size as usize).div_ceil(2)];
    let mut bytes_len = (buf.len() * 2) as u32;
    // SAFETY: `buf` holds `bytes_len` writable bytes.
    let err = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(name.as_ptr()),
            None,
            Some(&mut ty),
            Some(buf.as_mut_ptr().cast()),
            Some(&mut bytes_len),
        )
    };
    if err != NO_ERROR || (ty != REG_SZ && ty != REG_EXPAND_SZ) || !bytes_len.is_multiple_of(2) {
        return Err(ERR_WININET);
    }
    let len = (bytes_len as usize) / 2;
    let units = &buf[..len.min(buf.len())];
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    Ok(Some(String::from_utf16_lossy(&units[..end])))
}

fn check_listener(happ_path: &str, happ_port: u16) -> Result<(), String> {
    let mut size = 0u32;
    // SAFETY: probing required buffer size with `None`.
    let mut err = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    let mut buf = Vec::new();
    while err == ERROR_INSUFFICIENT_BUFFER.0 {
        buf.resize(size as usize, 0);
        // SAFETY: `buf` has `size` writable bytes for `MIB_TCPTABLE_OWNER_PID`.
        err = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
    }
    if err != NO_ERROR.0 || buf.len() < size_of::<u32>() {
        return Err(format!(
            "Happ (xray.exe) не слушает SOCKS5 на 127.0.0.1:{happ_port}."
        ));
    }
    // SAFETY: `GetExtendedTcpTable` succeeded and `buf` holds `MIB_TCPTABLE_OWNER_PID`.
    let rows = unsafe {
        let table = &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>());
        std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
    };
    if find_matching_listener(rows, happ_port, happ_path, process_image_path) {
        Ok(())
    } else {
        Err(format!(
            "Happ (xray.exe) не слушает SOCKS5 на 127.0.0.1:{happ_port}."
        ))
    }
}

fn find_matching_listener(
    rows: &[MIB_TCPROW_OWNER_PID],
    happ_port: u16,
    happ_path: &str,
    path_of_pid: impl Fn(u32) -> Option<String>,
) -> bool {
    let loopback_be = u32::from_ne_bytes([127, 0, 0, 1]);
    rows.iter().any(|row| {
        row.dwLocalAddr == loopback_be
            && u16::from_be(row.dwLocalPort as u16) == happ_port
            && path_of_pid(row.dwOwningPid).is_some_and(|path| path.eq_ignore_ascii_case(happ_path))
    })
}

fn process_image_path(pid: u32) -> Option<String> {
    // SAFETY: `OpenProcess` returns a handle closed by `OwnedHandle`.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    // SAFETY: `raw` is a fresh owned handle.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw.0) };
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `handle` is open and `buf` has `len` UTF-16 code units.
    unsafe {
        QueryFullProcessImageNameW(
            windows::Win32::Foundation::HANDLE(std::os::windows::io::AsRawHandle::as_raw_handle(
                &handle,
            )),
            PROCESS_NAME_FORMAT(0),
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .ok()?;
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_proxy_values_are_distinguished_from_registry_errors() {
        use windows::Win32::Foundation::ERROR_ACCESS_DENIED;
        assert_eq!(value_present(NO_ERROR), Ok(true));
        assert_eq!(value_present(ERROR_FILE_NOT_FOUND), Ok(false));
        assert_eq!(value_present(ERROR_ACCESS_DENIED), Err(ERR_WININET));
    }

    #[test]
    fn restoration_refuses_foreign_adapter_names_in_saved_state() {
        assert_eq!(
            enable_disabled_adapters(&["Ethernet".into(), "Wi-Fi".into()]),
            ["восстановить адаптер Happ"]
        );
    }

    #[test]
    fn winhttp_direct_check_runs_safely_on_host() {
        let _ = winhttp_is_direct();
    }

    #[test]
    fn matches_loopback_listener_port_in_network_byte_order() {
        let row = MIB_TCPROW_OWNER_PID {
            dwState: 2,
            dwLocalAddr: u32::from_ne_bytes([127, 0, 0, 1]),
            dwLocalPort: u32::from(10808u16.to_be()),
            dwRemoteAddr: 0,
            dwRemotePort: 0,
            dwOwningPid: 4242,
        };
        let wrong_ip = MIB_TCPROW_OWNER_PID {
            dwLocalAddr: u32::from_ne_bytes([192, 0, 2, 1]),
            ..row
        };
        let wrong_port = MIB_TCPROW_OWNER_PID {
            dwLocalPort: u32::from(8080u16.to_be()),
            ..row
        };
        let happ = r"C:\Program Files\FlyFrogLLC\Happ\core\xray.exe";
        assert!(!find_matching_listener(
            &[wrong_ip, wrong_port],
            10808,
            happ,
            |_| Some(happ.to_owned())
        ));
        assert!(find_matching_listener(
            &[wrong_ip, row],
            10808,
            happ,
            |pid| (pid == 4242).then(|| happ.to_ascii_uppercase())
        ));
    }
}
