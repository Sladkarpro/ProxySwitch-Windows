//! System tray icon (`NOTIFYICON_VERSION_4`), 5 DPI-scaled phase icons, and context menu
//! (`ProxySwitch.ps1:1393-1462`, task 4.1).

use proxyswitch_core::notify::{Notice, NoticeKind};
use proxyswitch_core::view::{Phase, View};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, POINT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::GetSystemMetricsForDpi;
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_INFO, NIIF_RESPECT_QUIET_TIME,
    NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NOTIFYICON_VERSION_4,
    NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyIcon, DestroyMenu, GetCursorPos, HICON, HMENU, IMAGE_ICON,
    LR_DEFAULTCOLOR, LR_SHARED, LoadImageW, MF_CHECKED, MF_GRAYED, MF_POPUP, MF_SEPARATOR,
    MF_STRING, MF_UNCHECKED, PostMessageW, SM_CXSMICON, SetForegroundWindow, TPM_BOTTOMALIGN,
    TPM_LEFTALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_COMMAND,
};
use windows::core::PCWSTR;

mod menu_aim;

pub const WM_TRAY: u32 = windows::Win32::UI::WindowsAndMessaging::WM_APP + 1;
pub const TRAY_ID: u32 = 1;

pub const CMD_SHOW: u32 = 2001;
pub const CMD_TOGGLE: u32 = 2002;
pub const CMD_RECONNECT: u32 = 2003;
pub const CMD_NORMAL_PROTOCOL: u32 = 2004;
pub const CMD_TSUBASA: u32 = 2005;
pub const CMD_JOURNAL: u32 = 2006;
pub const CMD_PAYMENT: u32 = 2008;
pub const CMD_SETTINGS: u32 = 2009;
pub const CMD_REPAIR: u32 = 2010;
pub const CMD_AUTOSTART: u32 = 2011;
pub const CMD_QUIT: u32 = 2012;
pub const CMD_EXCEPTIONS: u32 = 2013;
pub const CMD_NOTIFICATIONS: u32 = 2014;
pub const CMD_PROXY_PROFILE_BASE: u32 = 2100;
pub const MAX_TRAY_PROXY_PROFILES: u32 = 32;

pub fn application_icon(instance: HINSTANCE, size: i32) -> HICON {
    // Shared class icons live for the lifetime of the process.
    let handle = unsafe {
        LoadImageW(
            Some(instance),
            PCWSTR(1usize as _),
            IMAGE_ICON,
            size,
            size,
            LR_SHARED,
        )
    };
    handle.map_or_else(|_| HICON::default(), |h| HICON(h.0))
}

struct TrayIcons([HICON; 5]);

impl TrayIcons {
    fn build_for_dpi(dpi: u32) -> Self {
        let size = unsafe { GetSystemMetricsForDpi(SM_CXSMICON, dpi) }.clamp(16, 64);
        let instance = unsafe { GetModuleHandleW(None) }.map(HINSTANCE::from).ok();
        Self(std::array::from_fn(|i| {
            let id = i + 2;
            let handle = unsafe {
                LoadImageW(
                    instance,
                    PCWSTR(id as _),
                    IMAGE_ICON,
                    size,
                    size,
                    LR_DEFAULTCOLOR,
                )
            };
            handle.map_or_else(|_| HICON::default(), |h| HICON(h.0))
        }))
    }

    fn get(&self, phase: Phase) -> HICON {
        self.0[match phase {
            Phase::Off => 0,
            Phase::On => 1,
            Phase::Payment => 2,
            Phase::Busy => 3,
            Phase::Attention => 4,
        }]
    }
}

impl Drop for TrayIcons {
    fn drop(&mut self) {
        for icon in self.0 {
            if !icon.is_invalid() {
                unsafe {
                    let _ = DestroyIcon(icon);
                }
            }
        }
    }
}

pub struct Tray {
    hwnd: HWND,
    icons: TrayIcons,
    added: bool,
}

impl Tray {
    pub fn new(hwnd: HWND, dpi: u32) -> Self {
        let mut tray = Self {
            hwnd,
            icons: TrayIcons::build_for_dpi(dpi),
            added: false,
        };
        tray.add();
        tray
    }

    pub fn rebuild_for_dpi(&mut self, dpi: u32, view: &View) {
        self.icons = TrayIcons::build_for_dpi(dpi);
        self.update(view);
    }

    pub fn re_add(&mut self, view: &View) {
        self.added = false;
        self.add();
        self.update(view);
    }

    fn add(&mut self) {
        let mut nid = self.base_nid();
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        nid.uCallbackMessage = WM_TRAY;
        nid.hIcon = self.icons.get(Phase::Off);
        copy_text(&mut nid.szTip, "ProxySwitch");
        // SAFETY: `nid` is zero-initialized except valid fields.
        if unsafe { Shell_NotifyIconW(NIM_ADD, &nid) }.as_bool() {
            nid.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            let _ = unsafe { Shell_NotifyIconW(NIM_SETVERSION, &nid) };
            self.added = true;
        }
    }

    pub fn update_if_changed(&mut self, previous: &View, view: &View) {
        if !self.added || previous.phase != view.phase || previous.title != view.title {
            self.update(view);
        }
    }

    pub fn update(&mut self, view: &View) {
        if !self.added {
            self.add();
        }
        let mut nid = self.base_nid();
        nid.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        nid.hIcon = self.icons.get(view.phase);
        copy_text(&mut nid.szTip, &view.tray_text());
        // SAFETY: modifies existing tray icon.
        self.added = unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) }.as_bool();
    }

    /// Windows shows the balloon as a toast and keeps it back while the user presents or plays.
    pub fn notify(&self, notice: &Notice) {
        let mut nid = self.base_nid();
        nid.uFlags = NIF_INFO;
        nid.dwInfoFlags = NIIF_RESPECT_QUIET_TIME
            | match notice.kind {
                NoticeKind::Trouble => NIIF_WARNING,
                NoticeKind::Restored => NIIF_INFO,
            };
        copy_text(&mut nid.szInfoTitle, &notice.title);
        copy_text(&mut nid.szInfo, &notice.text);
        // SAFETY: modifies existing tray icon.
        unsafe {
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    fn base_nid(&self) -> NOTIFYICONDATAW {
        NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: TRAY_ID,
            ..Default::default()
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        if self.added {
            let nid = self.base_nid();
            // SAFETY: deletes our tray icon on exit.
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
            }
        }
    }
}

/// Fills a fixed shell field: cut between characters, always NUL-terminated.
fn copy_text(field: &mut [u16], text: &str) {
    let max = field.len().saturating_sub(1);
    let mut count = 0;
    for ch in text.chars() {
        let end = count + ch.len_utf16();
        if end > max {
            break;
        }
        ch.encode_utf16(&mut field[count..end]);
        count = end;
    }
    field[count] = 0;
}

/// Shows either the tray context menu (`include_window_items = true`) or the "More" button menu
/// (`include_window_items = false`, matching `ProxySwitch.ps1:1437-1461`, `1716-1721`).
pub fn show_menu(
    hwnd: HWND,
    view: &View,
    autostart_checked: bool,
    notifications_checked: bool,
    include_window_items: bool,
    anchor: Option<POINT>,
) -> Option<&str> {
    // SAFETY: menu handles are destroyed before returning.
    unsafe {
        let Ok(root) = CreatePopupMenu() else {
            return None;
        };
        if include_window_items {
            append_item(root, CMD_SHOW, "Открыть окно", false, false);
            append_item(
                root,
                CMD_TOGGLE,
                view.power_label,
                !view.enabled.power,
                false,
            );
            if let Ok(protocols) = CreatePopupMenu() {
                append_item(
                    protocols,
                    CMD_NORMAL_PROTOCOL,
                    "Обычный",
                    !view.enabled.protocol,
                    view.protocol_switch == Some(false),
                );
                append_item(
                    protocols,
                    CMD_TSUBASA,
                    "Tsubasa",
                    !view.enabled.protocol,
                    view.protocol_switch == Some(true),
                );
                append_submenu(
                    root,
                    protocols,
                    match view.protocol_switch {
                        Some(true) => "Протокол · Tsubasa",
                        Some(false) => "Протокол · Обычный",
                        None => "Протокол",
                    },
                    !view.enabled.protocol,
                );
            }
            if view.proxy_profiles.names.len() > 1
                && let Ok(proxy_profiles_menu) = CreatePopupMenu()
            {
                for (profile_index, profile_name) in view
                    .proxy_profiles
                    .names
                    .iter()
                    .take(MAX_TRAY_PROXY_PROFILES as usize)
                    .enumerate()
                {
                    append_item(
                        proxy_profiles_menu,
                        CMD_PROXY_PROFILE_BASE + profile_index as u32,
                        &profile_name.replace('&', "&&"),
                        !view.enabled.proxy_profiles,
                        profile_name == &view.proxy_profiles.active,
                    );
                }
                append_submenu(
                    root,
                    proxy_profiles_menu,
                    "Профиль прокси",
                    !view.enabled.proxy_profiles,
                );
            }
            let _ = AppendMenuW(root, MF_SEPARATOR, 0, PCWSTR::null());
        }
        append_item(
            root,
            CMD_RECONNECT,
            "Переподключить",
            !view.enabled.reconnect,
            false,
        );
        append_item(
            root,
            CMD_PAYMENT,
            "Режим оплаты",
            !view.enabled.payment,
            view.payment_checked,
        );
        let exceptions_label = if view.bypass_domains_count > 0 {
            format!("Исключения ({})…", view.bypass_domains_count)
        } else {
            "Исключения…".to_owned()
        };
        append_item(
            root,
            CMD_EXCEPTIONS,
            &exceptions_label,
            !view.enabled.exceptions,
            false,
        );
        append_item(
            root,
            CMD_SETTINGS,
            "Настройки подключения…",
            !view.enabled.settings,
            false,
        );
        append_item(root, CMD_JOURNAL, "Журнал…", !view.enabled.journal, false);
        append_item(
            root,
            CMD_REPAIR,
            "Восстановить сеть",
            !view.enabled.repair,
            false,
        );
        let _ = AppendMenuW(root, MF_SEPARATOR, 0, PCWSTR::null());
        append_item(
            root,
            CMD_AUTOSTART,
            "Запускать при входе в Windows",
            !view.enabled.autostart,
            autostart_checked,
        );
        append_item(
            root,
            CMD_NOTIFICATIONS,
            "Уведомлять об обрывах",
            false,
            notifications_checked,
        );
        append_item(root, CMD_QUIT, view.quit_label, !view.enabled.quit, false);

        let pt = match anchor {
            Some(p) => p,
            None => {
                let mut p = POINT::default();
                let _ = GetCursorPos(&mut p);
                p
            }
        };
        let _ = SetForegroundWindow(hwnd);
        let flags = if anchor.is_some() {
            TPM_LEFTALIGN | TPM_RIGHTBUTTON
        } else {
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON
        };
        let cmd = menu_aim::track_popup(root, (flags | TPM_RETURNCMD).0, pt, hwnd);
        let _ = DestroyMenu(root);
        if let Some(index) = (cmd as u32).checked_sub(CMD_PROXY_PROFILE_BASE) {
            return view
                .proxy_profiles
                .names
                .get(index as usize)
                .map(String::as_str);
        }
        if cmd > 0 {
            let _ = PostMessageW(Some(hwnd), WM_COMMAND, WPARAM(cmd as usize), LPARAM(0));
        }
        None
    }
}

pub fn choose_proxy_profile(
    hwnd: HWND,
    anchor: POINT,
    profiles: &proxyswitch_core::ipc::ProxyProfiles,
) -> Option<&str> {
    unsafe {
        let menu = CreatePopupMenu().ok()?;
        for (index, name) in profiles.names.iter().enumerate() {
            append_item(
                menu,
                index as u32 + 1,
                &name.replace('&', "&&"),
                false,
                name == &profiles.active,
            );
        }
        let choice = menu_aim::track_popup(menu, (TPM_LEFTALIGN | TPM_RETURNCMD).0, anchor, hwnd);
        let _ = DestroyMenu(menu);
        profiles
            .names
            .get((choice as usize).checked_sub(1)?)
            .map(String::as_str)
    }
}

unsafe fn append_item(menu: HMENU, id: u32, text: &str, disabled: bool, checked: bool) {
    let w: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let mut flags = MF_STRING;
    if disabled {
        flags |= MF_GRAYED;
    }
    if checked {
        flags |= MF_CHECKED;
    } else {
        flags |= MF_UNCHECKED;
    }
    // SAFETY: `w` is NUL-terminated.
    unsafe {
        let _ = AppendMenuW(menu, flags, id as usize, PCWSTR(w.as_ptr()));
    }
}

unsafe fn append_submenu(parent: HMENU, sub: HMENU, text: &str, disabled: bool) {
    let w: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let mut flags = MF_POPUP | MF_STRING;
    if disabled {
        flags |= MF_GRAYED;
    }
    // SAFETY: `sub` becomes owned by `parent` on success.
    unsafe {
        let _ = AppendMenuW(parent, flags, sub.0 as usize, PCWSTR(w.as_ptr()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_text_is_cut_between_characters() {
        let mut field = [0xFFFFu16; 6];
        copy_text(&mut field, "ab");
        assert_eq!(field[..3], [97, 98, 0]);
        copy_text(&mut field, "туннель");
        assert_eq!(String::from_utf16(&field[..5]).unwrap(), "тунне");
        assert_eq!(field[5], 0);
        // The pair of the emoji does not fit whole.
        copy_text(&mut field, "abcd😀");
        assert_eq!(field[..5], [97, 98, 99, 100, 0]);
    }
}
