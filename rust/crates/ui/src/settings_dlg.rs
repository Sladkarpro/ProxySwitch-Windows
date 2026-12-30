//! Dark-themed Win32 modal Settings dialog (`Settings.ps1:84-150`, task 4.4).

use crate::pipe::PipeClient;
use crate::theme::{
    BG_TOP, BTN_SECONDARY_BG, BTN_SECONDARY_BORDER, BTN_SECONDARY_FG, INPUT_BG, TEXT_BRIGHT,
    TEXT_BUTTON, TEXT_PRIMARY, TEXT_SUBTLE,
};
use proxyswitch_core::ipc::{Command, PasswordChange, Reply};
use proxyswitch_core::secret::{Secret, zeroize_string, zeroize_u16_slice};
use proxyswitch_core::settings::MAIN_PROFILE;
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::DwmSetWindowAttribute;
use windows::Win32::Graphics::Gdi::{
    CreateFontW, CreateSolidBrush, DC_BRUSH, DT_CENTER, DT_SINGLELINE, DT_VCENTER, DeleteObject,
    DrawTextW, FONT_CHARSET, FONT_CLIP_PRECISION, FONT_OUTPUT_PRECISION, FONT_QUALITY, FillRect,
    FrameRect, GetStockObject, HBRUSH, HDC, HFONT, SetBkColor, SetBkMode, SetDCBrushColor,
    SetTextColor, TRANSPARENT,
};
use windows::Win32::UI::Controls::{BST_CHECKED, DRAWITEMSTRUCT, ODS_DISABLED, ODS_SELECTED};
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, IsWindowEnabled};
use windows::Win32::UI::WindowsAndMessaging::{
    BM_GETCHECK, BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_OWNERDRAW, BS_PUSHBUTTON, CB_ADDSTRING,
    CB_GETCURSEL, CB_SETCURSEL, CBS_DROPDOWNLIST, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, ES_AUTOHSCROLL, ES_PASSWORD, GetClientRect, GetDlgItem, GetMessageW,
    GetWindowTextLengthW, GetWindowTextW, HMENU, IsDialogMessageW, MB_ICONWARNING, MB_OK, MSG,
    MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassExW, SW_SHOW, SendMessageW,
    SetForegroundWindow, SetWindowTextW, ShowWindow, TranslateMessage, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_APP, WM_CLOSE, WM_COMMAND, WM_CTLCOLORBTN, WM_CTLCOLOREDIT,
    WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC, WM_DRAWITEM, WM_ERASEBKGND, WM_SETFONT, WNDCLASSEXW,
    WS_BORDER, WS_CAPTION, WS_CHILD, WS_EX_DLGMODALFRAME, WS_POPUP, WS_SYSMENU, WS_TABSTOP,
    WS_VISIBLE,
};
use windows::core::{PCWSTR, w};

#[cfg(test)]
mod tests;

const ID_SAVE: isize = 3001;
const ID_CANCEL: isize = 3002;
const ID_CLEAR_PWD: isize = 3003;
const ID_PROFILE: isize = 3004;
const ID_TYPE: isize = 3005;
const PROTOCOLS: [&str; 3] = ["http", "socks", "tsubasa"];

fn protocol_index(value: &Value) -> usize {
    PROTOCOLS
        .iter()
        .position(|kind| value.as_str().is_some_and(|s| s.eq_ignore_ascii_case(kind)))
        .unwrap_or_default()
}
const WM_SAVE_DONE: u32 = WM_APP + 21;

const FIELDS: [(&str, &str); 12] = [
    ("activeProfile", "Профиль прокси"),
    ("proxyHost", "Адрес сервера"),
    ("proxyPort", "Порт"),
    ("proxyType", "Протокол"),
    ("proxyUser", "Логин"),
    ("password", "Новый пароль"),
    ("expectedExitIp", "Выходной IPv4 (необязательно)"),
    ("healthInterval", "Проверять каждые, сек."),
    ("maxRetryDelay", "Максимум между повторами, сек."),
    ("happPath", "Happ: путь к xray.exe"),
    ("happPort", "Happ: порт SOCKS5"),
    ("lanHost", "IPv4 принтера (необязательно)"),
];

struct DlgState {
    initial: Value,
    profile_names: Vec<String>,
    loaded_profile: RefCell<String>,
    tsubasa_selected: Cell<bool>,
    hwnd: HWND,
    controls: Vec<(&'static str, HWND)>,
    clear_pwd: HWND,
    saved_ok: Cell<bool>,
    bg_brush: HBRUSH,
    input_brush: HBRUSH,
    font: HFONT,
}

impl Drop for DlgState {
    fn drop(&mut self) {
        // SAFETY: owned GDI objects created for this dialog.
        unsafe {
            if !self.bg_brush.is_invalid() {
                let _ = DeleteObject(self.bg_brush.into());
            }
            if !self.input_brush.is_invalid() {
                let _ = DeleteObject(self.input_brush.into());
            }
            if !self.font.is_invalid() {
                let _ = DeleteObject(self.font.into());
            }
        }
    }
}

/// Shows the Settings modal dialog. Returns `true` when settings were saved.
pub fn show_settings_dialog(parent: HWND, hinstance: HINSTANCE) -> bool {
    let initial = load_initial_settings();
    register_class(hinstance);

    let dpi = unsafe { GetDpiForWindow(parent) }.max(96);
    let scale = |dip: i32| (dip as f32 * dpi as f32 / 96.0).round() as i32;
    let w = scale(520);
    let h = scale(640);
    let (x, y) = crate::window::center_on_parent_monitor(parent, w, h);

    let state = Rc::new(RefCell::new(DlgState {
        initial: initial.clone(),
        profile_names: Vec::new(),
        tsubasa_selected: Cell::new(false),
        loaded_profile: RefCell::new(
            initial["activeProfile"]
                .as_str()
                .unwrap_or(MAIN_PROFILE)
                .into(),
        ),
        hwnd: HWND::default(),
        controls: Vec::new(),
        clear_pwd: HWND::default(),
        saved_ok: Cell::new(false),
        bg_brush: unsafe { CreateSolidBrush(colorref(BG_TOP)) },
        input_brush: unsafe { CreateSolidBrush(colorref(INPUT_BG)) },
        font: unsafe {
            CreateFontW(
                -scale(14),
                0,
                0,
                0,
                400,
                0,
                0,
                0,
                FONT_CHARSET(1),
                FONT_OUTPUT_PRECISION(0),
                FONT_CLIP_PRECISION(0),
                FONT_QUALITY(5),
                0,
                w!("Segoe UI"),
            )
        },
    }));

    let ptr = Rc::into_raw(Rc::clone(&state));
    // SAFETY: `ptr` is balanced by `Rc::from_raw` after modal loop ends.
    let dlg = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(WS_EX_DLGMODALFRAME.0),
            w!("ProxySwitchSettingsDlg"),
            w!("Настройки ProxySwitch"),
            WINDOW_STYLE(WS_POPUP.0 | WS_CAPTION.0 | WS_SYSMENU.0),
            x,
            y,
            w,
            h,
            Some(parent),
            None,
            Some(hinstance),
            Some(ptr.cast()),
        )
    }
    .unwrap_or_default();

    if dlg.is_invalid() {
        unsafe { drop(Rc::from_raw(ptr)) };
        return false;
    }

    let dark = 1i32;
    let caption = crate::theme::DWM_CAPTION;
    unsafe {
        let _ = DwmSetWindowAttribute(
            dlg,
            windows::Win32::Graphics::Dwm::DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const dark).cast(),
            4,
        );
        let _ = DwmSetWindowAttribute(
            dlg,
            windows::Win32::Graphics::Dwm::DWMWA_CAPTION_COLOR,
            (&raw const caption).cast(),
            4,
        );
    }
    create_controls(&state, dlg, hinstance, &scale, &initial);

    unsafe {
        let _ = EnableWindow(parent, false);
        let _ = ShowWindow(dlg, SW_SHOW);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if !IsDialogMessageW(dlg, &msg).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        let _ = EnableWindow(parent, true);
        let _ = SetForegroundWindow(parent);
        drop(Rc::from_raw(ptr));
    }
    state
        .try_borrow()
        .is_ok_and(|dialog_state| dialog_state.saved_ok.get())
}

fn create_controls(
    state: &RefCell<DlgState>,
    dlg: HWND,
    hinstance: HINSTANCE,
    scale: &dyn Fn(i32) -> i32,
    initial: &Value,
) {
    let (font, loaded_profile_name) = {
        let dialog_state = state.borrow();
        let profile_name = dialog_state.loaded_profile.borrow().clone();
        (dialog_state.font, profile_name)
    };
    let mut profile_names = Vec::new();
    let mut created_controls = Vec::new();
    let set_font = |hwnd: HWND| unsafe {
        SendMessageW(
            hwnd,
            WM_SETFONT,
            Some(WPARAM(font.0 as usize)),
            Some(LPARAM(1)),
        );
    };
    for (row, (key, caption)) in FIELDS.iter().enumerate() {
        let y = scale(20 + row as i32 * 40);
        let cap_w: Vec<u16> = caption.encode_utf16().chain([0]).collect();
        let lbl = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                PCWSTR(cap_w.as_ptr()),
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0),
                scale(20),
                y + scale(4),
                scale(245),
                scale(24),
                Some(dlg),
                None,
                Some(hinstance),
                None,
            )
        }
        .unwrap_or_default();
        set_font(lbl);

        let ctrl = if *key == "activeProfile" {
            use windows::Win32::UI::WindowsAndMessaging::{
                CB_LIMITTEXT, CBS_AUTOHSCROLL, CBS_DROPDOWN,
            };
            let cb = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("COMBOBOX"),
                    PCWSTR::null(),
                    WINDOW_STYLE(
                        WS_CHILD.0
                            | WS_VISIBLE.0
                            | WS_TABSTOP.0
                            | CBS_DROPDOWN as u32
                            | CBS_AUTOHSCROLL as u32,
                    ),
                    scale(270),
                    y,
                    scale(226),
                    scale(180),
                    Some(dlg),
                    Some(HMENU(ID_PROFILE as *mut _)),
                    Some(hinstance),
                    None,
                )
            }
            .unwrap_or_default();
            set_font(cb);
            if let Some(profiles) = initial["proxyProfiles"].as_object() {
                profile_names.extend(profiles.keys().cloned());
            }
            if !profile_names.contains(&loaded_profile_name) {
                profile_names.push(loaded_profile_name.clone());
            }
            for (index, name) in profile_names.iter().enumerate() {
                let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
                unsafe {
                    SendMessageW(cb, CB_ADDSTRING, None, Some(LPARAM(wide.as_ptr() as isize)));
                    if name == &loaded_profile_name {
                        SendMessageW(cb, CB_SETCURSEL, Some(WPARAM(index)), None);
                    }
                }
            }
            unsafe {
                SendMessageW(cb, CB_LIMITTEXT, Some(WPARAM(60)), None);
            }
            cb
        } else if *key == "proxyType" {
            let cb = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("COMBOBOX"),
                    PCWSTR::null(),
                    WINDOW_STYLE(
                        WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | CBS_DROPDOWNLIST as u32,
                    ),
                    scale(270),
                    y,
                    scale(226),
                    scale(120),
                    Some(dlg),
                    Some(HMENU(ID_TYPE as *mut _)),
                    Some(hinstance),
                    None,
                )
            }
            .unwrap_or_default();
            set_font(cb);
            unsafe {
                SendMessageW(
                    cb,
                    CB_ADDSTRING,
                    None,
                    Some(LPARAM(w!("HTTP").as_ptr() as isize)),
                );
                SendMessageW(
                    cb,
                    CB_ADDSTRING,
                    None,
                    Some(LPARAM(w!("SOCKS5").as_ptr() as isize)),
                );
                SendMessageW(
                    cb,
                    CB_ADDSTRING,
                    None,
                    Some(LPARAM(w!("Tsubasa · бета").as_ptr() as isize)),
                );
                let sel = protocol_index(&initial["proxyType"]);
                SendMessageW(cb, CB_SETCURSEL, Some(WPARAM(sel)), None);
            }
            cb
        } else {
            let extra = if *key == "password" {
                ES_PASSWORD as u32
            } else {
                0
            };
            let val = if *key == "password" {
                String::new()
            } else {
                field_text(initial, key)
            };
            let val_w: Vec<u16> = val.encode_utf16().chain([0]).collect();
            let ed = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("EDIT"),
                    PCWSTR(val_w.as_ptr()),
                    WINDOW_STYLE(
                        WS_CHILD.0
                            | WS_VISIBLE.0
                            | WS_TABSTOP.0
                            | WS_BORDER.0
                            | ES_AUTOHSCROLL as u32
                            | extra,
                    ),
                    scale(270),
                    y,
                    scale(226),
                    scale(28),
                    Some(dlg),
                    None,
                    Some(hinstance),
                    None,
                )
            }
            .unwrap_or_default();
            set_font(ed);
            ed
        };
        created_controls.push((*key, ctrl));
    }

    let chk = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            w!("Удалить сохранённый пароль"),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32),
            scale(20),
            scale(504),
            scale(300),
            scale(24),
            Some(dlg),
            Some(HMENU(ID_CLEAR_PWD as *mut _)),
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    set_font(chk);

    let hint = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("STATIC"),
            w!("Пустое поле пароля сохраняет текущий пароль."),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0),
            scale(20),
            scale(534),
            scale(476),
            scale(22),
            Some(dlg),
            None,
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    set_font(hint);

    let save_btn = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            w!("Сохранить"),
            WINDOW_STYLE(
                WS_CHILD.0
                    | WS_VISIBLE.0
                    | WS_TABSTOP.0
                    | BS_DEFPUSHBUTTON as u32
                    | BS_OWNERDRAW as u32,
            ),
            scale(266),
            scale(566),
            scale(110),
            scale(32),
            Some(dlg),
            Some(HMENU(ID_SAVE as *mut _)),
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    set_font(save_btn);

    let cancel_btn = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            w!("Отмена"),
            WINDOW_STYLE(
                WS_CHILD.0
                    | WS_VISIBLE.0
                    | WS_TABSTOP.0
                    | BS_PUSHBUTTON as u32
                    | BS_OWNERDRAW as u32,
            ),
            scale(386),
            scale(566),
            scale(110),
            scale(32),
            Some(dlg),
            Some(HMENU(ID_CANCEL as *mut _)),
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    set_font(cancel_btn);

    let mut dialog_state = state.borrow_mut();
    dialog_state.hwnd = dlg;
    dialog_state.profile_names = profile_names;
    dialog_state.controls = created_controls;
    dialog_state.clear_pwd = chk;
    drop(dialog_state);
    update_protocol_fields(state, false);
}

fn update_protocol_fields(state: &RefCell<DlgState>, manual: bool) {
    let Ok(dialog) = state.try_borrow() else {
        return;
    };
    let Some((_, combo)) = dialog.controls.iter().find(|(key, _)| *key == "proxyType") else {
        return;
    };
    let tsubasa = unsafe { SendMessageW(*combo, CB_GETCURSEL, None, None) }.0 == 2;
    let changed_family = dialog.tsubasa_selected.replace(tsubasa) != tsubasa;
    let controls = dialog.controls.clone();
    let clear = dialog.clear_pwd;
    let loaded = dialog.loaded_profile.borrow().clone();
    let profile = dialog.initial["proxyProfiles"].get(&loaded);
    let endpoint = profile.unwrap_or(&dialog.initial);
    let loaded_host = field_text(endpoint, "proxyHost");
    let loaded_port = field_text(endpoint, "proxyPort");
    let different_family = (protocol_index(&endpoint["proxyType"]) == 2) != tsubasa;
    let rename = profile.is_some() && different_family;
    drop(dialog);
    unsafe {
        let _ = EnableWindow(clear, !tsubasa);
        if tsubasa {
            SendMessageW(
                clear,
                windows::Win32::UI::WindowsAndMessaging::BM_SETCHECK,
                Some(WPARAM(0)),
                None,
            );
        }
        for (key, control) in controls {
            if key == "proxyUser" {
                let _ = EnableWindow(control, !tsubasa);
            }
            if manual && changed_family {
                match key {
                    "activeProfile" if rename && read_hwnd_text(control) == loaded => {
                        let name = if tsubasa {
                            w!("Tsubasa")
                        } else {
                            w!("Обычный")
                        };
                        let _ = SetWindowTextW(control, name);
                    }
                    "proxyUser" | "password" | "expectedExitIp" => {
                        let _ = SetWindowTextW(control, w!(""));
                    }
                    "proxyHost"
                        if different_family && read_hwnd_text(control).trim() == loaded_host =>
                    {
                        let _ = SetWindowTextW(control, w!(""));
                    }
                    "proxyPort" => {
                        let port = read_hwnd_text(control);
                        let old_default = if tsubasa { "8080" } else { "15300" };
                        if (different_family && port.trim() == loaded_port)
                            || port.trim() == old_default
                        {
                            let new_default = if tsubasa { w!("15300") } else { w!("8080") };
                            let _ = SetWindowTextW(control, new_default);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

fn load_initial_settings() -> Value {
    let default = json!({
        "proxyHost": "",
        "proxyPort": 8080,
        "proxyType": "http",
        "proxyUser": "",
        "expectedExitIp": "",
        "healthInterval": 15,
        "maxRetryDelay": 30,
        "happPath": proxyswitch_core::settings::default_happ_path(),
        "happPort": 10808,
        "lanHost": ""
    });
    let Ok(mut client) = PipeClient::connect_command_only() else {
        return default;
    };
    match client.request(Command::GetSettings) {
        Ok(Reply::Settings { settings }) if settings.is_object() => {
            let mut merged = default;
            if let (Some(dst), Some(src)) = (merged.as_object_mut(), settings.as_object()) {
                for (k, v) in src {
                    if !v.is_null() {
                        dst.insert(k.clone(), v.clone());
                    }
                }
            }
            merged
        }
        _ => default,
    }
}

fn field_text(val: &Value, key: &str) -> String {
    match val.get(key) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn select_profile(state: &RefCell<DlgState>, combo: HWND) {
    use windows::Win32::UI::WindowsAndMessaging::BM_SETCHECK;
    let selected = unsafe { SendMessageW(combo, CB_GETCURSEL, None, None) }.0 as usize;
    let pending_updates = {
        let Ok(dialog_state) = state.try_borrow() else {
            return;
        };
        let Some(name) = dialog_state.profile_names.get(selected) else {
            return;
        };
        let Ok(mut loaded_profile) = dialog_state.loaded_profile.try_borrow_mut() else {
            return;
        };
        loaded_profile.clone_from(name);
        drop(loaded_profile);
        let endpoint = &dialog_state.initial["proxyProfiles"][name];
        let mut proxy_type_selection = None;
        let mut field_text_updates = Vec::new();
        for (key, control) in &dialog_state.controls {
            match *key {
                "proxyType" => {
                    proxy_type_selection = Some((*control, protocol_index(&endpoint["proxyType"])));
                }
                "proxyHost" | "proxyPort" | "proxyUser" | "expectedExitIp" | "password" => {
                    let wide_value: Vec<u16> = field_text(endpoint, key)
                        .encode_utf16()
                        .chain([0])
                        .collect();
                    field_text_updates.push((*control, wide_value));
                }
                _ => {}
            }
        }
        (
            proxy_type_selection,
            field_text_updates,
            dialog_state.clear_pwd,
        )
    };
    let (proxy_type_selection, field_text_updates, clear_pwd_button) = pending_updates;
    if let Some((control, index)) = proxy_type_selection {
        unsafe {
            SendMessageW(control, CB_SETCURSEL, Some(WPARAM(index)), None);
        }
    }
    for (control, wide_value) in field_text_updates {
        unsafe {
            let _ = SetWindowTextW(control, PCWSTR(wide_value.as_ptr()));
        }
    }
    unsafe {
        SendMessageW(clear_pwd_button, BM_SETCHECK, Some(WPARAM(0)), None);
    }
    update_protocol_fields(state, false);
}

fn set_dialog_save_buttons_enabled(dialog_hwnd: HWND, enabled: bool) {
    unsafe {
        if let Ok(save_btn) = GetDlgItem(Some(dialog_hwnd), ID_SAVE as i32) {
            let _ = EnableWindow(save_btn, enabled);
        }
        if let Ok(cancel_btn) = GetDlgItem(Some(dialog_hwnd), ID_CANCEL as i32) {
            let _ = EnableWindow(cancel_btn, enabled);
        }
    }
}

fn is_save_in_progress(dialog_hwnd: HWND) -> bool {
    unsafe {
        GetDlgItem(Some(dialog_hwnd), ID_SAVE as i32)
            .is_ok_and(|save_btn| !IsWindowEnabled(save_btn).as_bool())
    }
}

fn save_clicked(state: &RefCell<DlgState>) {
    let save_snapshot = {
        let Ok(dialog_state) = state.try_borrow() else {
            return;
        };
        if is_save_in_progress(dialog_state.hwnd) {
            return;
        }
        let Ok(loaded_profile_name) = dialog_state
            .loaded_profile
            .try_borrow()
            .map(|name| name.clone())
        else {
            return;
        };
        (
            dialog_state.hwnd,
            dialog_state.controls.clone(),
            dialog_state.clear_pwd,
            dialog_state.profile_names.clone(),
            loaded_profile_name,
            dialog_state.initial["settingsVersion"].as_u64(),
        )
    };
    let (
        dialog_hwnd,
        controls,
        clear_pwd_button,
        profile_names,
        loaded_profile_name,
        settings_version,
    ) = save_snapshot;
    let mut obj = serde_json::Map::new();
    let mut new_password = String::new();
    for (key, ctrl) in &controls {
        if *key == "proxyType" {
            let sel = unsafe { SendMessageW(*ctrl, CB_GETCURSEL, None, None) }.0;
            obj.insert(
                (*key).into(),
                Value::String(
                    PROTOCOLS
                        .get(sel as usize)
                        .copied()
                        .unwrap_or_default()
                        .into(),
                ),
            );
        } else {
            let text = read_hwnd_text(*ctrl);
            if *key == "password" {
                new_password = text;
            } else {
                obj.insert((*key).into(), Value::String(text.trim().to_owned()));
            }
        }
    }
    let clear_pwd = unsafe { SendMessageW(clear_pwd_button, BM_GETCHECK, None, None) }.0
        == BST_CHECKED.0 as isize;
    let prepared = (|| -> Result<Command, String> {
        let name = obj
            .remove("activeProfile")
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_default();
        if profile_names.contains(&name) && loaded_profile_name != name {
            return Err("Выберите существующий профиль из списка.".into());
        }
        let password = if clear_pwd {
            Some(PasswordChange::Delete)
        } else if !new_password.is_empty() {
            Some(PasswordChange::Replace(Secret::new(std::mem::take(
                &mut new_password,
            ))))
        } else {
            None
        };
        let version = settings_version.ok_or("Откройте настройки ещё раз после запуска службы.")?;
        Ok(Command::SaveProfile {
            name,
            settings: Value::Object(obj),
            password,
            activate: true,
            version,
        })
    })();
    zeroize_string(&mut new_password);
    match prepared {
        Ok(command) => {
            set_dialog_save_buttons_enabled(dialog_hwnd, false);
            let hwnd_raw = dialog_hwnd.0 as usize;
            std::thread::spawn(move || {
                let outcome = PipeClient::connect_command_only()
                    .and_then(|mut client| client.request(command).map(|_| ()));
                let boxed = Box::into_raw(Box::new(outcome));
                if unsafe {
                    PostMessageW(
                        Some(HWND(hwnd_raw as _)),
                        WM_SAVE_DONE,
                        WPARAM(0),
                        LPARAM(boxed as isize),
                    )
                }
                .is_err()
                {
                    unsafe { drop(Box::from_raw(boxed)) };
                }
            });
        }
        Err(msg) => {
            let wmsg: Vec<u16> = msg.encode_utf16().chain([0]).collect();
            unsafe {
                MessageBoxW(
                    Some(dialog_hwnd),
                    PCWSTR(wmsg.as_ptr()),
                    w!("Настройки"),
                    MB_OK | MB_ICONWARNING,
                );
            }
        }
    }
}

fn read_hwnd_text(hwnd: HWND) -> String {
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len + 1) as usize];
    let copied = unsafe { GetWindowTextW(hwnd, &mut buf) } as usize;
    let extracted = String::from_utf16_lossy(&buf[..copied.min(buf.len())]);
    zeroize_u16_slice(&mut buf);
    extracted
}

fn register_class(hinstance: HINSTANCE) {
    let wc = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(dlg_proc),
        hInstance: hinstance,
        lpszClassName: w!("ProxySwitchSettingsDlg"),
        ..Default::default()
    };
    // SAFETY: registering class once per process; duplicate registration is harmless.
    unsafe {
        let _ = RegisterClassExW(&wc);
    }
}

unsafe extern "system" fn dlg_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == windows::Win32::UI::WindowsAndMessaging::WM_NCCREATE {
        let cs = unsafe {
            &*(lparam.0 as *const windows::Win32::UI::WindowsAndMessaging::CREATESTRUCTW)
        };
        unsafe {
            windows::Win32::UI::WindowsAndMessaging::SetWindowLongPtrW(
                hwnd,
                windows::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
                cs.lpCreateParams as isize,
            );
        }
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let ptr = unsafe {
        windows::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(
            hwnd,
            windows::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
        )
    } as *const RefCell<DlgState>;
    if ptr.is_null() {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let state = unsafe { &*ptr };

    match msg {
        WM_ERASEBKGND => {
            let Ok(bg_brush) = state.try_borrow().map(|dialog_state| dialog_state.bg_brush) else {
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            };
            let hdc = HDC(wparam.0 as _);
            let mut rc = RECT::default();
            unsafe {
                let _ = GetClientRect(hwnd, &mut rc);
                let _ = FillRect(hdc, &rc, bg_brush);
            }
            LRESULT(1)
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            let Ok(bg_brush) = state.try_borrow().map(|dialog_state| dialog_state.bg_brush) else {
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            };
            let hdc = HDC(wparam.0 as _);
            unsafe {
                SetBkMode(hdc, TRANSPARENT);
                SetTextColor(hdc, colorref(TEXT_BUTTON));
            }
            LRESULT(bg_brush.0 as isize)
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => {
            let Ok(input_brush) = state
                .try_borrow()
                .map(|dialog_state| dialog_state.input_brush)
            else {
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            };
            let hdc = HDC(wparam.0 as _);
            unsafe {
                SetBkColor(hdc, colorref(INPUT_BG));
                SetTextColor(hdc, colorref(TEXT_BRIGHT));
            }
            LRESULT(input_brush.0 as isize)
        }
        WM_DRAWITEM => {
            let dis = unsafe { &*(lparam.0 as *const DRAWITEMSTRUCT) };
            draw_dialog_button(dis);
            LRESULT(1)
        }
        WM_COMMAND => {
            let notify = ((wparam.0 >> 16) & 0xFFFF) as u32;
            let id = (wparam.0 & 0xFFFF) as isize;
            if id == ID_TYPE && notify == windows::Win32::UI::WindowsAndMessaging::CBN_SELCHANGE {
                update_protocol_fields(state, true);
                return LRESULT(0);
            }
            if id == ID_PROFILE && notify == windows::Win32::UI::WindowsAndMessaging::CBN_SELCHANGE
            {
                select_profile(state, HWND(lparam.0 as _));
                return LRESULT(0);
            }
            if lparam.0 != 0 && notify != 0 {
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            }
            if id == ID_SAVE {
                save_clicked(state);
                return LRESULT(0);
            }
            if id == ID_CANCEL {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                return LRESULT(0);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_SAVE_DONE => {
            let outcome = *unsafe { Box::from_raw(lparam.0 as *mut Result<(), String>) };
            match outcome {
                Ok(()) => {
                    let pwd_hwnd = state.try_borrow().ok().and_then(|dialog_state| {
                        dialog_state.saved_ok.set(true);
                        dialog_state
                            .controls
                            .iter()
                            .find(|(k, _)| *k == "password")
                            .map(|(_, h)| *h)
                    });
                    if let Some(pwd_hwnd) = pwd_hwnd {
                        unsafe {
                            let _ = SetWindowTextW(pwd_hwnd, w!(""));
                        }
                    }
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                }
                Err(msg) => {
                    set_dialog_save_buttons_enabled(hwnd, true);
                    let wmsg: Vec<u16> = msg.encode_utf16().chain([0]).collect();
                    unsafe {
                        MessageBoxW(
                            Some(hwnd),
                            PCWSTR(wmsg.as_ptr()),
                            w!("Настройки"),
                            MB_OK | MB_ICONWARNING,
                        );
                    }
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            if !is_save_in_progress(hwnd) {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
            LRESULT(0)
        }
        windows::Win32::UI::WindowsAndMessaging::WM_DESTROY => {
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

pub(crate) fn draw_dialog_button(dis: &DRAWITEMSTRUCT) {
    let is_primary = dis.CtlID as isize == ID_SAVE
        || dis.CtlID == 4003
        || dis.CtlID as isize == crate::exceptions_dlg::ID_ADD_SITE;
    let selected = (dis.itemState.0 & ODS_SELECTED.0) != 0;
    let disabled = (dis.itemState.0 & ODS_DISABLED.0) != 0;
    let bg = if is_primary {
        if disabled {
            0x1E3A34
        } else if selected {
            0x059669
        } else {
            0x10B981
        }
    } else if selected {
        0x283548
    } else {
        BTN_SECONDARY_BG
    };
    let fg = if is_primary {
        0xFFFFFF
    } else {
        BTN_SECONDARY_FG
    };
    unsafe {
        let dc_brush = HBRUSH(GetStockObject(DC_BRUSH).0);
        let prev_brush_color = SetDCBrushColor(dis.hDC, colorref(bg));
        let _ = FillRect(dis.hDC, &dis.rcItem, dc_brush);
        if !is_primary {
            let _ = SetDCBrushColor(dis.hDC, colorref(BTN_SECONDARY_BORDER));
            let _ = FrameRect(dis.hDC, &dis.rcItem, dc_brush);
        }
        let _ = SetDCBrushColor(dis.hDC, prev_brush_color);
        let mut buf = [0u16; 128];
        let n = GetWindowTextW(dis.hwndItem, &mut buf) as usize;
        SetBkMode(dis.hDC, TRANSPARENT);
        SetTextColor(dis.hDC, colorref(if disabled { TEXT_SUBTLE } else { fg }));
        let mut rc = dis.rcItem;
        let _ = DrawTextW(
            dis.hDC,
            &mut buf[..n],
            &mut rc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
    }
}

pub(crate) fn colorref(rgb: u32) -> COLORREF {
    let r = (rgb >> 16) & 0xFF;
    let g = (rgb >> 8) & 0xFF;
    let b = rgb & 0xFF;
    COLORREF((b << 16) | (g << 8) | r)
}

#[allow(dead_code)]
fn _keep_text_primary() -> u32 {
    TEXT_PRIMARY
}
