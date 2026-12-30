use crate::pipe::PipeClient;
use crate::settings_dlg::{colorref, draw_dialog_button};
use crate::theme::{BG_TOP, INPUT_BG, MINT, TEXT_PRIMARY, TEXT_SUBTLE};
use proxyswitch_core::ipc::{Command, Reply};
use proxyswitch_core::settings::{
    ERR_BYPASS_DOMAIN, ERR_BYPASS_LIMIT, MAX_BYPASS_DOMAINS, covering_bypass_domain,
    describe_rejected_entries, split_bypass_domain_entries,
};
use serde_json::Value;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver};
use windows::Win32::Foundation::{HGLOBAL, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::DwmSetWindowAttribute;
use windows::Win32::Graphics::Gdi::{
    CreateFontW, CreateSolidBrush, DeleteObject, FONT_CHARSET, FONT_CLIP_PRECISION,
    FONT_OUTPUT_PRECISION, FONT_QUALITY, FillRect, HBRUSH, HDC, HFONT, InvalidateRect, SetBkColor,
    SetBkMode, SetTextColor, TRANSPARENT,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
};
use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::System::Ole::CF_UNICODETEXT;
use windows::Win32::System::SystemServices::SS_ENDELLIPSIS;
use windows::Win32::UI::Controls::DRAWITEMSTRUCT;
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows::Win32::UI::WindowsAndMessaging::{
    BS_DEFPUSHBUTTON, BS_OWNERDRAW, BS_PUSHBUTTON, CREATESTRUCTW, CreateWindowExW, DefWindowProcW,
    DestroyWindow, DispatchMessageW, ES_AUTOHSCROLL, GWLP_USERDATA, GetClientRect, GetMessageW,
    GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW, HMENU, IsDialogMessageW, LB_ADDSTRING,
    LB_GETCURSEL, LB_RESETCONTENT, LB_SETCURSEL, LBN_SELCHANGE, LBS_NOINTEGRALHEIGHT, LBS_NOTIFY,
    MSG, PostMessageW, PostQuitMessage, RegisterClassExW, SW_SHOW, SendMessageW,
    SetForegroundWindow, SetWindowLongPtrW, SetWindowTextW, ShowWindow, TranslateMessage,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLOSE, WM_COMMAND, WM_CTLCOLORBTN, WM_CTLCOLOREDIT,
    WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DRAWITEM, WM_ERASEBKGND, WM_KEYDOWN,
    WM_NCCREATE, WM_SETFONT, WNDCLASSEXW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_EX_DLGMODALFRAME,
    WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};
use windows::core::{PCWSTR, w};

const ID_SITE_INPUT: isize = 5001;
pub(crate) const ID_ADD_SITE: isize = 5002;
const ID_PASTE_ADD: isize = 5003;
const ID_SITE_LIST: isize = 5004;
const ID_REMOVE_SITE: isize = 5005;
const ID_CLOSE: isize = 5006;
const ID_COPY_LIST: isize = 5007;
const ID_OK_BUTTON: isize = 1;

const EM_SETCUEBANNER: u32 = 0x1501;
const VK_RETURN_KEY: usize = 0x0D;
const VK_ESCAPE_KEY: usize = 0x1B;
const VK_DELETE_KEY: usize = 0x2E;
const STATUS_WARN_COLOR: u32 = 0xFFC47E;
/// Room for 200 domains of the greatest length with a scheme and a separator.
const MAX_CLIPBOARD_UNITS: usize = 64 * 1024;

const WM_EXCEPTIONS_READY: u32 = WM_APP + 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StatusTone {
    Neutral,
    Success,
    Warning,
}

struct LoadedExceptions {
    domains: Vec<String>,
    settings_version: Option<u64>,
    load_error: Option<String>,
}

enum ExceptionsReply {
    Loaded(LoadedExceptions),
    Saved {
        outcome: Result<LoadedExceptions, String>,
        success: SaveSuccess,
    },
}

/// What the dialog shows after the service has accepted a new list.
struct SaveSuccess {
    message: String,
    tone: StatusTone,
    selected_domain: Option<String>,
    /// New text of the input field; `None` leaves it alone.
    input_text: Option<String>,
}

struct ExceptionsDialogState {
    pending: Option<Receiver<ExceptionsReply>>,
    domains: Vec<String>,
    settings_version: Option<u64>,
    is_tunnel_active: bool,
    has_saved_changes: Cell<bool>,
    status_tone: StatusTone,
    hwnd: HWND,
    site_input: HWND,
    add_button: HWND,
    paste_button: HWND,
    status_label: HWND,
    list_title_label: HWND,
    site_list: HWND,
    remove_button: HWND,
    copy_button: HWND,
    close_button: HWND,
    bg_brush: HBRUSH,
    input_brush: HBRUSH,
    font: HFONT,
}

impl Drop for ExceptionsDialogState {
    fn drop(&mut self) {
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

pub fn format_site_count(count: usize) -> String {
    if count == 0 {
        return "Нет".into();
    }
    let last_two = count % 100;
    let noun = if (11..=14).contains(&last_two) {
        "сайтов"
    } else {
        match count % 10 {
            1 => "сайт",
            2..=4 => "сайта",
            _ => "сайтов",
        }
    };
    format!("{count} {noun}")
}

pub fn show_exceptions_dialog(parent: HWND, hinstance: HINSTANCE, is_tunnel_active: bool) -> bool {
    register_class(hinstance);

    let dpi = unsafe { GetDpiForWindow(parent) }.max(96);
    let scale = |dip: i32| (dip as f32 * dpi as f32 / 96.0).round() as i32;
    let dialog_width = scale(556);
    let dialog_height = scale(492);
    let (origin_x, origin_y) =
        crate::window::center_on_parent_monitor(parent, dialog_width, dialog_height);

    let state = Rc::new(RefCell::new(ExceptionsDialogState {
        pending: None,
        domains: Vec::new(),
        settings_version: None,
        is_tunnel_active,
        has_saved_changes: Cell::new(false),
        status_tone: StatusTone::Neutral,
        hwnd: HWND::default(),
        site_input: HWND::default(),
        add_button: HWND::default(),
        paste_button: HWND::default(),
        status_label: HWND::default(),
        list_title_label: HWND::default(),
        site_list: HWND::default(),
        remove_button: HWND::default(),
        copy_button: HWND::default(),
        close_button: HWND::default(),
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

    let state_ptr = Rc::into_raw(Rc::clone(&state));
    let dialog_hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(WS_EX_DLGMODALFRAME.0),
            w!("ProxySwitchExceptionsDlg"),
            w!("Исключения ProxySwitch"),
            WINDOW_STYLE(WS_POPUP.0 | WS_CAPTION.0 | WS_SYSMENU.0),
            origin_x,
            origin_y,
            dialog_width,
            dialog_height,
            Some(parent),
            None,
            Some(hinstance),
            Some(state_ptr.cast()),
        )
    }
    .unwrap_or_default();

    if dialog_hwnd.is_invalid() {
        unsafe { drop(Rc::from_raw(state_ptr)) };
        return false;
    }

    let dark_mode_enabled = 1i32;
    let caption_color = crate::theme::DWM_CAPTION;
    unsafe {
        let _ = DwmSetWindowAttribute(
            dialog_hwnd,
            windows::Win32::Graphics::Dwm::DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const dark_mode_enabled).cast(),
            4,
        );
        let _ = DwmSetWindowAttribute(
            dialog_hwnd,
            windows::Win32::Graphics::Dwm::DWMWA_CAPTION_COLOR,
            (&raw const caption_color).cast(),
            4,
        );
    }

    create_controls(&state, dialog_hwnd, hinstance, &scale);
    set_controls_busy(&state, true);
    set_status_message(&state, "Загружаем список исключений…", StatusTone::Neutral);

    let loading = dispatch_async(&state, dialog_hwnd, || {
        ExceptionsReply::Loaded(load_exceptions_from_service())
    });

    unsafe {
        let _ = EnableWindow(parent, false);
        let _ = ShowWindow(dialog_hwnd, SW_SHOW);
        if let Err(error_message) = loading {
            set_controls_busy(&state, false);
            set_status_message(&state, &error_message, StatusTone::Warning);
        }
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if msg.hwnd == dialog_hwnd && msg.message == WM_EXCEPTIONS_READY {
                handle_async_reply(&state);
                continue;
            }
            if handle_dialog_shortcut(&state, dialog_hwnd, &msg) {
                continue;
            }
            if !IsDialogMessageW(dialog_hwnd, &msg).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        let _ = EnableWindow(parent, true);
        let _ = SetForegroundWindow(parent);
        drop(Rc::from_raw(state_ptr));
    }

    state
        .try_borrow()
        .is_ok_and(|dialog_state| dialog_state.has_saved_changes.get())
}

fn handle_dialog_shortcut(
    state: &RefCell<ExceptionsDialogState>,
    dialog_hwnd: HWND,
    msg: &MSG,
) -> bool {
    if msg.message != WM_KEYDOWN {
        return false;
    }
    let Ok((site_input, site_list, is_pending)) = state.try_borrow().map(|dialog_state| {
        (
            dialog_state.site_input,
            dialog_state.site_list,
            dialog_state.pending.is_some(),
        )
    }) else {
        return false;
    };
    match msg.wParam.0 {
        VK_RETURN_KEY if msg.hwnd == site_input => {
            if !is_pending {
                add_sites_from_input(state);
            }
            true
        }
        VK_DELETE_KEY if msg.hwnd == site_list => {
            if !is_pending {
                remove_selected_site(state);
            }
            true
        }
        VK_ESCAPE_KEY => {
            if !is_pending {
                unsafe {
                    let _ = PostMessageW(Some(dialog_hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
                }
            }
            true
        }
        _ => false,
    }
}

fn create_controls(
    state: &RefCell<ExceptionsDialogState>,
    dialog_hwnd: HWND,
    hinstance: HINSTANCE,
    scale: &dyn Fn(i32) -> i32,
) {
    let font = state.borrow().font;
    let apply_font = |hwnd: HWND| unsafe {
        SendMessageW(
            hwnd,
            WM_SETFONT,
            Some(WPARAM(font.0 as usize)),
            Some(LPARAM(1)),
        );
    };

    let intro_label = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("STATIC"),
            w!("Сайты из списка открываются напрямую, в обход прокси.\nПоддомены учитываются автоматически."),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0),
            scale(20),
            scale(16),
            scale(500),
            scale(40),
            Some(dialog_hwnd),
            None,
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    apply_font(intro_label);

    let site_input = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("EDIT"),
            w!(""),
            WINDOW_STYLE(
                WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | WS_BORDER.0 | ES_AUTOHSCROLL as u32,
            ),
            scale(20),
            scale(64),
            scale(292),
            scale(30),
            Some(dialog_hwnd),
            Some(HMENU(ID_SITE_INPUT as *mut _)),
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    apply_font(site_input);
    let cue_text: Vec<u16> = "Вставьте ссылку, например https://portal.example.org/"
        .encode_utf16()
        .chain([0])
        .collect();
    unsafe {
        SendMessageW(
            site_input,
            EM_SETCUEBANNER,
            Some(WPARAM(1)),
            Some(LPARAM(cue_text.as_ptr() as isize)),
        );
    }

    let add_button = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            w!("Добавить"),
            WINDOW_STYLE(
                WS_CHILD.0
                    | WS_VISIBLE.0
                    | WS_TABSTOP.0
                    | BS_DEFPUSHBUTTON as u32
                    | BS_OWNERDRAW as u32,
            ),
            scale(320),
            scale(63),
            scale(96),
            scale(32),
            Some(dialog_hwnd),
            Some(HMENU(ID_ADD_SITE as *mut _)),
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    apply_font(add_button);

    let paste_button = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            w!("Из буфера"),
            WINDOW_STYLE(
                WS_CHILD.0
                    | WS_VISIBLE.0
                    | WS_TABSTOP.0
                    | BS_PUSHBUTTON as u32
                    | BS_OWNERDRAW as u32,
            ),
            scale(424),
            scale(63),
            scale(96),
            scale(32),
            Some(dialog_hwnd),
            Some(HMENU(ID_PASTE_ADD as *mut _)),
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    apply_font(paste_button);

    let status_label = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("STATIC"),
            w!(""),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | SS_ENDELLIPSIS.0),
            scale(20),
            scale(104),
            scale(500),
            scale(22),
            Some(dialog_hwnd),
            None,
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    apply_font(status_label);

    let list_title_label = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("STATIC"),
            w!("Список исключений"),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0),
            scale(20),
            scale(134),
            scale(500),
            scale(20),
            Some(dialog_hwnd),
            None,
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    apply_font(list_title_label);

    let site_list = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("LISTBOX"),
            PCWSTR::null(),
            WINDOW_STYLE(
                WS_CHILD.0
                    | WS_VISIBLE.0
                    | WS_TABSTOP.0
                    | WS_BORDER.0
                    | WS_VSCROLL.0
                    | LBS_NOTIFY as u32
                    | LBS_NOINTEGRALHEIGHT as u32,
            ),
            scale(20),
            scale(158),
            scale(500),
            scale(236),
            Some(dialog_hwnd),
            Some(HMENU(ID_SITE_LIST as *mut _)),
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    apply_font(site_list);

    let remove_button = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            w!("Удалить выбранный"),
            WINDOW_STYLE(
                WS_CHILD.0
                    | WS_VISIBLE.0
                    | WS_TABSTOP.0
                    | BS_PUSHBUTTON as u32
                    | BS_OWNERDRAW as u32,
            ),
            scale(20),
            scale(408),
            scale(168),
            scale(32),
            Some(dialog_hwnd),
            Some(HMENU(ID_REMOVE_SITE as *mut _)),
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    apply_font(remove_button);

    let copy_button = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            w!("Скопировать список"),
            WINDOW_STYLE(
                WS_CHILD.0
                    | WS_VISIBLE.0
                    | WS_TABSTOP.0
                    | BS_PUSHBUTTON as u32
                    | BS_OWNERDRAW as u32,
            ),
            scale(198),
            scale(408),
            scale(168),
            scale(32),
            Some(dialog_hwnd),
            Some(HMENU(ID_COPY_LIST as *mut _)),
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    apply_font(copy_button);

    let close_button = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            w!("Закрыть"),
            WINDOW_STYLE(
                WS_CHILD.0
                    | WS_VISIBLE.0
                    | WS_TABSTOP.0
                    | BS_PUSHBUTTON as u32
                    | BS_OWNERDRAW as u32,
            ),
            scale(410),
            scale(408),
            scale(110),
            scale(32),
            Some(dialog_hwnd),
            Some(HMENU(ID_CLOSE as *mut _)),
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    apply_font(close_button);

    let mut dialog_state = state.borrow_mut();
    dialog_state.hwnd = dialog_hwnd;
    dialog_state.site_input = site_input;
    dialog_state.add_button = add_button;
    dialog_state.paste_button = paste_button;
    dialog_state.status_label = status_label;
    dialog_state.list_title_label = list_title_label;
    dialog_state.site_list = site_list;
    dialog_state.remove_button = remove_button;
    dialog_state.copy_button = copy_button;
    dialog_state.close_button = close_button;
}

fn dispatch_async(
    state: &RefCell<ExceptionsDialogState>,
    hwnd: HWND,
    job: impl FnOnce() -> ExceptionsReply + Send + 'static,
) -> Result<(), String> {
    let (sender, receiver) = mpsc::channel();
    let target_hwnd = hwnd.0 as usize;
    std::thread::Builder::new()
        .spawn(move || {
            if sender.send(job()).is_ok() {
                unsafe {
                    let _ = PostMessageW(
                        Some(HWND(target_hwnd as _)),
                        WM_EXCEPTIONS_READY,
                        WPARAM(0),
                        LPARAM(0),
                    );
                }
            }
        })
        .map_err(|error| error.to_string())?;
    state
        .try_borrow_mut()
        .map_err(|_| "Дождитесь завершения операции.")?
        .pending = Some(receiver);
    Ok(())
}

fn take_async_reply(state: &RefCell<ExceptionsDialogState>) -> Option<ExceptionsReply> {
    let mut dialog_state = state.try_borrow_mut().ok()?;
    let reply = dialog_state.pending.as_ref()?.try_recv().ok()?;
    dialog_state.pending = None;
    Some(reply)
}

fn handle_async_reply(state: &RefCell<ExceptionsDialogState>) {
    let Some(reply) = take_async_reply(state) else {
        return;
    };
    match reply {
        ExceptionsReply::Loaded(loaded) => {
            let load_error = loaded.load_error.clone();
            apply_loaded_exceptions(state, loaded, None);
            set_controls_busy(state, false);
            if let Some(error_message) = load_error {
                set_status_message(state, &error_message, StatusTone::Warning);
            } else {
                set_status_message(
                    state,
                    "Вставьте ссылку в поле выше и нажмите Enter.",
                    StatusTone::Neutral,
                );
            }
            focus_site_input(state);
        }
        ExceptionsReply::Saved { outcome, success } => {
            match outcome {
                Ok(loaded) => {
                    if let Ok(dialog_state) = state.try_borrow() {
                        dialog_state.has_saved_changes.set(true);
                    }
                    apply_loaded_exceptions(state, loaded, success.selected_domain.as_deref());
                    if let Some(text) = &success.input_text {
                        set_site_input(state, text);
                    }
                    set_controls_busy(state, false);
                    set_status_message(state, &success.message, success.tone);
                }
                Err(error_message) => {
                    set_controls_busy(state, false);
                    set_status_message(state, &error_message, StatusTone::Warning);
                }
            }
            focus_site_input(state);
        }
    }
}

fn load_exceptions_from_service() -> LoadedExceptions {
    let Ok(mut client) = PipeClient::connect_command_only() else {
        return LoadedExceptions {
            domains: Vec::new(),
            settings_version: None,
            load_error: Some("Служба ProxySwitch недоступна.".into()),
        };
    };
    match client.request(Command::GetSettings) {
        Ok(Reply::Settings { settings }) => parse_loaded_settings(&settings),
        Ok(_) => LoadedExceptions {
            domains: Vec::new(),
            settings_version: None,
            load_error: Some("Служба вернула неожиданный ответ.".into()),
        },
        Err(error_message) => LoadedExceptions {
            domains: Vec::new(),
            settings_version: None,
            load_error: Some(error_message),
        },
    }
}

fn parse_loaded_settings(settings: &Value) -> LoadedExceptions {
    let domains = settings
        .get("bypassDomains")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<String>>()
        })
        .unwrap_or_default();
    let settings_version = settings.get("settingsVersion").and_then(Value::as_u64);
    LoadedExceptions {
        domains,
        settings_version,
        load_error: None,
    }
}

fn apply_loaded_exceptions(
    state: &RefCell<ExceptionsDialogState>,
    loaded: LoadedExceptions,
    select_domain: Option<&str>,
) {
    let Ok((site_list, list_title_label, domains)) =
        state.try_borrow_mut().map(|mut dialog_state| {
            dialog_state.domains = loaded.domains;
            dialog_state.settings_version = loaded.settings_version;
            (
                dialog_state.site_list,
                dialog_state.list_title_label,
                dialog_state.domains.clone(),
            )
        })
    else {
        return;
    };

    let title_text = format!("Список исключений · {}", format_site_count(domains.len()));
    let title_wide: Vec<u16> = title_text.encode_utf16().chain([0]).collect();
    unsafe {
        let _ = SetWindowTextW(list_title_label, PCWSTR(title_wide.as_ptr()));
        SendMessageW(site_list, LB_RESETCONTENT, None, None);
        for domain in &domains {
            let wide_domain: Vec<u16> = domain.encode_utf16().chain([0]).collect();
            SendMessageW(
                site_list,
                LB_ADDSTRING,
                None,
                Some(LPARAM(wide_domain.as_ptr() as isize)),
            );
        }
        if let Some(target_domain) = select_domain
            && let Some(position) = domains.iter().position(|entry| entry == target_domain)
        {
            SendMessageW(site_list, LB_SETCURSEL, Some(WPARAM(position)), None);
        }
    }
    sync_list_buttons_enabled(state);
}

fn add_sites_from_input(state: &RefCell<ExceptionsDialogState>) {
    let Ok(site_input) = state
        .try_borrow()
        .map(|dialog_state| dialog_state.site_input)
    else {
        return;
    };
    let raw_text = read_hwnd_text(site_input);
    submit_raw_sites(state, &raw_text, true);
}

fn add_sites_from_clipboard(state: &RefCell<ExceptionsDialogState>) {
    let Ok(dialog_hwnd) = state.try_borrow().map(|dialog_state| dialog_state.hwnd) else {
        return;
    };
    let Some(clipboard_text) = read_clipboard_text(dialog_hwnd) else {
        set_status_message(
            state,
            "Текст недоступен или слишком длинный. Скопируйте список ещё раз по частям.",
            StatusTone::Warning,
        );
        focus_site_input(state);
        return;
    };
    submit_raw_sites(state, &clipboard_text, false);
}

/// What a pasted text changes in the list, before anything is sent to the service.
#[derive(Debug, Default, PartialEq, Eq)]
struct AdditionPlan {
    updated: Vec<String>,
    added: Vec<String>,
    /// An entry the list needs no change for: the entry and the listed domain responsible for it.
    known: Option<(String, String)>,
    rejected: Vec<String>,
}

fn plan_addition(current: &[String], raw_text: &str) -> AdditionPlan {
    let entries = split_bypass_domain_entries(raw_text);
    let mut plan = AdditionPlan {
        updated: current.to_vec(),
        rejected: entries.rejected,
        ..Default::default()
    };
    for entry in entries.domains {
        let listed = plan
            .updated
            .iter()
            .find(|domain| **domain == entry)
            .cloned()
            .or_else(|| covering_bypass_domain(&plan.updated, &entry).map(str::to_owned));
        if let Some(listed) = listed {
            plan.known.get_or_insert((entry, listed));
        } else {
            plan.updated.push(entry.clone());
            plan.added.push(entry);
        }
    }
    plan
}

impl AdditionPlan {
    fn message(&self, is_tunnel_active: bool) -> (String, StatusTone) {
        let mut parts = Vec::new();
        match (self.added.as_slice(), &self.known) {
            ([], Some((entry, listed))) if entry == listed => {
                parts.push(format!("Уже в списке: {listed}"));
            }
            ([], Some((entry, listed))) => {
                parts.push(format!("{entry} уже учтён правилом {listed}"));
            }
            ([], None) if self.rejected.is_empty() => parts.push(ERR_BYPASS_DOMAIN.into()),
            ([], None) => {}
            ([domain], _) => parts.push(format!("Добавлено: {domain}")),
            (domains, _) => {
                parts.push(format!("Добавлено: {}", format_site_count(domains.len())));
            }
        }
        if !self.rejected.is_empty() {
            parts.push(describe_rejected_entries(&self.rejected));
        }
        if self.added.is_empty() && self.known.is_none() && !self.rejected.is_empty() {
            parts.push("Пример: portal.example.org".into());
        }
        if !self.added.is_empty() && is_tunnel_active {
            parts.push("туннель обновляется".into());
        }
        let tone = match (self.rejected.is_empty(), self.added.is_empty(), &self.known) {
            (false, ..) | (_, true, None) => StatusTone::Warning,
            (true, false, _) => StatusTone::Success,
            (true, true, Some(_)) => StatusTone::Neutral,
        };
        (parts.join(" · "), tone)
    }
}

fn submit_raw_sites(state: &RefCell<ExceptionsDialogState>, raw_text: &str, is_typed: bool) {
    let snapshot = {
        let Ok(dialog_state) = state.try_borrow() else {
            return;
        };
        if dialog_state.pending.is_some() {
            return;
        }
        (
            dialog_state.hwnd,
            dialog_state.site_list,
            plan_addition(&dialog_state.domains, raw_text),
            dialog_state.settings_version,
            dialog_state.is_tunnel_active,
        )
    };
    let (dialog_hwnd, site_list, plan, settings_version, is_tunnel_active) = snapshot;
    let (message, tone) = plan.message(is_tunnel_active);
    // What was not recognized stays in the field to be corrected.
    let input_text = is_typed.then(|| plan.rejected.join(" "));

    if plan.added.is_empty() {
        if let Some((_, listed)) = &plan.known {
            if let Some(index) = plan.updated.iter().position(|domain| domain == listed) {
                unsafe {
                    SendMessageW(site_list, LB_SETCURSEL, Some(WPARAM(index)), None);
                }
                sync_list_buttons_enabled(state);
            }
            if let Some(text) = &input_text {
                set_site_input(state, text);
            }
        }
        set_status_message(state, &message, tone);
        focus_site_input(state);
        return;
    }

    if plan.updated.len() > MAX_BYPASS_DOMAINS {
        set_status_message(state, ERR_BYPASS_LIMIT, StatusTone::Warning);
        focus_site_input(state);
        return;
    }

    let Some(version) = settings_version else {
        set_status_message(
            state,
            "Откройте исключения повторно после запуска службы.",
            StatusTone::Warning,
        );
        return;
    };

    let success = SaveSuccess {
        message,
        tone,
        selected_domain: plan.added.last().cloned(),
        input_text,
    };
    save_updated_domains(state, dialog_hwnd, plan.updated, version, success);
}

fn copy_site_list(state: &RefCell<ExceptionsDialogState>) {
    let Ok((dialog_hwnd, domains)) = state
        .try_borrow()
        .map(|dialog_state| (dialog_state.hwnd, dialog_state.domains.clone()))
    else {
        return;
    };
    if domains.is_empty() {
        return;
    }
    if crate::window::copy_text_to_clipboard(dialog_hwnd, &domains.join("\r\n")) {
        let message = format!("Скопировано: {}", format_site_count(domains.len()));
        set_status_message(state, &message, StatusTone::Success);
    } else {
        set_status_message(
            state,
            "Буфер обмена занят другой программой. Повторите ещё раз.",
            StatusTone::Warning,
        );
    }
}

fn remove_selected_site(state: &RefCell<ExceptionsDialogState>) {
    let snapshot = {
        let Ok(dialog_state) = state.try_borrow() else {
            return;
        };
        if dialog_state.pending.is_some() {
            return;
        }
        (
            dialog_state.hwnd,
            dialog_state.site_list,
            dialog_state.domains.clone(),
            dialog_state.settings_version,
            dialog_state.is_tunnel_active,
        )
    };
    let (dialog_hwnd, site_list, mut updated_domains, settings_version, is_tunnel_active) =
        snapshot;

    let selected_index = unsafe { SendMessageW(site_list, LB_GETCURSEL, None, None) }.0;
    if selected_index < 0 {
        return;
    }
    let selected_index = selected_index as usize;
    if selected_index >= updated_domains.len() {
        return;
    }
    let Some(version) = settings_version else {
        set_status_message(
            state,
            "Откройте исключения повторно после запуска службы.",
            StatusTone::Warning,
        );
        return;
    };

    let removed_domain = updated_domains.remove(selected_index);
    let next_selected = updated_domains
        .get(selected_index.min(updated_domains.len().saturating_sub(1)))
        .cloned();
    let suffix = if is_tunnel_active {
        " · туннель обновляется"
    } else {
        ""
    };
    let success = SaveSuccess {
        message: format!("Удалено: {removed_domain}{suffix}"),
        tone: StatusTone::Success,
        selected_domain: next_selected,
        input_text: None,
    };

    save_updated_domains(state, dialog_hwnd, updated_domains, version, success);
}

fn save_updated_domains(
    state: &RefCell<ExceptionsDialogState>,
    dialog_hwnd: HWND,
    updated_domains: Vec<String>,
    version: u64,
    success: SaveSuccess,
) {
    set_controls_busy(state, true);
    set_status_message(state, "Сохраняем исключения…", StatusTone::Neutral);

    let result = dispatch_async(state, dialog_hwnd, move || {
        let outcome = PipeClient::connect_command_only().and_then(|mut client| {
            match client.request(Command::SaveBypassDomains {
                domains: updated_domains,
                version,
            })? {
                Reply::Settings { settings } => Ok(parse_loaded_settings(&settings)),
                Reply::Done => Ok(load_exceptions_from_service()),
                _ => Err("Служба вернула неожиданный ответ.".into()),
            }
        });
        ExceptionsReply::Saved { outcome, success }
    });
    if let Err(error_message) = result {
        set_controls_busy(state, false);
        set_status_message(state, &error_message, StatusTone::Warning);
    }
}

fn set_controls_busy(state: &RefCell<ExceptionsDialogState>, is_busy: bool) {
    let Ok((always, on_list)) = state.try_borrow().map(|dialog_state| {
        (
            [
                dialog_state.site_input,
                dialog_state.add_button,
                dialog_state.paste_button,
                dialog_state.site_list,
                dialog_state.close_button,
            ],
            [dialog_state.remove_button, dialog_state.copy_button],
        )
    }) else {
        return;
    };
    for control in always {
        unsafe {
            let _ = EnableWindow(control, !is_busy);
        }
    }
    if is_busy {
        for control in on_list {
            unsafe {
                let _ = EnableWindow(control, false);
            }
        }
    } else {
        sync_list_buttons_enabled(state);
    }
}

fn sync_list_buttons_enabled(state: &RefCell<ExceptionsDialogState>) {
    let Ok((site_list, remove_button, copy_button, has_sites, is_busy)) =
        state.try_borrow().map(|dialog_state| {
            (
                dialog_state.site_list,
                dialog_state.remove_button,
                dialog_state.copy_button,
                !dialog_state.domains.is_empty(),
                dialog_state.pending.is_some(),
            )
        })
    else {
        return;
    };
    let has_selection = unsafe { SendMessageW(site_list, LB_GETCURSEL, None, None) }.0 >= 0;
    unsafe {
        let _ = EnableWindow(remove_button, !is_busy && has_selection);
        let _ = EnableWindow(copy_button, !is_busy && has_sites);
    }
}

fn set_status_message(state: &RefCell<ExceptionsDialogState>, text: &str, tone: StatusTone) {
    let Ok(status_label) = state.try_borrow_mut().map(|mut dialog_state| {
        dialog_state.status_tone = tone;
        dialog_state.status_label
    }) else {
        return;
    };
    let wide_text: Vec<u16> = text.encode_utf16().chain([0]).collect();
    unsafe {
        let _ = SetWindowTextW(status_label, PCWSTR(wide_text.as_ptr()));
        let _ = InvalidateRect(Some(status_label), None, true);
    }
}

fn set_site_input(state: &RefCell<ExceptionsDialogState>, text: &str) {
    if let Ok(site_input) = state
        .try_borrow()
        .map(|dialog_state| dialog_state.site_input)
    {
        let wide_text: Vec<u16> = text.encode_utf16().chain([0]).collect();
        unsafe {
            let _ = SetWindowTextW(site_input, PCWSTR(wide_text.as_ptr()));
        }
    }
}

fn focus_site_input(state: &RefCell<ExceptionsDialogState>) {
    if let Ok(site_input) = state
        .try_borrow()
        .map(|dialog_state| dialog_state.site_input)
    {
        unsafe {
            let _ = SetFocus(Some(site_input));
        }
    }
}

fn read_hwnd_text(hwnd: HWND) -> String {
    let length = unsafe { GetWindowTextLengthW(hwnd) };
    if length <= 0 {
        return String::new();
    }
    let mut buffer = vec![0u16; (length + 1) as usize];
    let copied = unsafe { GetWindowTextW(hwnd, &mut buffer) } as usize;
    String::from_utf16_lossy(&buffer[..copied.min(buffer.len())])
}

fn decode_clipboard_text(units: &[u16]) -> Option<String> {
    let end = units.iter().position(|&unit| unit == 0)?;
    String::from_utf16(&units[..end]).ok()
}

fn read_clipboard_text(hwnd: HWND) -> Option<String> {
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT.0 as u32).is_err() {
            return None;
        }
        if OpenClipboard(Some(hwnd)).is_err() {
            return None;
        }
        let result = (|| {
            let data_handle = GetClipboardData(CF_UNICODETEXT.0 as u32).ok()?;
            let global_handle = HGLOBAL(data_handle.0);
            let byte_size = GlobalSize(global_handle);
            let max_units = (byte_size / size_of::<u16>()).min(MAX_CLIPBOARD_UNITS);
            if max_units == 0 {
                return None;
            }
            let locked = GlobalLock(global_handle);
            if locked.is_null() {
                return None;
            }
            let slice = std::slice::from_raw_parts(locked.cast::<u16>(), max_units);
            let text = decode_clipboard_text(slice);
            let _ = GlobalUnlock(global_handle);
            text
        })();
        let _ = CloseClipboard();
        result
    }
}

fn register_class(hinstance: HINSTANCE) {
    let window_class = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(exceptions_dlg_proc),
        hInstance: hinstance,
        lpszClassName: w!("ProxySwitchExceptionsDlg"),
        ..Default::default()
    };
    unsafe {
        let _ = RegisterClassExW(&window_class);
    }
}

unsafe extern "system" fn exceptions_dlg_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let create_struct = unsafe { &*(lparam.0 as *const CREATESTRUCTW) };
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, create_struct.lpCreateParams as isize);
        }
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let ptr =
        unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const RefCell<ExceptionsDialogState>;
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
            let mut client_rect = RECT::default();
            unsafe {
                let _ = GetClientRect(hwnd, &mut client_rect);
                let _ = FillRect(hdc, &client_rect, bg_brush);
            }
            LRESULT(1)
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            let Ok((bg_brush, status_label, status_tone)) =
                state.try_borrow().map(|dialog_state| {
                    (
                        dialog_state.bg_brush,
                        dialog_state.status_label,
                        dialog_state.status_tone,
                    )
                })
            else {
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            };
            let control_hwnd = HWND(lparam.0 as _);
            let text_color = if control_hwnd == status_label {
                match status_tone {
                    StatusTone::Neutral => TEXT_SUBTLE,
                    StatusTone::Success => MINT,
                    StatusTone::Warning => STATUS_WARN_COLOR,
                }
            } else {
                TEXT_SUBTLE
            };
            let hdc = HDC(wparam.0 as _);
            unsafe {
                SetBkMode(hdc, TRANSPARENT);
                SetTextColor(hdc, colorref(text_color));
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
                SetTextColor(hdc, colorref(TEXT_PRIMARY));
            }
            LRESULT(input_brush.0 as isize)
        }
        WM_DRAWITEM => {
            let draw_item = unsafe { &*(lparam.0 as *const DRAWITEMSTRUCT) };
            draw_dialog_button(draw_item);
            LRESULT(1)
        }
        WM_COMMAND => {
            let control_id = (wparam.0 & 0xFFFF) as isize;
            let notify_code = ((wparam.0 >> 16) & 0xFFFF) as u32;
            if control_id == ID_SITE_LIST && notify_code == LBN_SELCHANGE {
                sync_list_buttons_enabled(state);
                return LRESULT(0);
            }
            if lparam.0 != 0 && notify_code != 0 {
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            }
            if control_id == ID_ADD_SITE || control_id == ID_OK_BUTTON {
                add_sites_from_input(state);
                return LRESULT(0);
            }
            if control_id == ID_PASTE_ADD {
                add_sites_from_clipboard(state);
                return LRESULT(0);
            }
            if control_id == ID_COPY_LIST {
                copy_site_list(state);
                return LRESULT(0);
            }
            if control_id == ID_REMOVE_SITE {
                remove_selected_site(state);
                return LRESULT(0);
            }
            if control_id == ID_CLOSE {
                let is_busy = state
                    .try_borrow()
                    .is_ok_and(|dialog_state| dialog_state.pending.is_some());
                if !is_busy {
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                }
                return LRESULT(0);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_CLOSE => {
            if state
                .try_borrow()
                .is_ok_and(|dialog_state| dialog_state.pending.is_some())
            {
                return LRESULT(0);
            }
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{LB_GETCOUNT, PM_REMOVE, PeekMessageW, WM_QUIT};

    #[test]
    fn site_count_uses_russian_plurals() {
        assert_eq!(format_site_count(0), "Нет");
        assert_eq!(format_site_count(1), "1 сайт");
        assert_eq!(format_site_count(2), "2 сайта");
        assert_eq!(format_site_count(4), "4 сайта");
        assert_eq!(format_site_count(5), "5 сайтов");
        assert_eq!(format_site_count(11), "11 сайтов");
        assert_eq!(format_site_count(14), "14 сайтов");
        assert_eq!(format_site_count(21), "21 сайт");
        assert_eq!(format_site_count(22), "22 сайта");
    }

    #[test]
    fn a_pasted_list_keeps_the_good_sites_and_names_the_rest() {
        let current = ["example.org".to_owned()];
        let plan = |text| plan_addition(&current, text);
        let message = |text| plan(text).message(false);

        let mixed = plan("https://shop.example.net/a, localhost; portal.example.org EXAMPLE.ORG");
        assert_eq!(mixed.updated, ["example.org", "shop.example.net"]);
        assert_eq!(mixed.added, ["shop.example.net"]);
        assert_eq!(mixed.rejected, ["localhost"]);
        assert_eq!(
            mixed.message(true),
            (
                "Добавлено: shop.example.net · Не распознано: localhost · туннель обновляется"
                    .into(),
                StatusTone::Warning
            )
        );
        assert_eq!(
            message("a.example.net b.example.net"),
            ("Добавлено: 2 сайта".into(), StatusTone::Success)
        );
        assert_eq!(
            message("example.org"),
            ("Уже в списке: example.org".into(), StatusTone::Neutral)
        );
        assert_eq!(
            message("portal.example.org"),
            (
                "portal.example.org уже учтён правилом example.org".into(),
                StatusTone::Neutral
            )
        );
        assert_eq!(
            message("localhost"),
            (
                "Не распознано: localhost · Пример: portal.example.org".into(),
                StatusTone::Warning
            )
        );
        assert_eq!(
            message("  "),
            (ERR_BYPASS_DOMAIN.into(), StatusTone::Warning)
        );
        assert_eq!(plan("localhost").updated, current);
    }

    #[test]
    fn truncated_clipboard_domain_is_never_imported() {
        let mut units = vec![32; MAX_CLIPBOARD_UNITS - "example.org".len()];
        units.extend("example.org.net".encode_utf16().chain([0]));
        assert_eq!(decode_clipboard_text(&units[..MAX_CLIPBOARD_UNITS]), None);
        let text = decode_clipboard_text(&units[units.len() - MAX_CLIPBOARD_UNITS..]).unwrap();
        assert_eq!(text.trim(), "example.org.net");
        assert_eq!(decode_clipboard_text(&[0xd800, 0]), None);
    }

    #[test]
    fn loaded_exceptions_populate_listbox_and_detect_duplicates() {
        let instance = HINSTANCE(unsafe { GetModuleHandleW(None).unwrap() }.0);
        register_class(instance);
        let state = RefCell::new(ExceptionsDialogState {
            pending: None,
            domains: Vec::new(),
            settings_version: None,
            is_tunnel_active: true,
            has_saved_changes: Cell::new(false),
            status_tone: StatusTone::Neutral,
            hwnd: HWND::default(),
            site_input: HWND::default(),
            add_button: HWND::default(),
            paste_button: HWND::default(),
            status_label: HWND::default(),
            list_title_label: HWND::default(),
            site_list: HWND::default(),
            remove_button: HWND::default(),
            copy_button: HWND::default(),
            close_button: HWND::default(),
            bg_brush: HBRUSH::default(),
            input_brush: HBRUSH::default(),
            font: HFONT::default(),
        });
        let dialog_hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("ProxySwitchExceptionsDlg"),
                w!("Exceptions test"),
                WS_POPUP,
                0,
                0,
                556,
                492,
                None,
                None,
                Some(instance),
                Some((&raw const state).cast()),
            )
            .unwrap()
        };
        create_controls(&state, dialog_hwnd, instance, &|dip| dip);
        let loaded = parse_loaded_settings(&json!({
            "settingsVersion": 3,
            "bypassDomains": ["portal.example.org"]
        }));
        apply_loaded_exceptions(&state, loaded, None);
        let (site_list, site_input, status_label) = {
            let dialog_state = state.borrow();
            assert_eq!(dialog_state.domains, vec!["portal.example.org"]);
            assert_eq!(dialog_state.settings_version, Some(3));
            (
                dialog_state.site_list,
                dialog_state.site_input,
                dialog_state.status_label,
            )
        };
        let list_count = unsafe { SendMessageW(site_list, LB_GETCOUNT, None, None) }.0;
        assert_eq!(list_count, 1);

        unsafe {
            SetWindowTextW(site_input, w!("https://portal.example.org/login")).unwrap();
        }
        add_sites_from_input(&state);
        assert_eq!(
            read_hwnd_text(status_label),
            "Уже в списке: portal.example.org"
        );
        assert!(read_hwnd_text(site_input).is_empty());

        unsafe {
            SetWindowTextW(site_input, w!("not-a-domain")).unwrap();
        }
        add_sites_from_input(&state);
        assert!(read_hwnd_text(status_label).contains("not-a-domain"));
        assert_eq!(state.borrow().status_tone, StatusTone::Warning);
        assert_eq!(read_hwnd_text(site_input), "not-a-domain");

        {
            let _borrow_guard = state.borrow_mut();
            unsafe {
                SendMessageW(dialog_hwnd, WM_ERASEBKGND, Some(WPARAM(0)), Some(LPARAM(0)));
                SendMessageW(
                    dialog_hwnd,
                    WM_CTLCOLORSTATIC,
                    Some(WPARAM(0)),
                    Some(LPARAM(0)),
                );
                SendMessageW(
                    dialog_hwnd,
                    WM_CTLCOLOREDIT,
                    Some(WPARAM(0)),
                    Some(LPARAM(0)),
                );
            }
        }
        unsafe {
            DestroyWindow(dialog_hwnd).unwrap();
            let _ = PeekMessageW(&mut MSG::default(), None, WM_QUIT, WM_QUIT, PM_REMOVE);
        }
    }
}
