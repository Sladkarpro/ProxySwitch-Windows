//! Dark-themed Win32 modal Journal dialog (`ConnectionFeedback.ps1:105-161`, task 4.8).

use crate::pipe::PipeClient;
use crate::settings_dlg::{colorref, draw_dialog_button};
use crate::theme::{BG_TOP, JOURNAL_BG, TEXT_PRIMARY, TEXT_SUBTLE};
use crate::{events, paths};
use proxyswitch_core::Millis;
use proxyswitch_core::ipc::{ClientEvent, Command, Protection};
use proxyswitch_core::journal::civil;
use proxyswitch_core::report;
use proxyswitch_core::win::time::local_offset_minutes;
use std::cell::RefCell;
use std::rc::Rc;
use windows::Win32::Foundation::{HGLOBAL, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::DwmSetWindowAttribute;
use windows::Win32::Graphics::Gdi::{
    CreateFontW, CreateSolidBrush, DeleteObject, FONT_CHARSET, FONT_CLIP_PRECISION,
    FONT_OUTPUT_PRECISION, FONT_QUALITY, FillRect, HBRUSH, HDC, HFONT, SetBkColor, SetBkMode,
    SetTextColor, TRANSPARENT,
};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows::Win32::System::Ole::CF_UNICODETEXT;
use windows::Win32::UI::Controls::{DRAWITEMSTRUCT, EM_SETSEL};
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::{
    FOS_OVERWRITEPROMPT, FileSaveDialog, IFileSaveDialog, SIGDN_FILESYSPATH,
};
use windows::Win32::UI::WindowsAndMessaging::{
    BS_OWNERDRAW, BS_PUSHBUTTON, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY, GetClientRect, GetMessageW, HMENU,
    IsDialogMessageW, MB_ICONWARNING, MB_OK, MSG, MessageBoxW, PostMessageW, PostQuitMessage,
    RegisterClassExW, SW_SHOW, SWP_NOZORDER, SendMessageW, SetForegroundWindow, SetWindowPos,
    SetWindowTextW, ShowWindow, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLOSE,
    WM_COMMAND, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DRAWITEM, WM_ERASEBKGND, WM_SETFONT,
    WM_SIZE, WNDCLASSEXW, WS_CAPTION, WS_CHILD, WS_EX_DLGMODALFRAME, WS_HSCROLL, WS_MAXIMIZEBOX,
    WS_POPUP, WS_SIZEBOX, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};
use windows::core::{PCWSTR, w};

const ID_MARK: isize = 4001;
const ID_COPY: isize = 4002;
const ID_SAVE_REPORT: isize = 4003;
const WM_REPORT_READY: u32 = WM_APP + 20;
const WM_MARK_DONE: u32 = WM_APP + 21;

struct JournalState {
    hwnd: HWND,
    edit: HWND,
    mark_btn: HWND,
    copy_btn: HWND,
    save_btn: HWND,
    text: String,
    protection: Option<Protection>,
    dpi: u32,
    bg_brush: HBRUSH,
    edit_brush: HBRUSH,
    edit_font: HFONT,
    ui_font: HFONT,
}

impl Drop for JournalState {
    fn drop(&mut self) {
        // SAFETY: owned GDI objects created for this dialog.
        unsafe {
            for b in [self.bg_brush, self.edit_brush] {
                if !b.is_invalid() {
                    let _ = DeleteObject(b.into());
                }
            }
            for f in [self.edit_font, self.ui_font] {
                if !f.is_invalid() {
                    let _ = DeleteObject(f.into());
                }
            }
        }
    }
}

pub fn show_journal_dialog(parent: HWND, hinstance: HINSTANCE, protection: Option<Protection>) {
    register_class(hinstance);
    let dpi = unsafe { GetDpiForWindow(parent) }.max(96);
    let scale = |dip: i32| (dip as f32 * dpi as f32 / 96.0).round() as i32;
    let w = scale(820);
    let h = scale(540);
    let (x, y) = crate::window::center_on_parent_monitor(parent, w, h);

    let state = Rc::new(RefCell::new(JournalState {
        hwnd: HWND::default(),
        edit: HWND::default(),
        mark_btn: HWND::default(),
        copy_btn: HWND::default(),
        save_btn: HWND::default(),
        text: String::new(),
        protection,
        dpi,
        bg_brush: unsafe { CreateSolidBrush(colorref(BG_TOP)) },
        edit_brush: unsafe { CreateSolidBrush(colorref(JOURNAL_BG)) },
        edit_font: unsafe {
            CreateFontW(
                -scale(13),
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
                w!("Consolas"),
            )
        },
        ui_font: unsafe {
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
    let dlg = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(WS_EX_DLGMODALFRAME.0),
            w!("ProxySwitchJournalDlg"),
            w!("Журнал ProxySwitch"),
            WINDOW_STYLE(
                WS_POPUP.0 | WS_CAPTION.0 | WS_SYSMENU.0 | WS_SIZEBOX.0 | WS_MAXIMIZEBOX.0,
            ),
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
        return;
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
    let (edit_font, ui_font) = {
        let dialog_state = state.borrow();
        (dialog_state.edit_font, dialog_state.ui_font)
    };
    let created_controls = create_controls(dlg, hinstance, edit_font, ui_font);
    {
        let mut dialog_state = state.borrow_mut();
        dialog_state.hwnd = dlg;
        dialog_state.edit = created_controls.edit;
        dialog_state.mark_btn = created_controls.mark_btn;
        dialog_state.copy_btn = created_controls.copy_btn;
        dialog_state.save_btn = created_controls.save_btn;
    }
    layout_controls(&state);
    start_reload(&state);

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
}

struct JournalControls {
    edit: HWND,
    mark_btn: HWND,
    copy_btn: HWND,
    save_btn: HWND,
}

fn create_controls(
    dlg: HWND,
    hinstance: HINSTANCE,
    edit_font: HFONT,
    ui_font: HFONT,
) -> JournalControls {
    let edit = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("EDIT"),
            w!("Читаем журналы…"),
            WINDOW_STYLE(
                WS_CHILD.0
                    | WS_VISIBLE.0
                    | WS_VSCROLL.0
                    | WS_HSCROLL.0
                    | ES_MULTILINE as u32
                    | ES_READONLY as u32
                    | ES_AUTOVSCROLL as u32
                    | ES_AUTOHSCROLL as u32,
            ),
            0,
            0,
            100,
            100,
            Some(dlg),
            None,
            Some(hinstance),
            None,
        )
    }
    .unwrap_or_default();
    let create_button = |id: isize, label: PCWSTR| unsafe {
        let button = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            label,
            WINDOW_STYLE(
                WS_CHILD.0
                    | WS_VISIBLE.0
                    | WS_TABSTOP.0
                    | BS_PUSHBUTTON as u32
                    | BS_OWNERDRAW as u32,
            ),
            0,
            0,
            100,
            32,
            Some(dlg),
            Some(HMENU(id as *mut _)),
            Some(hinstance),
            None,
        )
        .unwrap_or_default();
        SendMessageW(
            button,
            WM_SETFONT,
            Some(WPARAM(ui_font.0 as usize)),
            Some(LPARAM(1)),
        );
        button
    };
    unsafe {
        SendMessageW(
            edit,
            WM_SETFONT,
            Some(WPARAM(edit_font.0 as usize)),
            Some(LPARAM(1)),
        );
    }
    JournalControls {
        edit,
        mark_btn: create_button(ID_MARK, w!("Отметить сбой")),
        copy_btn: create_button(ID_COPY, w!("Копировать")),
        save_btn: create_button(ID_SAVE_REPORT, w!("Сохранить отчёт…")),
    }
}

fn layout_controls(state: &RefCell<JournalState>) {
    let Ok((dialog_hwnd, dpi, edit, mark_btn, copy_btn, save_btn)) =
        state.try_borrow().map(|dialog_state| {
            (
                dialog_state.hwnd,
                dialog_state.dpi,
                dialog_state.edit,
                dialog_state.mark_btn,
                dialog_state.copy_btn,
                dialog_state.save_btn,
            )
        })
    else {
        return;
    };
    if dialog_hwnd.is_invalid() {
        return;
    }
    let mut rc = RECT::default();
    unsafe {
        let _ = GetClientRect(dialog_hwnd, &mut rc);
    }
    let s = |dip: i32| (dip as f32 * dpi as f32 / 96.0).round() as i32;
    let bar_h = s(50);
    let edit_h = (rc.bottom - bar_h).max(40);
    unsafe {
        let _ = SetWindowPos(edit, None, 0, 0, rc.right, edit_h, SWP_NOZORDER);
        let y = edit_h + s(9);
        let _ = SetWindowPos(mark_btn, None, s(10), y, s(140), s(32), SWP_NOZORDER);
        let _ = SetWindowPos(copy_btn, None, s(158), y, s(115), s(32), SWP_NOZORDER);
        let _ = SetWindowPos(save_btn, None, s(281), y, s(165), s(32), SWP_NOZORDER);
    }
}

fn start_reload(state: &RefCell<JournalState>) {
    let Ok((dialog_hwnd, edit, mark_btn, copy_btn, save_btn, protection)) =
        state.try_borrow().map(|dialog_state| {
            (
                dialog_state.hwnd,
                dialog_state.edit,
                dialog_state.mark_btn,
                dialog_state.copy_btn,
                dialog_state.save_btn,
                dialog_state.protection,
            )
        })
    else {
        return;
    };
    unsafe {
        let _ = EnableWindow(mark_btn, false);
        let _ = EnableWindow(copy_btn, false);
        let _ = EnableWindow(save_btn, false);
        let _ = SetWindowTextW(edit, w!("Читаем журналы…"));
    }
    let hwnd_raw = dialog_hwnd.0 as usize;
    std::thread::spawn(move || {
        let now = now_ms();
        let app_logs = [
            (
                "recovery.jsonl.previous",
                std::fs::read(paths::recovery_journal_previous_file()),
            ),
            (
                "recovery.jsonl",
                std::fs::read(paths::recovery_journal_file()),
            ),
        ];
        let sys = events::read_system_logs(now);
        let text = report::build(&app_logs, &sys, protection, now, &local_offset_minutes);
        let boxed = Box::into_raw(Box::new(text));
        let posted = unsafe {
            PostMessageW(
                Some(HWND(hwnd_raw as _)),
                WM_REPORT_READY,
                WPARAM(0),
                LPARAM(boxed as isize),
            )
        };
        if posted.is_err() {
            unsafe { drop(Box::from_raw(boxed)) };
        }
    });
}

fn copy_to_clipboard(hwnd: HWND, text: &str) {
    let utf16: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let bytes_len = utf16.len() * 2;
    // SAFETY: Win32 clipboard ownership transfer via `GlobalAlloc(GMEM_MOVEABLE)`.
    unsafe {
        if !OpenClipboard(Some(hwnd)).is_ok() {
            return;
        }
        let _ = EmptyClipboard();
        if let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, bytes_len) {
            let ptr = GlobalLock(hmem);
            if !ptr.is_null() {
                std::ptr::copy_nonoverlapping(utf16.as_ptr(), ptr.cast::<u16>(), utf16.len());
                let _ = GlobalUnlock(hmem);
                let _ = SetClipboardData(
                    CF_UNICODETEXT.0 as u32,
                    Some(windows::Win32::Foundation::HANDLE(hmem.0)),
                );
            }
        }
        let _ = CloseClipboard();
    }
}

fn save_report_file(hwnd: HWND, text: &str) {
    let now = now_ms();
    let offset = local_offset_minutes(now);
    let (y, mo, d, h, mi, s, _) = civil(now as i64 + i64::from(offset) * 60_000);
    let default_name = format!("ProxySwitch-{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}.txt");
    let default_w: Vec<u16> = default_name.encode_utf16().chain([0]).collect();

    // SAFETY: COM apartment initialized on UI thread.
    let res: Result<(), String> = (|| unsafe {
        let dialog: IFileSaveDialog = CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER)
            .map_err(|_| "Не удалось открыть диалог сохранения.".to_owned())?;
        let spec = COMDLG_FILTERSPEC {
            pszName: w!("Текстовый отчёт (*.txt)"),
            pszSpec: w!("*.txt"),
        };
        let _ = dialog.SetFileTypes(&[spec]);
        let _ = dialog.SetDefaultExtension(w!("txt"));
        let _ = dialog.SetFileName(PCWSTR(default_w.as_ptr()));
        let _ = dialog.SetOptions(FOS_OVERWRITEPROMPT);
        if dialog.Show(Some(hwnd)).is_err() {
            return Ok(());
        }
        let item = dialog
            .GetResult()
            .map_err(|_| "Не удалось получить путь сохранения.".to_owned())?;
        let path_pw = item
            .GetDisplayName(SIGDN_FILESYSPATH)
            .map_err(|_| "Не удалось прочитать путь сохранения.".to_owned())?;
        let path = path_pw.to_string().unwrap_or_default();
        windows::Win32::System::Com::CoTaskMemFree(Some(path_pw.0.cast()));
        std::fs::write(&path, text.as_bytes()).map_err(|_| "Не удалось сохранить отчёт.".to_owned())
    })();
    if let Err(msg) = res {
        let wmsg: Vec<u16> = msg.encode_utf16().chain([0]).collect();
        unsafe {
            MessageBoxW(
                Some(hwnd),
                PCWSTR(wmsg.as_ptr()),
                w!("Журнал ProxySwitch"),
                MB_OK | MB_ICONWARNING,
            );
        }
    }
}

fn register_class(hinstance: HINSTANCE) {
    let wc = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(dlg_proc),
        hInstance: hinstance,
        lpszClassName: w!("ProxySwitchJournalDlg"),
        ..Default::default()
    };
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
    } as *const RefCell<JournalState>;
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
        WM_SIZE => {
            layout_controls(state);
            LRESULT(0)
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
            let Ok(edit_brush) = state
                .try_borrow()
                .map(|dialog_state| dialog_state.edit_brush)
            else {
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            };
            let hdc = HDC(wparam.0 as _);
            unsafe {
                SetBkMode(hdc, TRANSPARENT);
                SetBkColor(hdc, colorref(JOURNAL_BG));
                SetTextColor(hdc, colorref(0xE2E8F0));
            }
            LRESULT(edit_brush.0 as isize)
        }
        WM_DRAWITEM => {
            let dis = unsafe { &*(lparam.0 as *const DRAWITEMSTRUCT) };
            draw_dialog_button(dis);
            LRESULT(1)
        }
        WM_REPORT_READY => {
            let text = *unsafe { Box::from_raw(lparam.0 as *mut String) };
            let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
            let has_text = !text.is_empty();
            let dialog_controls = state.try_borrow_mut().ok().map(|mut dialog_state| {
                dialog_state.text = text;
                (
                    dialog_state.edit,
                    dialog_state.mark_btn,
                    dialog_state.copy_btn,
                    dialog_state.save_btn,
                )
            });
            if let Some((edit, mark_btn, copy_btn, save_btn)) = dialog_controls {
                unsafe {
                    let _ = SetWindowTextW(edit, PCWSTR(wide.as_ptr()));
                    let len = wide.len().saturating_sub(1);
                    SendMessageW(
                        edit,
                        EM_SETSEL,
                        Some(WPARAM(len)),
                        Some(LPARAM(len as isize)),
                    );
                    let _ = EnableWindow(mark_btn, true);
                    let _ = EnableWindow(copy_btn, has_text);
                    let _ = EnableWindow(save_btn, has_text);
                }
            }
            LRESULT(0)
        }
        WM_MARK_DONE => {
            let succeeded = wparam.0 != 0;
            if succeeded {
                start_reload(state);
            } else {
                if let Ok(mark_btn) = state.try_borrow().map(|dialog_state| dialog_state.mark_btn) {
                    unsafe {
                        let _ = EnableWindow(mark_btn, true);
                    }
                }
                unsafe {
                    MessageBoxW(
                        Some(hwnd),
                        w!("Не удалось сохранить отметку сбоя."),
                        w!("Журнал ProxySwitch"),
                        MB_OK | MB_ICONWARNING,
                    );
                }
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let notify = ((wparam.0 >> 16) & 0xFFFF) as u32;
            if lparam.0 != 0 && notify != 0 {
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            }
            let id = (wparam.0 & 0xFFFF) as isize;
            if id == ID_MARK {
                if let Ok(mark_btn) = state.try_borrow().map(|dialog_state| dialog_state.mark_btn) {
                    unsafe {
                        let _ = EnableWindow(mark_btn, false);
                    }
                }
                let hwnd_raw = hwnd.0 as usize;
                std::thread::spawn(move || {
                    let ok = PipeClient::connect_command_only()
                        .and_then(|mut c| {
                            c.request(Command::Journal {
                                event: ClientEvent::FeedbackMark,
                            })
                            .map(|_| ())
                        })
                        .is_ok();
                    unsafe {
                        let _ = PostMessageW(
                            Some(HWND(hwnd_raw as _)),
                            WM_MARK_DONE,
                            WPARAM(usize::from(ok)),
                            LPARAM(0),
                        );
                    }
                });
                return LRESULT(0);
            }
            if id == ID_COPY {
                let report_text = state
                    .try_borrow()
                    .ok()
                    .map(|dialog_state| dialog_state.text.clone())
                    .unwrap_or_default();
                if !report_text.is_empty() {
                    copy_to_clipboard(hwnd, &report_text);
                }
                return LRESULT(0);
            }
            if id == ID_SAVE_REPORT {
                let report_text = state
                    .try_borrow()
                    .ok()
                    .map(|dialog_state| dialog_state.text.clone())
                    .unwrap_or_default();
                if !report_text.is_empty() {
                    save_report_file(hwnd, &report_text);
                }
                return LRESULT(0);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_CLOSE => {
            unsafe {
                let _ = DestroyWindow(hwnd);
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

fn now_ms() -> Millis {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as Millis
}

#[allow(dead_code)]
fn _keep_unused_colors() -> (u32, u32, HGLOBAL) {
    (TEXT_PRIMARY, TEXT_SUBTLE, HGLOBAL::default())
}
