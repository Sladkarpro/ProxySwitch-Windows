use crate::a11y::A11y;
use crate::paint::{
    ButtonVisualState, ID_EXCEPTIONS, ID_MORE, ID_POWER, ID_PROTOCOL_SWITCH, PROXY_BUTTONS,
    Renderer,
};
use crate::pipe::{ManualResetEvent, PipeClient, PipeError};
use crate::theme::{DESIGN_H, DESIGN_W, DWM_CAPTION, FrostLayout};
use crate::tray::{
    CMD_AUTOSTART, CMD_EXCEPTIONS, CMD_JOURNAL, CMD_NORMAL_PROTOCOL, CMD_NOTIFICATIONS,
    CMD_PAYMENT, CMD_QUIT, CMD_RECONNECT, CMD_REPAIR, CMD_SETTINGS, CMD_SHOW, CMD_TOGGLE,
    CMD_TSUBASA, Tray, WM_TRAY, application_icon, show_menu,
};
use crate::{autostart, exceptions_dlg, first_run, journal_dlg, paths, settings_dlg};
use proxyswitch_core::Millis;
use proxyswitch_core::ipc::{
    Command, ConnectMode, Desired, PIPE_NAME, Protection, Reply, Snapshot, Tunnel,
};
use proxyswitch_core::notify::{Notice, Notifier};
use proxyswitch_core::view::{
    Link, Operation, Phase, Power, StartupAction, UiLocal, View, render, startup_action,
};
use proxyswitch_core::win::time::local_offset_minutes;
use std::cell::RefCell;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant, SystemTime};
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_IO_PENDING, GetLastError, HANDLE, HGLOBAL, HINSTANCE, HWND, LPARAM,
    LRESULT, NO_ERROR, POINT, RECT, WAIT_EVENT, WAIT_OBJECT_0, WPARAM,
};
use windows::Win32::Graphics::Dwm::{
    DWMWA_CAPTION_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, EndPaint, GetMonitorInfoW, InvalidateRect, MONITOR_DEFAULTTONEAREST, MONITORINFO,
    MonitorFromWindow, PAINTSTRUCT,
};
use windows::Win32::NetworkManagement::IpHelper::{CancelIPChangeNotify, NotifyAddrChange};
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::IO::OVERLAPPED;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows::Win32::System::Ole::CF_UNICODETEXT;
use windows::Win32::System::Threading::{CreateMutexW, INFINITE, WaitForMultipleObjects};
use windows::Win32::UI::Controls::{
    DRAWITEMSTRUCT, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx, ODS_DISABLED,
    ODS_FOCUS, ODS_SELECTED, WM_MOUSELEAVE,
};
use windows::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetFocus, GetKeyState, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent,
};
use windows::Win32::UI::Shell::{
    NIN_BALLOONUSERCLICK, NIN_SELECT, NINF_KEY, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, BS_OWNERDRAW, CallWindowProcW, CreateWindowExW, DefWindowProcW,
    DestroyWindow, DispatchMessageW, FindWindowW, GW_OWNER, GWLP_USERDATA, GWLP_WNDPROC,
    GetClientRect, GetForegroundWindow, GetLastActivePopup, GetMessageW, GetWindow,
    GetWindowLongPtrW, GetWindowRect, GetWindowThreadProcessId, HMENU, IsChild, IsDialogMessageW,
    IsIconic, IsWindowVisible, KillTimer, MB_ICONWARNING, MB_OK, MSG, MessageBoxW, PostMessageW,
    PostQuitMessage, RegisterClassExW, RegisterWindowMessageW, SW_HIDE, SW_RESTORE, SW_SHOWNA,
    SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SWP_SHOWWINDOW, SetForegroundWindow,
    SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow, TranslateMessage, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_APP, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY, WM_DPICHANGED,
    WM_DRAWITEM, WM_ERASEBKGND, WM_KILLFOCUS, WM_LBUTTONUP, WM_MOUSEMOVE, WM_NCCREATE, WM_PAINT,
    WM_RBUTTONUP, WM_SETFOCUS, WM_TIMER, WNDCLASSEXW, WNDPROC, WS_CAPTION, WS_CHILD,
    WS_CLIPCHILDREN, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};
use windows::core::{PCWSTR, w};

static TASKBAR_CREATED_MESSAGE: OnceLock<u32> = OnceLock::new();
static SHOW_EXISTING_WINDOW_MESSAGE: OnceLock<u32> = OnceLock::new();

const NIN_KEYSELECT: u32 = NIN_SELECT | NINF_KEY;
const CLASS_NAME: PCWSTR = w!("ProxySwitchFrostWindow");
pub(crate) const MAIN_WINDOW_STYLE: WINDOW_STYLE = WINDOW_STYLE(
    WS_OVERLAPPED.0 | WS_CAPTION.0 | WS_SYSMENU.0 | WS_MINIMIZEBOX.0 | WS_CLIPCHILDREN.0,
);
const TIMER_REFRESH: usize = 1;

const WM_ACTIVATE: u32 = 0x0006;
const WM_SHOWWINDOW: u32 = 0x0018;
const WM_TIMECHANGE: u32 = 0x001E;
const WM_DISPLAYCHANGE: u32 = 0x007E;
const WM_KEYDOWN: u32 = 0x0100;
const WM_MBUTTONUP: u32 = 0x0208;
const WM_POWERBROADCAST: u32 = 0x0218;
const PBT_APMSUSPEND: usize = 0x0004;
const PBT_APMRESUMESUSPEND: usize = 0x0007;
const PBT_APMRESUMEAUTOMATIC: usize = 0x0012;

const VK_CONTROL_KEY: i32 = 0x11;
const VK_ESCAPE_KEY: usize = 0x1B;
const VK_F5_KEY: usize = 0x74;
const VK_C_KEY: usize = 0x43;
const VK_E_KEY: usize = 0x45;
const VK_L_KEY: usize = 0x4C;
const VK_R_KEY: usize = 0x52;
const VK_OEM_COMMA_KEY: usize = 0xBC;

const WM_IPC_UPDATE: u32 = WM_APP + 2;
const WM_IPC_CMD_ERR: u32 = WM_APP + 4;
const WM_LINK_CHANGED: u32 = WM_APP + 6;
const WM_MIGRATION_DONE: u32 = WM_APP + 7;
const WM_SETTINGS_APPLIED: u32 = WM_APP + 8;
const WM_SYNC_LAYOUT: u32 = WM_APP + 9;
const WM_SYNC_TRAY: u32 = WM_APP + 10;

fn show_existing_window_message() -> u32 {
    *SHOW_EXISTING_WINDOW_MESSAGE
        .get_or_init(|| unsafe { RegisterWindowMessageW(w!("ProxySwitchShowExistingWindow")) })
}

fn taskbar_created_message() -> u32 {
    *TASKBAR_CREATED_MESSAGE.get_or_init(|| unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) })
}

enum IpcOrder {
    Send(Command, Option<Operation>),
    MigrateLegacy(std::path::PathBuf),
}

enum ServiceUpdate {
    Snapshot(Box<Snapshot>),
    Unavailable,
}

struct EventSubscriberSignal {
    wake: Arc<ManualResetEvent>,
    stop_event: Arc<ManualResetEvent>,
    pending: Mutex<Option<ServiceUpdate>>,
    is_stopped: AtomicBool,
}

impl EventSubscriberSignal {
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            wake: Arc::new(ManualResetEvent::new()?),
            stop_event: Arc::new(ManualResetEvent::new()?),
            pending: Mutex::new(None),
            is_stopped: AtomicBool::new(false),
        })
    }

    fn publish(&self, hwnd_raw: usize, update: ServiceUpdate) {
        let is_first = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .replace(update)
            .is_none();
        if is_first {
            post_empty(hwnd_raw, WM_IPC_UPDATE);
        }
    }

    fn stop(&self) {
        self.is_stopped.store(true, Ordering::Release);
        self.stop_event.signal();
        self.wake.signal();
    }

    fn is_stopped(&self) -> bool {
        self.is_stopped.load(Ordering::Acquire)
    }
}

struct WindowState {
    hwnd: HWND,
    hinstance: HINSTANCE,
    dpi: u32,
    layout: FrostLayout,
    renderer: Renderer,
    a11y: A11y,
    tray: Option<Tray>,
    children: Vec<(i32, HWND)>,
    hovered_id: Option<i32>,

    is_startup_hidden: bool,
    is_window_visible: bool,
    is_destroying: bool,
    should_prompt_initial_settings: bool,
    close_after_off: bool,
    exit_requested: bool,

    needs_layout_sync: bool,
    needs_tray_sync: bool,
    needs_tray_readd: bool,
    needs_tray_dpi_rebuild: bool,

    notifier: Notifier,
    notifications_enabled: bool,
    pending_notice: Option<Notice>,

    link_lost: bool,
    snapshot: Option<Snapshot>,
    operation: Option<Operation>,
    cached_offset_minutes: i32,
    active_timer_ms: Option<u32>,
    link_changed: Option<Millis>,
    view: View,
    migration_started: bool,
    ipc_tx: mpsc::Sender<IpcOrder>,
    event_signal: Arc<EventSubscriberSignal>,
}

pub fn run(is_startup_hidden: bool, should_prompt_initial_settings: bool) -> Result<(), String> {
    let _single_instance_mutex = unsafe { CreateMutexW(None, false, w!(r"Local\ProxySwitchUI")) };
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        if !is_startup_hidden {
            activate_existing_instance()?;
        }
        return Ok(());
    }

    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_STANDARD_CLASSES,
        };
        let _ = InitCommonControlsEx(&icc);
    }

    let _ = first_run::setup_local_state(&paths::ui_state_file());

    let (ipc_tx, ipc_rx) = mpsc::channel();
    let state = create_window(is_startup_hidden, should_prompt_initial_settings, ipc_tx)?;
    let (hwnd, dpi, initial_view, event_signal) = {
        let window_state = state.borrow();
        (
            window_state.hwnd,
            window_state.dpi,
            window_state.view.clone(),
            Arc::clone(&window_state.event_signal),
        )
    };
    let mut tray = Tray::new(hwnd, dpi);
    tray.update(&initial_view);
    {
        let mut window_state = state.borrow_mut();
        window_state.tray = Some(tray);
        window_state.needs_tray_sync = false;
        window_state.notifications_enabled =
            first_run::load_ui_state(&paths::ui_state_file()).notifications;
    }

    spawn_event_subscriber_thread(hwnd, Arc::clone(&event_signal));
    spawn_command_worker_thread(hwnd, ipc_rx, Arc::clone(&event_signal));
    spawn_netwatch_thread(hwnd, event_signal);

    unsafe {
        if !is_startup_hidden {
            show_main_window(hwnd);
        }
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if handle_keyboard_shortcut(hwnd, &state, &msg) {
                continue;
            }
            if !IsDialogMessageW(hwnd, &msg).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
    Ok(())
}

fn activate_existing_instance() -> Result<(), String> {
    let show_message = show_existing_window_message();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(existing_hwnd) = unsafe { FindWindowW(CLASS_NAME, PCWSTR::null()) }
            && !existing_hwnd.is_invalid()
        {
            let mut existing_process_id = 0u32;
            unsafe {
                let _ = GetWindowThreadProcessId(existing_hwnd, Some(&mut existing_process_id));
                if existing_process_id != 0 {
                    let _ = AllowSetForegroundWindow(existing_process_id);
                }
                if show_message == 0
                    || PostMessageW(Some(existing_hwnd), show_message, WPARAM(0), LPARAM(0))
                        .is_err()
                {
                    let _ = ShowWindow(existing_hwnd, SW_RESTORE);
                    show_main_window(existing_hwnd);
                    let _ = SetForegroundWindow(existing_hwnd);
                }
            }
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("Не удалось открыть окно уже запущенного ProxySwitch.".into());
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}

pub(crate) fn clamp_window_origin(window_rect: RECT, work_area: RECT) -> (i32, i32) {
    let window_width = (window_rect.right - window_rect.left).max(1);
    let window_height = (window_rect.bottom - window_rect.top).max(1);
    let work_width = (work_area.right - work_area.left).max(1);
    let work_height = (work_area.bottom - work_area.top).max(1);
    let visible_margin = 40;
    let is_mostly_off_screen = window_rect.right <= work_area.left + visible_margin
        || window_rect.left >= work_area.right - visible_margin
        || window_rect.bottom <= work_area.top + visible_margin
        || window_rect.top >= work_area.bottom - visible_margin;
    if is_mostly_off_screen {
        return (
            work_area.left + (work_width - window_width) / 2,
            work_area.top + (work_height - window_height) / 2,
        );
    }
    let max_left = (work_area.right - window_width).max(work_area.left);
    let max_top = (work_area.bottom - window_height).max(work_area.top);
    (
        window_rect.left.clamp(work_area.left, max_left),
        window_rect.top.clamp(work_area.top, max_top),
    )
}

pub(crate) fn center_on_parent_monitor(
    parent_hwnd: HWND,
    dialog_width: i32,
    dialog_height: i32,
) -> (i32, i32) {
    let work_area = monitor_work_area(parent_hwnd);
    let work_width = (work_area.right - work_area.left).max(1);
    let work_height = (work_area.bottom - work_area.top).max(1);
    let centered_x = work_area.left + (work_width - dialog_width) / 2;
    let centered_y = work_area.top + (work_height - dialog_height) / 2;
    let max_left = (work_area.right - dialog_width).max(work_area.left);
    let max_top = (work_area.bottom - dialog_height).max(work_area.top);
    (
        centered_x.clamp(work_area.left, max_left),
        centered_y.clamp(work_area.top, max_top),
    )
}

fn monitor_work_area(hwnd: HWND) -> RECT {
    let mut work_area = RECT {
        left: 0,
        top: 0,
        right: 1920,
        bottom: 1080,
    };
    let monitor = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    let mut monitor_info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    if unsafe { GetMonitorInfoW(monitor, &mut monitor_info) }.as_bool() {
        work_area = monitor_info.rcWork;
    }
    work_area
}

fn create_window(
    is_startup_hidden: bool,
    should_prompt_initial_settings: bool,
    ipc_tx: mpsc::Sender<IpcOrder>,
) -> Result<Box<RefCell<WindowState>>, String> {
    let hinstance = unsafe { GetModuleHandleW(None) }
        .map(HINSTANCE::from)
        .map_err(|e| format!("GetModuleHandleW: {e}"))?;
    let renderer = Renderer::new(true)?;

    let dpi = unsafe { GetDpiForSystem() }.max(96);
    let current_time_ms = now_ms();
    let initial_offset_minutes = local_offset_minutes(current_time_ms);
    let local = UiLocal {
        operation: None,
        link_changed: None,
        now: current_time_ms,
        offset_minutes: initial_offset_minutes,
    };
    let view = render(Link::Checking, &local);
    let layout = FrostLayout::compute(DESIGN_W, DESIGN_H);

    let _ = taskbar_created_message();
    let _ = show_existing_window_message();
    let window_class = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(wnd_proc),
        hInstance: hinstance,
        lpszClassName: CLASS_NAME,
        hIcon: application_icon(hinstance, (32 * dpi / 96) as i32),
        hIconSm: application_icon(hinstance, (16 * dpi / 96) as i32),
        hCursor: unsafe {
            windows::Win32::UI::WindowsAndMessaging::LoadCursorW(
                None,
                windows::Win32::UI::WindowsAndMessaging::IDC_ARROW,
            )
        }
        .unwrap_or_default(),
        ..Default::default()
    };
    unsafe {
        let _ = RegisterClassExW(&window_class);
    }

    let state = Box::new(RefCell::new(WindowState {
        hwnd: HWND::default(),
        hinstance,
        dpi,
        layout,
        renderer,
        a11y: A11y::new(),
        tray: None,
        children: Vec::new(),
        hovered_id: None,
        is_startup_hidden,
        is_window_visible: !is_startup_hidden,
        is_destroying: false,
        should_prompt_initial_settings,
        close_after_off: false,
        exit_requested: false,
        needs_layout_sync: false,
        needs_tray_sync: false,
        needs_tray_readd: false,
        needs_tray_dpi_rebuild: false,
        notifier: Notifier::default(),
        notifications_enabled: true,
        pending_notice: None,
        link_lost: false,
        snapshot: None,
        operation: None,
        cached_offset_minutes: initial_offset_minutes,
        active_timer_ms: None,
        link_changed: None,
        view,
        migration_started: false,
        ipc_tx,
        event_signal: Arc::new(EventSubscriberSignal::new().map_err(|error| error.to_string())?),
    }));

    let ptr = std::ptr::from_ref(state.as_ref());
    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            CLASS_NAME,
            w!("ProxySwitch"),
            MAIN_WINDOW_STYLE,
            windows::Win32::UI::WindowsAndMessaging::CW_USEDEFAULT,
            windows::Win32::UI::WindowsAndMessaging::CW_USEDEFAULT,
            400,
            520,
            None,
            None,
            Some(hinstance),
            Some(ptr.cast()),
        )
    }
    .map_err(|e| format!("CreateWindowExW: {e}"))?;

    {
        let mut window_state = state.borrow_mut();
        window_state.hwnd = hwnd;
        window_state.dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
        let dark_mode_enabled = 1i32;
        let caption_color = DWM_CAPTION;
        unsafe {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&raw const dark_mode_enabled).cast(),
                4,
            );
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_CAPTION_COLOR,
                (&raw const caption_color).cast(),
                4,
            );
        }
        create_children(&mut window_state);
        apply_view_to_controls(&mut window_state, None);
    }

    sync_window_size_unlocked(&state, None);
    sync_refresh_timer(&mut state.borrow_mut());

    Ok(state)
}

fn create_children(window_state: &mut WindowState) {
    for control_id in [
        ID_MORE,
        PROXY_BUTTONS[0],
        PROXY_BUTTONS[1],
        PROXY_BUTTONS[2],
        ID_POWER,
        ID_EXCEPTIONS,
        ID_PROTOCOL_SWITCH,
    ] {
        let child_hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("BUTTON"),
                PCWSTR::null(),
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_OWNERDRAW as u32),
                0,
                0,
                10,
                10,
                Some(window_state.hwnd),
                Some(HMENU(control_id as *mut _)),
                Some(window_state.hinstance),
                None,
            )
        }
        .unwrap_or_default();
        unsafe {
            let original_proc = SetWindowLongPtrW(
                child_hwnd,
                GWLP_WNDPROC,
                child_btn_proc as *const () as usize as isize,
            );
            SetWindowLongPtrW(child_hwnd, GWLP_USERDATA, original_proc);
        }
        window_state.children.push((control_id, child_hwnd));
    }
    if let Some((_, child_hwnd)) = window_state.children.iter().find(|(id, _)| *id == ID_MORE) {
        window_state
            .a11y
            .set_name(*child_hwnd, "Действия и настройки");
    }
    if let Some((_, child_hwnd)) = window_state
        .children
        .iter()
        .find(|(id, _)| *id == ID_PROTOCOL_SWITCH)
    {
        window_state.a11y.set_name(*child_hwnd, "Протокол Tsubasa");
    }
}

struct ChildControlPlacement {
    hwnd: HWND,
    bounds: Option<(i32, i32, i32, i32)>,
}

struct PendingLayoutGeometry {
    hwnd: HWND,
    window_x: i32,
    window_y: i32,
    outer_width: i32,
    outer_height: i32,
    child_placements: Vec<ChildControlPlacement>,
}

fn sync_window_size_unlocked(state: &RefCell<WindowState>, suggested: Option<RECT>) {
    let geometry = {
        let Ok(mut window_state) = state.try_borrow_mut() else {
            return;
        };
        window_state.needs_layout_sync = false;
        let work_area = monitor_work_area(window_state.hwnd);
        let scale = window_state.dpi as f32 / 96.0;
        let mut frame_sample = RECT {
            left: 0,
            top: 0,
            right: 100,
            bottom: 100,
        };
        unsafe {
            let _ = AdjustWindowRectExForDpi(
                &mut frame_sample,
                MAIN_WINDOW_STYLE,
                false,
                WINDOW_EX_STYLE(0),
                window_state.dpi,
            );
        }
        let frame_width = (frame_sample.right - frame_sample.left) - 100;
        let frame_height = (frame_sample.bottom - frame_sample.top) - 100;
        let max_client_width = ((work_area.right - work_area.left) - frame_width).max(200);
        let max_client_height = ((work_area.bottom - work_area.top) - frame_height).max(200);
        let target_client_width = ((DESIGN_W * scale).ceil() as i32).min(max_client_width);
        let is_expanded = window_state.snapshot.as_ref().is_some_and(|snapshot| {
            snapshot.desired != Desired::Off && !snapshot.settings.proxy_profiles.names.is_empty()
        });
        let target_client_height =
            ((FrostLayout::height(is_expanded) * scale).ceil() as i32).min(max_client_height);
        let outer_width = target_client_width + frame_width;
        let outer_height = target_client_height + frame_height;

        let (window_x, window_y) = match suggested {
            Some(proposed) => clamp_window_origin(
                RECT {
                    left: proposed.left,
                    top: proposed.top,
                    right: proposed.left + outer_width,
                    bottom: proposed.top + outer_height,
                },
                work_area,
            ),
            None => (
                work_area.left + ((work_area.right - work_area.left) - outer_width) / 2,
                work_area.top + ((work_area.bottom - work_area.top) - outer_height) / 2,
            ),
        };

        window_state.layout = FrostLayout::with_details(
            target_client_width as f32 / scale,
            target_client_height as f32 / scale,
            is_expanded,
        );

        let mut child_placements = Vec::with_capacity(window_state.children.len());
        for &(control_id, child_hwnd) in &window_state.children {
            let rect = match control_id {
                ID_MORE => Some(window_state.layout.more),
                ID_POWER => Some(window_state.layout.power),
                ID_EXCEPTIONS => Some(window_state.layout.exceptions),
                ID_PROTOCOL_SWITCH => Some(window_state.layout.protocol_switch),
                id if PROXY_BUTTONS.contains(&id) => {
                    let index = (id - PROXY_BUTTONS[0]) as usize;
                    window_state
                        .layout
                        .proxy_button(&window_state.view.proxy_profiles.names, index)
                }
                _ => continue,
            };
            child_placements.push(ChildControlPlacement {
                hwnd: child_hwnd,
                bounds: rect.map(|r| r.to_px(window_state.dpi)),
            });
        }

        PendingLayoutGeometry {
            hwnd: window_state.hwnd,
            window_x,
            window_y,
            outer_width,
            outer_height,
            child_placements,
        }
    };

    unsafe {
        let _ = SetWindowPos(
            geometry.hwnd,
            None,
            geometry.window_x,
            geometry.window_y,
            geometry.outer_width,
            geometry.outer_height,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
        for placement in geometry.child_placements {
            if let Some((cx, cy, cw, ch)) = placement.bounds {
                let _ = ShowWindow(placement.hwnd, SW_SHOWNA);
                let _ = SetWindowPos(
                    placement.hwnd,
                    None,
                    cx,
                    cy,
                    cw,
                    ch,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            } else {
                let _ = ShowWindow(placement.hwnd, SW_HIDE);
            }
        }
    }
}

fn sync_tray_unlocked(state: &RefCell<WindowState>) {
    let extracted = {
        let Ok(mut window_state) = state.try_borrow_mut() else {
            return;
        };
        if window_state.is_destroying {
            return;
        }
        let notice = window_state.pending_notice.take();
        let Some(tray) = window_state.tray.take() else {
            window_state.needs_tray_sync = false;
            window_state.needs_tray_readd = false;
            window_state.needs_tray_dpi_rebuild = false;
            return;
        };
        let needs_readd = std::mem::take(&mut window_state.needs_tray_readd);
        let needs_dpi_rebuild = std::mem::take(&mut window_state.needs_tray_dpi_rebuild);
        window_state.needs_tray_sync = false;
        (
            tray,
            window_state.dpi,
            window_state.view.clone(),
            needs_readd,
            needs_dpi_rebuild,
            notice,
        )
    };

    let (mut tray, dpi, view, needs_readd, needs_dpi_rebuild, notice) = extracted;
    if needs_dpi_rebuild {
        tray.rebuild_for_dpi(dpi, &view);
    } else if needs_readd {
        tray.re_add(&view);
    } else {
        tray.update(&view);
    }
    if let Some(notice) = notice {
        tray.notify(&notice);
    }

    if let Ok(mut window_state) = state.try_borrow_mut()
        && !window_state.is_destroying
    {
        window_state.tray = Some(tray);
    }
}

fn show_main_window(hwnd: HWND) {
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_SHOWWINDOW,
        );
    }
}

fn verified_until(window_state: &WindowState) -> Option<Millis> {
    let snapshot = window_state.snapshot.as_ref()?;
    let Tunnel::Verified { at, .. } = snapshot.tunnel else {
        return None;
    };
    let max_age = (u64::from(snapshot.settings.health_interval) + 20) * 1000;
    Some(at.saturating_add(max_age))
}

fn effective_refresh_ms(window_state: &WindowState, now: Millis) -> Option<u32> {
    let is_connected = matches!(window_state.view.phase, Phase::On | Phase::Payment)
        && window_state.operation.is_none();
    let until_stale =
        verified_until(window_state).map(|expires_at| expires_at.saturating_sub(now) + 100);
    if !window_state.is_window_visible {
        // Nobody sees the window: wake up only when the tray icon or a notification is due.
        let notice_due = window_state
            .notifier
            .due_in(now)
            .filter(|_| window_state.notifications_enabled);
        let wake_ms = until_stale
            .filter(|_| is_connected)
            .into_iter()
            .chain(notice_due)
            .min()?;
        if wake_ms == 0 && is_user_looking(window_state.hwnd) {
            return Some(5_000);
        }
        return Some(wake_ms.clamp(250, 60_000) as u32);
    }
    match window_state.view.phase {
        Phase::Off if window_state.operation.is_none() => None,
        _ if is_connected => {
            let mut next_ms = 60_000u64;
            if let Some(since) = window_state
                .snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.connected_since)
            {
                let elapsed = now.saturating_sub(since);
                let until_next_minute = 60_000 - (elapsed % 60_000);
                next_ms = next_ms.min(until_next_minute.saturating_add(50));
            }
            next_ms = next_ms.min(until_stale.unwrap_or(next_ms));
            Some(next_ms.clamp(2_000, 60_000) as u32)
        }
        _ => Some(window_state.view.refresh_ms),
    }
}

fn sync_refresh_timer(window_state: &mut WindowState) {
    let target = effective_refresh_ms(window_state, now_ms());
    set_refresh_timer(window_state.hwnd, target, &mut window_state.active_timer_ms);
}

fn set_refresh_timer(hwnd: HWND, target: Option<u32>, active_timer_ms: &mut Option<u32>) {
    if *active_timer_ms == target {
        return;
    }
    unsafe {
        match target {
            Some(interval_ms) => {
                let _ = SetTimer(Some(hwnd), TIMER_REFRESH, interval_ms, None);
            }
            None => {
                let _ = KillTimer(Some(hwnd), TIMER_REFRESH);
            }
        }
    }
    *active_timer_ms = target;
}

/// The window or one of its dialogs has the focus, so its text already tells the news.
fn is_user_looking(hwnd: HWND) -> bool {
    unsafe {
        let foreground = GetForegroundWindow();
        !foreground.is_invalid()
            && (foreground == hwnd
                || GetWindow(foreground, GW_OWNER).is_ok_and(|owner| owner == hwnd))
    }
}

fn present_main_window(hwnd: HWND, state: &RefCell<WindowState>) {
    let Some((event_signal, children)) = (|| {
        let Ok(mut window_state) = state.try_borrow_mut() else {
            return None;
        };
        window_state.is_window_visible = true;
        recompute_view(&mut window_state);
        Some((
            Arc::clone(&window_state.event_signal),
            window_state.children.clone(),
        ))
    })() else {
        post_empty(hwnd.0 as usize, show_existing_window_message());
        return;
    };

    unsafe {
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let mut current_rect = RECT::default();
        if GetWindowRect(hwnd, &mut current_rect).is_ok() {
            let work_area = monitor_work_area(hwnd);
            let (clamped_x, clamped_y) = clamp_window_origin(current_rect, work_area);
            if clamped_x != current_rect.left || clamped_y != current_rect.top {
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    clamped_x,
                    clamped_y,
                    0,
                    0,
                    SWP_NOZORDER | SWP_NOSIZE,
                );
            }
        }
        show_main_window(hwnd);
        let popup = GetLastActivePopup(hwnd);
        let foreground = if IsWindowVisible(popup).as_bool() {
            popup
        } else {
            hwnd
        };
        let _ = SetForegroundWindow(foreground);
        let _ = InvalidateRect(Some(hwnd), None, false);
        for (_, child_hwnd) in children {
            let _ = InvalidateRect(Some(child_hwnd), None, false);
        }
    }
    event_signal.wake.signal();
}

fn recompute_view(window_state: &mut WindowState) {
    let now = now_ms();
    let local = UiLocal {
        operation: window_state.operation,
        link_changed: window_state.link_changed,
        now,
        offset_minutes: window_state.cached_offset_minutes,
    };
    let link = if window_state.link_lost {
        Link::Lost
    } else if let Some(ref snapshot) = window_state.snapshot {
        Link::Up(snapshot)
    } else {
        Link::Checking
    };
    let next_view = render(link, &local);
    let can_notify = window_state.notifications_enabled && !is_user_looking(window_state.hwnd);
    if let Some(notice) = window_state
        .notifier
        .observe(link, &next_view, now, can_notify)
    {
        window_state.pending_notice = Some(notice);
    } else if !can_notify {
        window_state.pending_notice = None;
    }
    let tray_changed = window_state.view.phase != next_view.phase
        || window_state.view.title != next_view.title
        || window_state.pending_notice.is_some();
    if tray_changed && !window_state.needs_tray_sync {
        window_state.needs_tray_sync = true;
        unsafe {
            let _ = PostMessageW(Some(window_state.hwnd), WM_SYNC_TRAY, WPARAM(0), LPARAM(0));
        }
    }
    if next_view == window_state.view {
        sync_refresh_timer(window_state);
        return;
    }
    let previous = std::mem::replace(&mut window_state.view, next_view);

    let is_expanded = window_state.snapshot.as_ref().is_some_and(|snapshot| {
        snapshot.desired != Desired::Off && !snapshot.settings.proxy_profiles.names.is_empty()
    });
    if (previous.proxy_profiles.names != window_state.view.proxy_profiles.names
        || is_expanded != window_state.layout.expanded)
        && !window_state.needs_layout_sync
    {
        window_state.needs_layout_sync = true;
        unsafe {
            let _ = PostMessageW(
                Some(window_state.hwnd),
                WM_SYNC_LAYOUT,
                WPARAM(0),
                LPARAM(0),
            );
        }
    }
    sync_refresh_timer(window_state);
    apply_view_to_controls(window_state, Some(&previous));
    if window_state.is_window_visible {
        unsafe {
            let _ = InvalidateRect(Some(window_state.hwnd), None, false);
        }
    }
}

fn apply_view_to_controls(window_state: &mut WindowState, previous: Option<&View>) {
    let view = &window_state.view;
    for &(control_id, child_hwnd) in &window_state.children {
        let is_enabled = match control_id {
            id if PROXY_BUTTONS.contains(&id) => {
                if previous.is_some_and(|prev| {
                    prev.proxy_profiles == view.proxy_profiles
                        && prev.enabled.proxy_profiles == view.enabled.proxy_profiles
                }) {
                    continue;
                }
                let profiles = &view.proxy_profiles;
                let uses_menu = crate::theme::uses_profile_menu(&profiles.names);
                let index = (id - PROXY_BUTTONS[0]) as usize;
                let Some(name) = profiles.names.get(index) else {
                    continue;
                };
                let label = if uses_menu {
                    format!("Выбрать профиль прокси. {}", profiles.active)
                } else if name == &profiles.active {
                    format!("{name}, выбран")
                } else {
                    name.clone()
                };
                window_state.a11y.set_name(child_hwnd, &label);
                view.enabled.proxy_profiles && profiles.names.len() > 1
            }
            ID_POWER => {
                let is_label_changed =
                    previous.is_none_or(|prev| prev.power_label != view.power_label);
                if is_label_changed {
                    window_state.a11y.set_name(child_hwnd, view.power_label);
                } else if previous.is_some_and(|prev| prev.enabled.power == view.enabled.power) {
                    continue;
                }
                view.enabled.power
            }
            ID_EXCEPTIONS => {
                let is_count_changed = previous
                    .is_none_or(|prev| prev.bypass_domains_count != view.bypass_domains_count);
                if is_count_changed {
                    let accessible_name = format!(
                        "Исключения: {}",
                        exceptions_dlg::format_site_count(view.bypass_domains_count)
                    );
                    window_state.a11y.set_name(child_hwnd, &accessible_name);
                } else if previous
                    .is_some_and(|prev| prev.enabled.exceptions == view.enabled.exceptions)
                {
                    continue;
                }
                view.enabled.exceptions
            }
            ID_PROTOCOL_SWITCH => {
                if previous.is_some_and(|prev| {
                    prev.protocol_switch == view.protocol_switch
                        && prev.enabled.protocol == view.enabled.protocol
                }) {
                    continue;
                }
                window_state.a11y.set_protocol_switch(
                    child_hwnd,
                    view.protocol_switch,
                    view.enabled.protocol,
                );
                view.enabled.protocol
            }
            _ => continue,
        };
        unsafe {
            let _ = EnableWindow(child_hwnd, is_enabled);
            if window_state.is_window_visible {
                let _ = InvalidateRect(Some(child_hwnd), None, false);
            }
        }
    }
}

fn handle_snapshot(window_state: &mut WindowState, snapshot: Snapshot) {
    window_state.link_lost = false;
    if matches!(
        window_state.operation,
        Some(Operation::On | Operation::Off | Operation::Payment | Operation::Reconnect)
    ) && snapshot.busy.is_none()
    {
        window_state.operation = None;
    }

    if snapshot.settings.password_migration_pending
        && !window_state.migration_started
        && snapshot.desired == Desired::Off
        && snapshot.protection == Protection::Absent
    {
        window_state.migration_started = true;
        if let Some(migration) = first_run::read_migration(&paths::migration_file())
            && !migration.legacy_root.is_empty()
        {
            let _ = window_state
                .ipc_tx
                .send(IpcOrder::MigrateLegacy(migration.legacy_root.into()));
        } else {
            window_state.should_prompt_initial_settings = false;
            post_text(
                window_state.hwnd.0 as usize,
                WM_MIGRATION_DONE,
                "Не найден migration.json для автоматического переноса пароля. Введите пароль прокси в «Настройки».".into(),
            );
        }
    }

    if window_state.close_after_off
        && snapshot.desired == Desired::Off
        && snapshot.protection == Protection::Absent
    {
        window_state.snapshot = Some(snapshot);
        window_state.exit_requested = true;
        unsafe {
            let _ = PostMessageW(Some(window_state.hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
        return;
    }

    if window_state.should_prompt_initial_settings {
        match startup_action(&snapshot, window_state.is_startup_hidden) {
            StartupAction::AwaitOff | StartupAction::AwaitMigration => {}
            StartupAction::OpenSettings => {
                window_state.should_prompt_initial_settings = false;
                unsafe {
                    let _ = PostMessageW(
                        Some(window_state.hwnd),
                        WM_COMMAND,
                        WPARAM(CMD_SETTINGS as usize),
                        LPARAM(0),
                    );
                }
            }
            StartupAction::Nothing => {
                window_state.should_prompt_initial_settings = false;
            }
        }
    }

    let did_error_change = window_state
        .snapshot
        .as_ref()
        .and_then(|prev| prev.last_error.as_deref())
        != snapshot.last_error.as_deref();
    window_state.snapshot = Some(snapshot);
    recompute_view(window_state);
    if did_error_change && window_state.is_window_visible {
        unsafe {
            let _ = InvalidateRect(Some(window_state.hwnd), None, false);
        }
    }
}

fn send_ipc_command(
    window_state: &mut WindowState,
    command: Command,
    operation: Option<Operation>,
) {
    if let Some(op) = operation {
        window_state.operation = Some(op);
        recompute_view(window_state);
    }
    let _ = window_state.ipc_tx.send(IpcOrder::Send(command, operation));
}

fn trigger_repair_uac(hwnd: HWND) {
    let Ok(svc_path) = paths::svc_exe() else {
        show_error(hwnd, "Не найден proxyswitch-svc.exe.");
        return;
    };
    let svc_wide: Vec<u16> = svc_path.as_os_str().encode_wide().chain([0]).collect();
    let mut execute_info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(svc_wide.as_ptr()),
        lpParameters: w!("off --notify"),
        nShow: 0,
        ..Default::default()
    };
    if unsafe { ShellExecuteExW(&mut execute_info) }.is_err() {
        show_error(hwnd, "Не удалось получить права администратора.");
    } else if !execute_info.hProcess.is_invalid() {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(execute_info.hProcess);
        }
    }
}

fn spawn_event_subscriber_thread(hwnd: HWND, signal: Arc<EventSubscriberSignal>) {
    let hwnd_raw = hwnd.0 as usize;
    std::thread::spawn(move || {
        let backoff_ms = [100, 250, 500, 1_000];
        let mut failures = 0usize;
        let mut unavailable = false;
        loop {
            signal.wake.reset();
            if signal.is_stopped() {
                break;
            }
            let started = Instant::now();
            let mut received_snapshot = false;
            if let Ok(mut client) = PipeClient::open(PIPE_NAME, Some(Arc::clone(&signal.wake))) {
                let _ = client.watch_snapshots(|snapshot| {
                    received_snapshot = true;
                    unavailable = false;
                    signal.publish(hwnd_raw, ServiceUpdate::Snapshot(Box::new(snapshot)));
                });
            }
            if signal.wake.wait(0) {
                continue;
            }
            if received_snapshot && started.elapsed() >= Duration::from_secs(1) {
                failures = 0;
            }
            if failures > 0 && !received_snapshot && !unavailable {
                unavailable = true;
                signal.publish(hwnd_raw, ServiceUpdate::Unavailable);
            }
            let delay = backoff_ms[failures.min(backoff_ms.len() - 1)];
            failures = failures.saturating_add(1);
            signal.wake.wait(delay);
        }
    });
}

fn dispatch_command_over_cached_pipe(
    cached_client: &mut Option<PipeClient>,
    command: Command,
) -> Result<Reply, String> {
    let request_id = crate::pipe::random_request_id();
    if let Some(existing_client) = cached_client.as_mut() {
        match existing_client.send_command_with_id(request_id, command.clone()) {
            Ok(reply) => return Ok(reply),
            Err(PipeError::Service(message)) => return Err(message),
            Err(PipeError::Transport(_)) => {
                *cached_client = None;
            }
        }
    }
    let mut fresh_client = PipeClient::connect_command_only()?;
    let reply = fresh_client
        .send_command_with_id(request_id, command)
        .map_err(PipeError::into_message)?;
    *cached_client = Some(fresh_client);
    Ok(reply)
}

fn spawn_command_worker_thread(
    hwnd: HWND,
    command_rx: mpsc::Receiver<IpcOrder>,
    event_signal: Arc<EventSubscriberSignal>,
) {
    const IDLE_PIPE_RELEASE: Duration = Duration::from_secs(15);
    let hwnd_raw = hwnd.0 as usize;
    std::thread::spawn(move || {
        let mut cached_client: Option<PipeClient> = None;
        loop {
            let next_order = if cached_client.is_some() {
                match command_rx.recv_timeout(IDLE_PIPE_RELEASE) {
                    Ok(order) => order,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        cached_client = None;
                        continue;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            } else {
                match command_rx.recv() {
                    Ok(order) => order,
                    Err(_) => break,
                }
            };
            match next_order {
                IpcOrder::Send(command, operation) => {
                    let applying_settings = matches!(
                        command,
                        Command::SelectProfile { .. } | Command::SetTsubasa { .. }
                    );
                    let result = dispatch_command_over_cached_pipe(&mut cached_client, command);
                    match result {
                        Err(error) if operation.is_some() => {
                            post_text(hwnd_raw, WM_IPC_CMD_ERR, error);
                        }
                        Ok(_) if applying_settings => post_empty(hwnd_raw, WM_SETTINGS_APPLIED),
                        _ => {}
                    }
                    if operation.is_some() {
                        event_signal.wake.signal();
                    }
                }
                IpcOrder::MigrateLegacy(legacy_root) => {
                    cached_client = None;
                    let result = first_run::migrate_legacy_password(&legacy_root);
                    if let Err(error) = result {
                        post_text(hwnd_raw, WM_MIGRATION_DONE, error);
                    }
                    event_signal.wake.signal();
                }
            }
        }
    });
}

fn spawn_netwatch_thread(hwnd: HWND, event_signal: Arc<EventSubscriberSignal>) {
    let hwnd_raw = hwnd.0 as usize;
    std::thread::spawn(move || {
        run_netwatch_loop(&event_signal, || {
            post_empty(hwnd_raw, WM_LINK_CHANGED);
        });
    });
}

fn run_netwatch_loop(event_signal: &EventSubscriberSignal, mut on_address_changed: impl FnMut()) {
    let Ok(change_event) = ManualResetEvent::new() else {
        return;
    };
    let wait_objects = [
        change_event.raw_event(),
        event_signal.stop_event.raw_event(),
    ];
    let stop_wait_result = WAIT_EVENT(WAIT_OBJECT_0.0 + 1);
    while !event_signal.is_stopped() {
        change_event.reset();
        let overlapped = std::cell::UnsafeCell::new(OVERLAPPED {
            hEvent: change_event.raw_event(),
            ..Default::default()
        });
        let mut notify_port = HANDLE::default();
        let status = unsafe { NotifyAddrChange(&mut notify_port, overlapped.get().cast_const()) };
        if status == NO_ERROR.0 {
            if event_signal.is_stopped() {
                break;
            }
            on_address_changed();
            continue;
        }
        if status != ERROR_IO_PENDING.0 {
            if event_signal.stop_event.wait(2_000) || event_signal.is_stopped() {
                break;
            }
            continue;
        }
        let wait_result = unsafe { WaitForMultipleObjects(&wait_objects, false, INFINITE) };
        if wait_result == WAIT_OBJECT_0 {
            if event_signal.is_stopped() {
                break;
            }
            on_address_changed();
            continue;
        }
        unsafe {
            let _ = CancelIPChangeNotify(overlapped.get().cast_const());
        }
        if wait_result == stop_wait_result || event_signal.is_stopped() {
            break;
        }
        if event_signal.stop_event.wait(2_000) || event_signal.is_stopped() {
            break;
        }
    }
}

fn post_text(hwnd_raw: usize, msg: u32, text: String) {
    let boxed = Box::into_raw(Box::new(text));
    if unsafe {
        PostMessageW(
            Some(HWND(hwnd_raw as _)),
            msg,
            WPARAM(0),
            LPARAM(boxed as isize),
        )
    }
    .is_err()
    {
        unsafe { drop(Box::from_raw(boxed)) };
    }
}

fn post_empty(hwnd_raw: usize, msg: u32) {
    let _ = unsafe { PostMessageW(Some(HWND(hwnd_raw as _)), msg, WPARAM(0), LPARAM(0)) };
}

fn handle_keyboard_shortcut(hwnd: HWND, state: &RefCell<WindowState>, msg: &MSG) -> bool {
    if msg.message != WM_KEYDOWN {
        return false;
    }
    let is_owned_target = msg.hwnd == hwnd || unsafe { IsChild(hwnd, msg.hwnd) }.as_bool();
    if !is_owned_target {
        return false;
    }
    let is_ctrl_pressed = (unsafe { GetKeyState(VK_CONTROL_KEY) } as u16 & 0x8000) != 0;
    match msg.wParam.0 {
        VK_ESCAPE_KEY => {
            let _ = unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) };
            true
        }
        VK_F5_KEY => {
            trigger_shortcut_refresh_or_reconnect(hwnd, state);
            true
        }
        VK_R_KEY if is_ctrl_pressed => {
            trigger_shortcut_refresh_or_reconnect(hwnd, state);
            true
        }
        VK_C_KEY if is_ctrl_pressed => {
            copy_status_or_exit_ip(hwnd, state);
            true
        }
        VK_E_KEY if is_ctrl_pressed => {
            let is_exceptions_enabled = state
                .try_borrow()
                .is_ok_and(|window_state| window_state.view.enabled.exceptions);
            if is_exceptions_enabled {
                let _ = unsafe {
                    PostMessageW(
                        Some(hwnd),
                        WM_COMMAND,
                        WPARAM(CMD_EXCEPTIONS as usize),
                        LPARAM(0),
                    )
                };
            }
            true
        }
        VK_OEM_COMMA_KEY if is_ctrl_pressed => {
            let is_settings_enabled = state
                .try_borrow()
                .is_ok_and(|window_state| window_state.view.enabled.settings);
            if is_settings_enabled {
                let _ = unsafe {
                    PostMessageW(
                        Some(hwnd),
                        WM_COMMAND,
                        WPARAM(CMD_SETTINGS as usize),
                        LPARAM(0),
                    )
                };
            }
            true
        }
        VK_L_KEY if is_ctrl_pressed => {
            let is_journal_enabled = state
                .try_borrow()
                .is_ok_and(|window_state| window_state.view.enabled.journal);
            if is_journal_enabled {
                let _ = unsafe {
                    PostMessageW(
                        Some(hwnd),
                        WM_COMMAND,
                        WPARAM(CMD_JOURNAL as usize),
                        LPARAM(0),
                    )
                };
            }
            true
        }
        _ => false,
    }
}

fn trigger_shortcut_refresh_or_reconnect(hwnd: HWND, state: &RefCell<WindowState>) {
    let Ok(window_state) = state.try_borrow() else {
        return;
    };
    if window_state.view.enabled.reconnect {
        drop(window_state);
        let _ = unsafe {
            PostMessageW(
                Some(hwnd),
                WM_COMMAND,
                WPARAM(CMD_RECONNECT as usize),
                LPARAM(0),
            )
        };
    } else {
        let event_signal = Arc::clone(&window_state.event_signal);
        drop(window_state);
        event_signal.wake.signal();
    }
}

fn copy_status_or_exit_ip(hwnd: HWND, state: &RefCell<WindowState>) {
    let text_to_copy = {
        let Ok(window_state) = state.try_borrow() else {
            return;
        };
        if let Some(exit_ip) = window_state
            .snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.exit_ip)
        {
            exit_ip.to_string()
        } else if window_state.view.detail.is_empty() {
            window_state.view.title.clone()
        } else {
            format!("{} — {}", window_state.view.title, window_state.view.detail)
        }
    };
    copy_text_to_clipboard(hwnd, &text_to_copy);
}

pub(crate) fn copy_text_to_clipboard(hwnd: HWND, text: &str) -> bool {
    let utf16_units: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let byte_length = utf16_units.len() * size_of::<u16>();
    unsafe {
        if OpenClipboard(Some(hwnd)).is_err() {
            return false;
        }
        let mut copied = false;
        let _ = EmptyClipboard();
        if let Ok(memory_handle) = GlobalAlloc(GMEM_MOVEABLE, byte_length) {
            let locked_ptr = GlobalLock(memory_handle);
            if !locked_ptr.is_null() {
                std::ptr::copy_nonoverlapping(
                    utf16_units.as_ptr(),
                    locked_ptr.cast::<u16>(),
                    utf16_units.len(),
                );
                let _ = GlobalUnlock(memory_handle);
                copied = SetClipboardData(
                    CF_UNICODETEXT.0 as u32,
                    Some(HANDLE(HGLOBAL(memory_handle.0).0)),
                )
                .is_ok();
            }
        }
        let _ = CloseClipboard();
        copied
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let create_struct = unsafe {
            &*(lparam.0 as *const windows::Win32::UI::WindowsAndMessaging::CREATESTRUCTW)
        };
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, create_struct.lpCreateParams as isize);
        }
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const RefCell<WindowState>;
    if ptr.is_null() {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let state = unsafe { &*ptr };

    if msg != 0 && TASKBAR_CREATED_MESSAGE.get() == Some(&msg) {
        if let Ok(mut window_state) = state.try_borrow_mut() {
            window_state.needs_tray_readd = true;
            window_state.needs_tray_sync = true;
        }
        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_SYNC_TRAY, WPARAM(0), LPARAM(0));
        }
        return LRESULT(0);
    }

    if msg != 0 && SHOW_EXISTING_WINDOW_MESSAGE.get() == Some(&msg) {
        present_main_window(hwnd, state);
        return LRESULT(0);
    }

    match msg {
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            let mut paint_struct = PAINTSTRUCT::default();
            let mut client_rect = RECT::default();
            unsafe {
                let hdc = BeginPaint(hwnd, &mut paint_struct);
                let _ = GetClientRect(hwnd, &mut client_rect);
                if let Ok(window_state) = state.try_borrow() {
                    let error_hint = window_state
                        .snapshot
                        .as_ref()
                        .and_then(|snapshot| snapshot.last_error.as_deref());
                    window_state.renderer.paint_window_with_hint(
                        hdc,
                        client_rect,
                        window_state.dpi,
                        &window_state.layout,
                        &window_state.view,
                        error_hint,
                    );
                }
                let _ = EndPaint(hwnd, &paint_struct);
            }
            LRESULT(0)
        }
        WM_DRAWITEM => {
            let draw_item = unsafe { &*(lparam.0 as *const DRAWITEMSTRUCT) };
            let Ok(window_state) = state.try_borrow() else {
                unsafe {
                    let _ = InvalidateRect(Some(draw_item.hwndItem), None, false);
                }
                return LRESULT(1);
            };
            let control_id = draw_item.CtlID as i32;
            let focus_hwnd = unsafe { GetFocus() };
            let visual_state = ButtonVisualState {
                hovered: window_state.hovered_id == Some(control_id),
                pressed: (draw_item.itemState.0 & ODS_SELECTED.0) != 0,
                focused: (draw_item.itemState.0 & ODS_FOCUS.0) != 0
                    || focus_hwnd == draw_item.hwndItem,
                enabled: (draw_item.itemState.0 & ODS_DISABLED.0) == 0,
            };
            window_state.renderer.paint_button(
                draw_item.hDC,
                draw_item.rcItem,
                window_state.dpi,
                &window_state.layout,
                control_id,
                visual_state,
                &window_state.view,
            );
            LRESULT(1)
        }
        WM_ACTIVATE => {
            if (wparam.0 & 0xFFFF) != 0
                && let Ok(mut window_state) = state.try_borrow_mut()
                && window_state.is_window_visible
            {
                recompute_view(&mut window_state);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_TIMECHANGE => {
            if let Ok(mut window_state) = state.try_borrow_mut() {
                window_state.cached_offset_minutes = local_offset_minutes(now_ms());
                recompute_view(&mut window_state);
            }
            LRESULT(0)
        }
        WM_SHOWWINDOW => {
            let is_showing = wparam.0 != 0;
            if let Ok(mut window_state) = state.try_borrow_mut() {
                window_state.is_window_visible = is_showing;
                sync_refresh_timer(&mut window_state);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_DPICHANGED => {
            let new_dpi = ((wparam.0 & 0xFFFF) as u32).max(96);
            let suggested_rect = unsafe { *(lparam.0 as *const RECT) };
            let children_to_redraw = if let Ok(mut window_state) = state.try_borrow_mut() {
                window_state.dpi = new_dpi;
                window_state.needs_tray_dpi_rebuild = true;
                window_state.needs_tray_sync = true;
                Some(window_state.children.clone())
            } else {
                None
            };
            if let Some(children) = children_to_redraw {
                sync_window_size_unlocked(state, Some(suggested_rect));
                unsafe {
                    let _ = PostMessageW(Some(hwnd), WM_SYNC_TRAY, WPARAM(0), LPARAM(0));
                    let _ = InvalidateRect(Some(hwnd), None, false);
                    for (_, child_hwnd) in children {
                        let _ = InvalidateRect(Some(child_hwnd), None, false);
                    }
                }
            } else {
                unsafe {
                    let _ = PostMessageW(Some(hwnd), WM_SYNC_LAYOUT, WPARAM(0), LPARAM(0));
                }
            }
            LRESULT(0)
        }
        WM_DISPLAYCHANGE => {
            if let Ok(window_state) = state.try_borrow() {
                window_state.renderer.reset_render_target();
                let children = window_state.children.clone();
                drop(window_state);
                unsafe {
                    let _ = PostMessageW(Some(hwnd), WM_SYNC_LAYOUT, WPARAM(0), LPARAM(0));
                    let _ = InvalidateRect(Some(hwnd), None, false);
                    for (_, child_hwnd) in children {
                        let _ = InvalidateRect(Some(child_hwnd), None, false);
                    }
                }
            }
            LRESULT(0)
        }
        WM_POWERBROADCAST => {
            match wparam.0 {
                PBT_APMSUSPEND => {
                    if let Ok(mut window_state) = state.try_borrow_mut() {
                        set_refresh_timer(hwnd, None, &mut window_state.active_timer_ms);
                    } else {
                        unsafe {
                            let _ = KillTimer(Some(hwnd), TIMER_REFRESH);
                        }
                    }
                }
                PBT_APMRESUMESUSPEND | PBT_APMRESUMEAUTOMATIC => {
                    if let Ok(mut window_state) = state.try_borrow_mut() {
                        window_state.renderer.reset_render_target();
                        window_state.cached_offset_minutes = local_offset_minutes(now_ms());
                        window_state.needs_tray_readd = true;
                        window_state.needs_tray_sync = true;
                        window_state.needs_layout_sync = true;
                        window_state.notifier.resumed();
                        let is_visible = window_state.is_window_visible;
                        recompute_view(&mut window_state);
                        let children = window_state.children.clone();
                        let event_signal = Arc::clone(&window_state.event_signal);
                        drop(window_state);
                        event_signal.wake.signal();
                        unsafe {
                            let _ = PostMessageW(Some(hwnd), WM_SYNC_TRAY, WPARAM(0), LPARAM(0));
                            let _ = PostMessageW(Some(hwnd), WM_SYNC_LAYOUT, WPARAM(0), LPARAM(0));
                            if is_visible {
                                let _ = InvalidateRect(Some(hwnd), None, false);
                                for (_, child_hwnd) in children {
                                    let _ = InvalidateRect(Some(child_hwnd), None, false);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            LRESULT(1)
        }
        WM_SYNC_LAYOUT => {
            let mut current_rect = RECT::default();
            let suggested = unsafe { GetWindowRect(hwnd, &mut current_rect) }
                .ok()
                .map(|_| current_rect);
            sync_window_size_unlocked(state, suggested);
            LRESULT(0)
        }
        WM_SYNC_TRAY => {
            sync_tray_unlocked(state);
            LRESULT(0)
        }
        WM_TIMER => {
            if wparam.0 == TIMER_REFRESH
                && let Ok(mut window_state) = state.try_borrow_mut()
            {
                recompute_view(&mut window_state);
            }
            LRESULT(0)
        }
        WM_IPC_UPDATE => {
            let Ok(mut window_state) = state.try_borrow_mut() else {
                post_empty(hwnd.0 as usize, WM_IPC_UPDATE);
                return LRESULT(0);
            };
            let update = window_state
                .event_signal
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            match update {
                Some(ServiceUpdate::Snapshot(snapshot)) => {
                    handle_snapshot(&mut window_state, *snapshot)
                }
                Some(ServiceUpdate::Unavailable) => {
                    window_state.link_lost = true;
                    window_state.snapshot = None;
                    window_state.close_after_off = false;
                    recompute_view(&mut window_state);
                }
                None => {}
            }
            LRESULT(0)
        }
        WM_IPC_CMD_ERR => {
            let error_message = *unsafe { Box::from_raw(lparam.0 as *mut String) };
            if let Ok(mut window_state) = state.try_borrow_mut() {
                window_state.operation = None;
                window_state.close_after_off = false;
                recompute_view(&mut window_state);
                drop(window_state);
                show_error(hwnd, &error_message);
            } else {
                post_text(hwnd.0 as usize, WM_IPC_CMD_ERR, error_message);
            }
            LRESULT(0)
        }
        WM_SETTINGS_APPLIED => {
            let Ok(mut window_state) = state.try_borrow_mut() else {
                post_empty(hwnd.0 as usize, WM_SETTINGS_APPLIED);
                return LRESULT(0);
            };
            if window_state.operation == Some(Operation::Settings) {
                window_state.operation = None;
                recompute_view(&mut window_state);
            }
            LRESULT(0)
        }
        WM_MIGRATION_DONE => {
            let error_message = *unsafe { Box::from_raw(lparam.0 as *mut String) };
            let Some((can_open_settings, hinstance, event_signal)) = (|| {
                let Ok(mut window_state) = state.try_borrow_mut() else {
                    return None;
                };
                window_state.should_prompt_initial_settings = false;
                recompute_view(&mut window_state);
                let can_open = !window_state.is_startup_hidden
                    && window_state.snapshot.as_ref().is_some_and(|snapshot| {
                        snapshot.desired == Desired::Off
                            && snapshot.protection == Protection::Absent
                    });
                Some((
                    can_open,
                    window_state.hinstance,
                    Arc::clone(&window_state.event_signal),
                ))
            })() else {
                post_text(hwnd.0 as usize, WM_MIGRATION_DONE, error_message);
                return LRESULT(0);
            };
            show_error(
                hwnd,
                &format!(
                    "Не удалось автоматически перенести пароль прокси: {error_message}\n\nВведите пароль вручную в «Настройки» перед включением."
                ),
            );
            if can_open_settings && settings_dlg::show_settings_dialog(hwnd, hinstance) {
                event_signal.wake.signal();
            }
            LRESULT(0)
        }
        WM_LINK_CHANGED => {
            if let Ok(mut window_state) = state.try_borrow_mut() {
                window_state.link_changed = Some(now_ms());
                recompute_view(&mut window_state);
            }
            LRESULT(0)
        }
        WM_TRAY => {
            let tray_event = (lparam.0 & 0xFFFF) as u32;
            if matches!(
                tray_event,
                WM_LBUTTONUP | NIN_SELECT | NIN_KEYSELECT | NIN_BALLOONUSERCLICK
            ) {
                present_main_window(hwnd, state);
            } else if tray_event == WM_MBUTTONUP {
                let is_power_enabled = state
                    .try_borrow()
                    .is_ok_and(|window_state| window_state.view.enabled.power);
                if is_power_enabled {
                    handle_command(state, CMD_TOGGLE as i32);
                }
            } else if matches!(tray_event, WM_CONTEXTMENU | WM_RBUTTONUP)
                && let Ok((view, version, notifications)) = state.try_borrow().map(|window_state| {
                    (
                        window_state.view.clone(),
                        window_state.snapshot.as_ref().map(|s| s.settings.version),
                        window_state.notifications_enabled,
                    )
                })
            {
                let anchor = (tray_event == WM_CONTEXTMENU && wparam.0 as u32 != u32::MAX)
                    .then_some(POINT {
                        x: wparam.0 as i16 as i32,
                        y: (wparam.0 >> 16) as i16 as i32,
                    });
                if let (Some(name), Some(version)) = (
                    show_menu(
                        hwnd,
                        &view,
                        autostart::is_enabled(),
                        notifications,
                        true,
                        anchor,
                    ),
                    version,
                ) {
                    select_proxy_profile(state, name, version);
                }
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let notify_code = ((wparam.0 >> 16) & 0xFFFF) as u32;
            if lparam.0 != 0 && notify_code != 0 {
                return LRESULT(0);
            }
            let command_id = (wparam.0 & 0xFFFF) as i32;
            handle_command(state, command_id);
            LRESULT(0)
        }
        WM_CLOSE => {
            let should_exit = state
                .try_borrow()
                .is_ok_and(|window_state| window_state.exit_requested);
            if should_exit {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            } else {
                if let Ok(mut window_state) = state.try_borrow_mut() {
                    window_state.is_window_visible = false;
                    sync_refresh_timer(&mut window_state);
                } else {
                    unsafe {
                        let _ = KillTimer(Some(hwnd), TIMER_REFRESH);
                    }
                }
                unsafe {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            let (tray_to_drop, event_signal) = if let Ok(mut window_state) = state.try_borrow_mut()
            {
                window_state.is_destroying = true;
                window_state.is_window_visible = false;
                (
                    window_state.tray.take(),
                    Some(Arc::clone(&window_state.event_signal)),
                )
            } else {
                (None, None)
            };
            drop(tray_to_drop);
            if let Some(signal) = event_signal {
                signal.stop();
            }
            unsafe {
                let _ = KillTimer(Some(hwnd), TIMER_REFRESH);
                PostQuitMessage(0);
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn select_proxy_profile(state: &RefCell<WindowState>, name: &str, version: u64) {
    if let Ok(mut window_state) = state.try_borrow_mut()
        && window_state.view.enabled.proxy_profiles
        && name != window_state.view.proxy_profiles.active
    {
        send_ipc_command(
            &mut window_state,
            Command::SelectProfile {
                name: name.to_owned(),
                version,
            },
            Some(Operation::Settings),
        );
    }
}

fn handle_command(state: &RefCell<WindowState>, command_id: i32) {
    let Ok((hwnd, hinstance, event_signal)) = state.try_borrow().map(|window_state| {
        (
            window_state.hwnd,
            window_state.hinstance,
            Arc::clone(&window_state.event_signal),
        )
    }) else {
        return;
    };
    let open_settings = || {
        if settings_dlg::show_settings_dialog(hwnd, hinstance) {
            event_signal.wake.signal();
        }
    };
    match command_id as u32 {
        _ if PROXY_BUTTONS.contains(&command_id) => {
            let Some((profiles, version, button_hwnd)) =
                state.try_borrow().ok().and_then(|window_state| {
                    if !window_state.view.enabled.proxy_profiles {
                        return None;
                    }
                    let snapshot = window_state.snapshot.as_ref()?;
                    let (_, button) = window_state
                        .children
                        .iter()
                        .find(|(id, _)| *id == command_id)?;
                    Some((
                        window_state.view.proxy_profiles.clone(),
                        snapshot.settings.version,
                        *button,
                    ))
                })
            else {
                return;
            };
            let selected_name = if crate::theme::uses_profile_menu(&profiles.names) {
                let mut button_rect = RECT::default();
                if unsafe { GetWindowRect(button_hwnd, &mut button_rect) }.is_err() {
                    return;
                }
                crate::tray::choose_proxy_profile(
                    hwnd,
                    POINT {
                        x: button_rect.left,
                        y: button_rect.bottom,
                    },
                    &profiles,
                )
            } else {
                profiles
                    .names
                    .get((command_id - PROXY_BUTTONS[0]) as usize)
                    .map(String::as_str)
            };
            if let Some(profile_name) = selected_name {
                select_proxy_profile(state, profile_name, version);
            }
        }
        id if id == ID_MORE as u32 => {
            let Ok((button_hwnd, view, notifications)) = state.try_borrow().map(|window_state| {
                (
                    window_state
                        .children
                        .iter()
                        .find(|(child_id, _)| *child_id == ID_MORE)
                        .map_or(hwnd, |(_, child)| *child),
                    window_state.view.clone(),
                    window_state.notifications_enabled,
                )
            }) else {
                return;
            };
            let mut button_rect = RECT::default();
            unsafe {
                let _ = GetWindowRect(button_hwnd, &mut button_rect);
            }
            let _ = show_menu(
                hwnd,
                &view,
                autostart::is_enabled(),
                notifications,
                false,
                Some(POINT {
                    x: button_rect.left,
                    y: button_rect.bottom,
                }),
            );
        }
        id if id == ID_POWER as u32 || id == CMD_TOGGLE => {
            let Ok(power_action) = state
                .try_borrow()
                .map(|window_state| window_state.view.power)
            else {
                return;
            };
            match power_action {
                Power::Connect => {
                    let connect_mode = state.try_borrow().ok().and_then(|window_state| {
                        window_state
                            .snapshot
                            .as_ref()
                            .filter(|snapshot| {
                                snapshot.settings.configured
                                    && !snapshot.settings.password_migration_pending
                            })
                            .map(|snapshot| snapshot.routing_mode)
                    });
                    if let Some(mode) = connect_mode {
                        if let Ok(mut window_state) = state.try_borrow_mut() {
                            send_ipc_command(
                                &mut window_state,
                                Command::Connect { mode },
                                Some(Operation::On),
                            );
                        }
                    } else {
                        open_settings();
                    }
                }
                Power::Disconnect => {
                    if let Ok(mut window_state) = state.try_borrow_mut() {
                        send_ipc_command(
                            &mut window_state,
                            Command::Disconnect,
                            Some(Operation::Off),
                        );
                    }
                }
                Power::Repair => trigger_repair_uac(hwnd),
                Power::Wait => {}
            }
        }
        CMD_REPAIR => {
            let Ok(needs_admin) = state.try_borrow().map(|window_state| {
                window_state.link_lost
                    || window_state.snapshot.as_ref().is_some_and(|snapshot| {
                        snapshot.desired == Desired::Unknown
                            || (snapshot.desired == Desired::Off
                                && snapshot.protection != Protection::Absent
                                && snapshot.last_error.is_some())
                    })
            }) else {
                return;
            };
            if needs_admin {
                trigger_repair_uac(hwnd);
            } else if let Ok(mut window_state) = state.try_borrow_mut() {
                send_ipc_command(&mut window_state, Command::Disconnect, Some(Operation::Off));
            }
        }
        CMD_RECONNECT => {
            if let Ok(mut window_state) = state.try_borrow_mut() {
                send_ipc_command(
                    &mut window_state,
                    Command::Reconnect,
                    Some(Operation::Reconnect),
                );
            }
        }
        CMD_JOURNAL => {
            let Ok(protection) = state.try_borrow().map(|window_state| {
                window_state
                    .snapshot
                    .as_ref()
                    .map(|snapshot| snapshot.protection)
            }) else {
                return;
            };
            journal_dlg::show_journal_dialog(hwnd, hinstance, protection);
        }
        CMD_SETTINGS => open_settings(),
        id if id == ID_EXCEPTIONS as u32 || id == CMD_EXCEPTIONS => {
            let is_tunnel_active = state.try_borrow().is_ok_and(|window_state| {
                window_state.snapshot.as_ref().is_some_and(|snapshot| {
                    matches!(snapshot.desired, Desired::Normal | Desired::Payment)
                        && snapshot.protection == Protection::Active
                })
            });
            if exceptions_dlg::show_exceptions_dialog(hwnd, hinstance, is_tunnel_active) {
                event_signal.wake.signal();
            }
        }
        CMD_PAYMENT => {
            let next_mode = state.try_borrow().ok().and_then(|window_state| {
                window_state
                    .snapshot
                    .as_ref()
                    .filter(|snapshot| {
                        snapshot.settings.configured
                            && !snapshot.settings.password_migration_pending
                    })
                    .map(|_| {
                        if window_state.view.payment_checked {
                            ConnectMode::Normal
                        } else {
                            ConnectMode::Payment
                        }
                    })
            });
            if let Some(mode) = next_mode {
                if let Ok(mut window_state) = state.try_borrow_mut() {
                    send_ipc_command(
                        &mut window_state,
                        Command::Connect { mode },
                        Some(Operation::Payment),
                    );
                }
            } else {
                open_settings();
            }
        }
        id if id == ID_PROTOCOL_SWITCH as u32 || id == CMD_TSUBASA || id == CMD_NORMAL_PROTOCOL => {
            let Ok(mut window_state) = state.try_borrow_mut() else {
                return;
            };
            if !window_state.view.enabled.protocol {
                return;
            }
            let Some(snapshot) = window_state.snapshot.as_ref() else {
                return;
            };
            let enabled = if id == ID_PROTOCOL_SWITCH as u32 {
                !snapshot.settings.tsubasa
            } else {
                id == CMD_TSUBASA
            };
            if enabled == snapshot.settings.tsubasa {
                return;
            }
            if enabled && !snapshot.settings.tsubasa_configured {
                let can_configure = window_state.view.enabled.settings;
                drop(window_state);
                if can_configure {
                    show_error(
                        hwnd,
                        "Для Tsubasa нужен отдельный сервер. Добавьте в настройках профиль типа Tsubasa и укажите IPv4-адрес, порт и пароль.",
                    );
                    open_settings();
                } else {
                    show_error(
                        hwnd,
                        "Текущий прокси не подходит для Tsubasa. Отключитесь и добавьте в настройках отдельный профиль типа Tsubasa.",
                    );
                }
                return;
            }
            let version = snapshot.settings.version;
            send_ipc_command(
                &mut window_state,
                Command::SetTsubasa { enabled, version },
                Some(Operation::Settings),
            );
        }
        CMD_AUTOSTART => {
            if let Ok(executable) = paths::self_exe()
                && let Err(error_message) =
                    autostart::set_enabled(!autostart::is_enabled(), &executable)
            {
                show_error(hwnd, &error_message);
            }
        }
        CMD_NOTIFICATIONS => {
            let Ok(enabled) = state.try_borrow_mut().map(|mut window_state| {
                window_state.notifications_enabled ^= true;
                recompute_view(&mut window_state);
                window_state.notifications_enabled
            }) else {
                return;
            };
            if let Err(error) = first_run::set_notifications(&paths::ui_state_file(), enabled) {
                show_error(hwnd, &format!("Не удалось сохранить настройку: {error}"));
            }
        }
        CMD_SHOW => present_main_window(hwnd, state),
        CMD_QUIT => {
            if let Ok(mut window_state) = state.try_borrow_mut() {
                if window_state.link_lost
                    || window_state.snapshot.as_ref().is_some_and(|snapshot| {
                        snapshot.desired == Desired::Off
                            && snapshot.protection == Protection::Absent
                    })
                {
                    window_state.exit_requested = true;
                    unsafe {
                        let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
                    }
                } else {
                    window_state.close_after_off = true;
                    send_ipc_command(&mut window_state, Command::Disconnect, Some(Operation::Off));
                }
            }
        }
        _ => {}
    }
}

unsafe extern "system" fn child_btn_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let original_proc_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    let parent_hwnd =
        unsafe { windows::Win32::UI::WindowsAndMessaging::GetParent(hwnd) }.unwrap_or_default();
    let parent_state_ptr = if parent_hwnd.is_invalid() {
        std::ptr::null()
    } else {
        unsafe { GetWindowLongPtrW(parent_hwnd, GWLP_USERDATA) as *const RefCell<WindowState> }
    };
    let control_id = unsafe { windows::Win32::UI::WindowsAndMessaging::GetDlgCtrlID(hwnd) };
    if !parent_state_ptr.is_null() {
        match msg {
            WM_MOUSEMOVE => {
                if let Ok(mut window_state) = unsafe { &*parent_state_ptr }.try_borrow_mut()
                    && window_state.hovered_id != Some(control_id)
                {
                    window_state.hovered_id = Some(control_id);
                    drop(window_state);
                    let mut track_event = TRACKMOUSEEVENT {
                        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    unsafe {
                        let _ = TrackMouseEvent(&mut track_event);
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
            }
            WM_MOUSELEAVE => {
                if let Ok(mut window_state) = unsafe { &*parent_state_ptr }.try_borrow_mut()
                    && window_state.hovered_id == Some(control_id)
                {
                    window_state.hovered_id = None;
                    drop(window_state);
                    unsafe {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
            }
            WM_SETFOCUS | WM_KILLFOCUS => unsafe {
                let _ = InvalidateRect(Some(hwnd), None, false);
            },
            _ => {}
        }
    }
    if original_proc_ptr != 0 {
        let original_proc: WNDPROC = Some(unsafe {
            std::mem::transmute::<
                isize,
                unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
            >(original_proc_ptr)
        });
        unsafe { CallWindowProcW(original_proc, hwnd, msg, wparam, lparam) }
    } else {
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }
}

fn show_error(hwnd: HWND, text: &str) {
    let wide_text: Vec<u16> = text.encode_utf16().chain([0]).collect();
    unsafe {
        MessageBoxW(
            Some(hwnd),
            PCWSTR(wide_text.as_ptr()),
            w!("Proxy Switch"),
            MB_OK | MB_ICONWARNING,
        );
    }
}

fn now_ms() -> Millis {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as Millis
}

#[cfg(test)]
mod tests;
