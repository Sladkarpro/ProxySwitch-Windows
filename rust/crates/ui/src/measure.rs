//! First-frame timing and memory measurement under `--measure [--software]` (task 4.11).

use crate::a11y::A11y;
use crate::paint::{
    ButtonVisualState, ID_EXCEPTIONS, ID_MORE, ID_POWER, ID_PROTOCOL_SWITCH, Renderer,
};
use crate::theme::{DESIGN_H, DESIGN_W, DWM_CAPTION, FrostLayout};
use proxyswitch_core::view::{Link, UiLocal, render};
use std::time::Instant;
use windows::Win32::Foundation::{FILETIME, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DWMWA_CAPTION_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{BeginPaint, EndPaint, PAINTSTRUCT, UpdateWindow};
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX2};
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
use windows::Win32::UI::Controls::{
    DRAWITEMSTRUCT, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx,
};
use windows::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForSystem};
use windows::Win32::UI::WindowsAndMessaging::{
    BS_OWNERDRAW, CreateWindowExW, DefWindowProcW, DestroyWindow, HMENU, RegisterClassExW,
    SW_SHOWNOACTIVATE, ShowWindow, WINDOW_EX_STYLE, WINDOW_STYLE, WM_DRAWITEM, WM_PAINT,
    WNDCLASSEXW, WS_CHILD, WS_TABSTOP, WS_VISIBLE,
};
use windows::core::{PCWSTR, w};

pub fn run_measure(software: bool) -> Result<(), String> {
    let wall_start = Instant::now();
    // SAFETY: single-threaded UI initialization for measurement.
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_STANDARD_CLASSES,
        };
        let _ = InitCommonControlsEx(&icc);
    }
    let hinstance = unsafe { GetModuleHandleW(None) }
        .map(HINSTANCE::from)
        .map_err(|e| format!("GetModuleHandleW: {e}"))?;
    let renderer = Renderer::new(software)?;
    let local = UiLocal {
        operation: None,
        link_changed: None,
        now: 1_795_176_000_000,
        offset_minutes: 0,
    };
    let view = render(Link::Checking, &local);

    let dpi = unsafe { GetDpiForSystem() }.max(96);
    let cw = (DESIGN_W * dpi as f32 / 96.0).ceil() as i32;
    let ch = (DESIGN_H * dpi as f32 / 96.0).ceil() as i32;
    let style = crate::window::MAIN_WINDOW_STYLE;
    let mut frame_rc = RECT {
        left: 0,
        top: 0,
        right: cw,
        bottom: ch,
    };
    unsafe {
        let _ = AdjustWindowRectExForDpi(&mut frame_rc, style, false, WINDOW_EX_STYLE(0), dpi);
    }
    let layout = FrostLayout::compute(DESIGN_W, DESIGN_H);

    let ctx = Box::into_raw(Box::new(MeasureCtx {
        renderer,
        layout,
        view: view.clone(),
        dpi,
    }));
    let wc = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(measure_proc),
        hInstance: hinstance,
        lpszClassName: w!("ProxySwitchMeasureWin"),
        ..Default::default()
    };
    unsafe {
        let _ = RegisterClassExW(&wc);
    }
    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("ProxySwitchMeasureWin"),
            w!("ProxySwitch"),
            style,
            -32000,
            -32000,
            frame_rc.right - frame_rc.left,
            frame_rc.bottom - frame_rc.top,
            None,
            None,
            Some(hinstance),
            Some(ctx.cast()),
        )
    }
    .map_err(|e| {
        unsafe { drop(Box::from_raw(ctx)) };
        format!("CreateWindowExW: {e}")
    })?;

    unsafe {
        let dark = 1i32;
        let cap = DWM_CAPTION;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const dark).cast(),
            4,
        );
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, (&raw const cap).cast(), 4);
    }

    let a11y = A11y::new();
    for (id, rect, label) in [
        (ID_MORE, layout.more, "Действия и настройки"),
        (ID_POWER, layout.power, view.power_label),
        (ID_EXCEPTIONS, layout.exceptions, "Исключения"),
        (
            ID_PROTOCOL_SWITCH,
            layout.protocol_switch,
            "Протокол Tsubasa",
        ),
    ] {
        let (x, y, w, h) = rect.to_px(dpi);
        let child = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("BUTTON"),
                PCWSTR::null(),
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_OWNERDRAW as u32),
                x,
                y,
                w,
                h,
                Some(hwnd),
                Some(HMENU(id as *mut _)),
                Some(hinstance),
                None,
            )
        }
        .unwrap_or_default();
        a11y.set_name(child, label);
    }

    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        let _ = UpdateWindow(hwnd);
    }

    let wall_ms = wall_start.elapsed().as_secs_f64() * 1000.0;
    let (kernel_ms, user_ms) = process_times_ms();
    let priv_ws = private_working_set_bytes();
    println!(
        "target={} firstFrameMs={wall_ms:.2} cpuMs={:.2} (kernel={kernel_ms:.2}, user={user_ms:.2}) privateWorkingSetMiB={:.2}",
        if software { "software" } else { "hardware" },
        kernel_ms + user_ms,
        priv_ws as f64 / (1024.0 * 1024.0),
    );

    unsafe {
        let _ = DestroyWindow(hwnd);
        drop(Box::from_raw(ctx));
    }
    Ok(())
}

struct MeasureCtx {
    renderer: Renderer,
    layout: FrostLayout,
    view: proxyswitch_core::view::View,
    dpi: u32,
}

unsafe extern "system" fn measure_proc(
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
    } as *const MeasureCtx;
    if ptr.is_null() {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let ctx = unsafe { &*ptr };
    match msg {
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let mut rc = RECT::default();
            unsafe {
                let hdc = BeginPaint(hwnd, &mut ps);
                let _ = windows::Win32::UI::WindowsAndMessaging::GetClientRect(hwnd, &mut rc);
                ctx.renderer
                    .paint_window(hdc, rc, ctx.dpi, &ctx.layout, &ctx.view);
                let _ = EndPaint(hwnd, &ps);
            }
            LRESULT(0)
        }
        WM_DRAWITEM => {
            let dis = unsafe { &*(lparam.0 as *const DRAWITEMSTRUCT) };
            ctx.renderer.paint_button(
                dis.hDC,
                dis.rcItem,
                ctx.dpi,
                &ctx.layout,
                dis.CtlID as i32,
                ButtonVisualState::default(),
                &ctx.view,
            );
            LRESULT(1)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn process_times_ms() -> (f64, f64) {
    let mut create = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: current process pseudo-handle.
    if unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut create,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    }
    .is_ok()
    {
        let to_ms = |ft: FILETIME| {
            let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
            ticks as f64 / 10_000.0
        };
        (to_ms(kernel), to_ms(user))
    } else {
        (0.0, 0.0)
    }
}

fn private_working_set_bytes() -> u64 {
    let mut counters = PROCESS_MEMORY_COUNTERS_EX2 {
        cb: size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32,
        ..Default::default()
    };
    // SAFETY: `counters.cb` is set to `size_of::<PROCESS_MEMORY_COUNTERS_EX2>()`.
    if unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&raw mut counters).cast(),
            size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32,
        )
    }
    .is_ok()
    {
        counters.PrivateWorkingSetSize as u64
    } else {
        0
    }
}
