use super::*;
use proxyswitch_core::ipc::{SettingsSummary, Tunnel};
use proxyswitch_core::supervisor::Supervisor;
use windows::Win32::Graphics::Gdi::{GetUpdateRect, ValidateRect};
use windows::Win32::System::Com::CoUninitialize;
use windows::Win32::UI::WindowsAndMessaging::{
    GWL_STYLE, GetWindowLongW, GetWindowTextW, PM_REMOVE, PeekMessageW, SW_SHOWNOACTIVATE,
    SWP_NOSIZE, SendMessageW, WS_CLIPCHILDREN, WS_POPUP,
};

#[test]
fn first_explicit_show_wins_over_hidden_startup() {
    if std::env::var_os("PROXYSWITCH_TEST_WINDOW_EXE").is_none() {
        let script = r#"
$child = Start-Process -FilePath $env:PROXYSWITCH_TEST_WINDOW_EXE -ArgumentList '--exact window::tests::first_explicit_show_wins_over_hidden_startup' -WindowStyle Hidden -PassThru -Wait
exit $child.ExitCode
"#;
        let status = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env_remove("PSModulePath")
            .env(
                "PROXYSWITCH_TEST_WINDOW_EXE",
                std::env::current_exe().unwrap(),
            )
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("STATIC"),
            w!(""),
            WS_POPUP,
            -32000,
            -32000,
            50,
            50,
            None,
            None,
            None,
            None,
        )
    }
    .unwrap();
    assert!(!unsafe { IsWindowVisible(hwnd) }.as_bool());
    show_main_window(hwnd);
    let shown = unsafe { IsWindowVisible(hwnd) }.as_bool();
    unsafe { DestroyWindow(hwnd) }.unwrap();
    assert!(shown);
}

#[test]
fn idle_refreshes_and_status_updates_preserve_the_native_buttons() {
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok().unwrap() };
    let (tx, rx) = mpsc::channel();
    let state = create_window(false, false, tx).unwrap();
    let hwnd = state.borrow().hwnd;
    let control = |id| {
        state
            .borrow()
            .children
            .iter()
            .find(|c| c.0 == id)
            .unwrap()
            .1
    };
    let windows = [
        hwnd,
        control(ID_POWER),
        control(ID_EXCEPTIONS),
        control(ID_PROTOCOL_SWITCH),
        control(ID_MORE),
    ];
    let take_damage = || unsafe {
        let dirty = windows.map(|window| GetUpdateRect(window, None, false).as_bool());
        for window in windows {
            let _ = ValidateRect(Some(window), None);
        }
        dirty
    };
    unsafe {
        SetWindowPos(
            hwnd,
            None,
            -32000,
            -32000,
            0,
            0,
            SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOZORDER,
        )
        .unwrap();
        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
    }
    let settings = SettingsSummary {
        tsubasa: false,
        tsubasa_configured: true,
        normal_configured: true,
        proxy_profiles: Default::default(),
        configured: true,
        password_stored: true,
        password_migration_pending: false,
        health_interval: 15,
        version: 1,
        proxy: None,
        bypass_domains: Vec::new(),
    };
    let mut snapshot = Supervisor::new(settings, 30).snapshot();
    handle_snapshot(&mut state.borrow_mut(), snapshot.clone());
    take_damage();
    handle_snapshot(&mut state.borrow_mut(), snapshot.clone());
    unsafe { SendMessageW(hwnd, WM_TIMER, Some(WPARAM(TIMER_REFRESH)), None) };
    let idle = take_damage();

    snapshot.desired = Desired::Normal;
    snapshot.protection = Protection::Active;
    let at = now_ms();
    snapshot.tunnel = Tunnel::Verified { at, latency_ms: 80 };
    handle_snapshot(&mut state.borrow_mut(), snapshot.clone());
    let connected = take_damage();
    snapshot.tunnel = Tunnel::Verified { at, latency_ms: 95 };
    handle_snapshot(&mut state.borrow_mut(), snapshot.clone());
    let latency_change = take_damage();
    let power = windows[1];
    let mut name = [0u16; 64];
    let length = unsafe { GetWindowTextW(power, &mut name) } as usize;
    assert_eq!(String::from_utf16_lossy(&name[..length]), "Отключить");
    unsafe { SendMessageW(power, WM_MOUSEMOVE, None, Some(LPARAM(0x000b_000b))) };
    let hovered = state.borrow().hovered_id;
    let hover_change = take_damage();
    unsafe { SendMessageW(power, WM_MOUSELEAVE, None, None) };
    let after_leave = state.borrow().hovered_id;
    let clips_children = unsafe { GetWindowLongW(hwnd, GWL_STYLE) } as u32 & WS_CLIPCHILDREN.0 != 0;
    unsafe {
        SendMessageW(hwnd, WM_CLOSE, None, None);
        assert!(!IsWindowVisible(hwnd).as_bool());
        let show_message = show_existing_window_message();
        {
            let _changing_state = state.borrow_mut();
            SendMessageW(hwnd, show_message, None, None);
            assert!(!IsWindowVisible(hwnd).as_bool());
        }
        let mut deferred = MSG::default();
        assert!(
            PeekMessageW(
                &mut deferred,
                Some(hwnd),
                show_message,
                show_message,
                PM_REMOVE
            )
            .as_bool()
        );
        DispatchMessageW(&deferred);
        assert!(IsWindowVisible(hwnd).as_bool());
        SendMessageW(hwnd, WM_CLOSE, None, None);
        SendMessageW(hwnd, WM_TRAY, None, Some(LPARAM(NIN_SELECT as isize)));
        assert!(IsWindowVisible(hwnd).as_bool());
    }
    handle_command(&state, CMD_NORMAL_PROTOCOL as i32);
    assert!(rx.try_recv().is_err());
    for (command, enabled) in [
        (ID_PROTOCOL_SWITCH, true),
        (CMD_NORMAL_PROTOCOL as i32, false),
    ] {
        handle_command(&state, command);
        assert!(matches!(rx.try_recv(), Ok(IpcOrder::Send(
            Command::SetTsubasa { enabled: requested, version }, Some(Operation::Settings)
        )) if requested == enabled && version == snapshot.settings.version));
        handle_command(&state, ID_PROTOCOL_SWITCH);
        assert!(rx.try_recv().is_err());
        assert_eq!(state.borrow().view.protocol_switch, Some(!enabled));
        unsafe { SendMessageW(hwnd, WM_SETTINGS_APPLIED, None, None) };
        assert_eq!(state.borrow().view.protocol_switch, Some(!enabled));
        snapshot.settings.tsubasa = enabled;
        snapshot.tunnel = Tunnel::Retrying { since: now_ms() };
        snapshot.settings.version += 1;
        handle_snapshot(&mut state.borrow_mut(), snapshot.clone());
        assert_eq!(state.borrow().view.protocol_switch, Some(enabled));
    }
    unsafe { DestroyWindow(hwnd).unwrap() };
    drop(state);
    unsafe { CoUninitialize() };

    assert_eq!(
        idle, [false; 5],
        "an unchanged snapshot or timer scheduled paint"
    );
    assert_eq!(
        connected,
        [true, true, false, false, false],
        "power button must show the new action"
    );
    assert_eq!(
        latency_change,
        [true, false, false, false, false],
        "only the status text changed"
    );
    assert!(clips_children, "parent paint can cover the native controls");
    assert_eq!(hovered, Some(ID_POWER));
    assert_eq!(hover_change, [false, true, false, false, false]);
    assert_eq!(after_leave, None);
}

#[test]
fn a_hidden_window_wakes_up_only_for_a_stale_check_or_a_due_notice() {
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok().unwrap() };
    let (tx, _rx) = mpsc::channel();
    let state = create_window(true, false, tx).unwrap();
    let timer = || state.borrow().active_timer_ms;
    let see = |snapshot: &Snapshot| {
        handle_snapshot(&mut state.borrow_mut(), snapshot.clone());
    };
    let at_checking = timer();
    let settings = SettingsSummary {
        tsubasa: false,
        tsubasa_configured: false,
        normal_configured: true,
        proxy_profiles: Default::default(),
        configured: true,
        password_stored: true,
        password_migration_pending: false,
        health_interval: 15,
        version: 1,
        proxy: None,
        bypass_domains: Vec::new(),
    };
    let off = Supervisor::new(settings, 30).snapshot();
    see(&off);
    let at_off = timer();
    let mut snapshot = off.clone();
    snapshot.desired = Desired::Normal;
    snapshot.protection = Protection::Active;
    snapshot.tunnel = Tunnel::Verified {
        at: now_ms(),
        latency_ms: 80,
    };
    see(&snapshot);
    let at_connected = timer();
    snapshot.tunnel = Tunnel::Retrying { since: now_ms() };
    see(&snapshot);
    let at_retrying = timer();
    let early_notice = state.borrow().pending_notice.clone();
    state.borrow_mut().notifications_enabled = false;
    recompute_view(&mut state.borrow_mut());
    let while_muted = timer();
    state.borrow_mut().notifications_enabled = true;
    recompute_view(&mut state.borrow_mut());
    let after_unmute = timer();
    see(&off);
    let after_off = timer();
    let hwnd = state.borrow().hwnd;
    unsafe { DestroyWindow(hwnd).unwrap() };
    drop(state);
    unsafe { CoUninitialize() };

    assert_eq!((at_checking, at_off, after_off), (None, None, None));
    assert!(
        at_connected.is_some_and(|ms| (30_000..=35_100).contains(&ms)),
        "{at_connected:?}"
    );
    assert!(
        at_retrying.is_some_and(|ms| (10_000..=15_000).contains(&ms)),
        "{at_retrying:?}"
    );
    assert_eq!(early_notice, None);
    assert_eq!(while_muted, None);
    assert!(after_unmute.is_some());
}

#[test]
fn offscreen_window_origin_recenters_inside_monitor_work_area() {
    let work_area = RECT {
        left: 0,
        top: 0,
        right: 1920,
        bottom: 1040,
    };
    let minimized_offscreen = RECT {
        left: -32000,
        top: -32000,
        right: -31600,
        bottom: -31480,
    };
    assert_eq!(
        clamp_window_origin(minimized_offscreen, work_area),
        (760, 260)
    );

    let partially_clipped = RECT {
        left: 1700,
        top: 800,
        right: 2100,
        bottom: 1320,
    };
    assert_eq!(
        clamp_window_origin(partially_clipped, work_area),
        (1520, 520)
    );
}

#[test]
fn subscriber_signal_wakes_interruptible_sleep_immediately() {
    let signal = Arc::new(EventSubscriberSignal::new().unwrap());
    let worker_signal = Arc::clone(&signal);
    let started = std::time::Instant::now();
    let waiter = std::thread::spawn(move || {
        assert!(worker_signal.wake.wait(5_000));
    });
    std::thread::sleep(Duration::from_millis(20));
    signal.wake.signal();
    waiter.join().unwrap();
    assert!(signal.wake.wait(0));
    signal.wake.reset();
    assert!(!signal.wake.wait(0));
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn overlapped_netwatch_loop_cancels_and_exits_when_stop_event_is_signaled() {
    let signal = Arc::new(EventSubscriberSignal::new().unwrap());
    let worker_signal = Arc::clone(&signal);
    let watcher = std::thread::spawn(move || {
        run_netwatch_loop(&worker_signal, || {});
    });
    std::thread::sleep(Duration::from_millis(50));
    let started = std::time::Instant::now();
    signal.stop();
    watcher.join().unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
}
