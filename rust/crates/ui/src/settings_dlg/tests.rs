use super::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    CB_GETCOUNT, CBN_SELCHANGE, IsWindow, PM_REMOVE, PeekMessageW, WM_QUIT,
};

fn dialog_state(initial: &Value) -> RefCell<DlgState> {
    RefCell::new(DlgState {
        initial: initial.clone(),
        profile_names: Vec::new(),
        tsubasa_selected: Cell::new(false),
        loaded_profile: RefCell::new(MAIN_PROFILE.into()),
        hwnd: HWND::default(),
        controls: Vec::new(),
        clear_pwd: HWND::default(),
        saved_ok: Cell::new(false),
        bg_brush: HBRUSH::default(),
        input_brush: HBRUSH::default(),
        font: HFONT::default(),
    })
}

#[test]
fn only_a_saved_profile_that_is_not_in_use_can_be_deleted() {
    let settings = json!({"activeProfile": MAIN_PROFILE, "settingsVersion": 7, "proxyProfiles": {
        (MAIN_PROFILE): {"proxyHost":"192.0.2.1"}, "Beta": {"proxyHost":"192.0.2.14"}
    }});
    assert_eq!(
        deletion_command(&settings, "Beta"),
        Ok(Command::DeleteProfile {
            name: "Beta".into(),
            version: 7
        })
    );
    assert!(
        deletion_command(&settings, MAIN_PROFILE)
            .unwrap_err()
            .contains("сейчас выбран")
    );
    assert!(
        deletion_command(&settings, "Beta 2")
            .unwrap_err()
            .contains("из списка")
    );
    let service_was_down = json!({"proxyHost": ""});
    assert!(deletion_command(&service_was_down, MAIN_PROFILE).is_err());
}

#[test]
fn a_deleted_profile_leaves_the_list_and_the_active_one_is_shown() {
    let instance = HINSTANCE(unsafe { GetModuleHandleW(None).unwrap() }.0);
    register_class(instance);
    let initial = json!({
        "activeProfile": MAIN_PROFILE, "settingsVersion": 7, "healthInterval": 15,
        "proxyProfiles": {
            (MAIN_PROFILE): {"proxyHost":"192.0.2.1", "proxyUser":"main", "proxyType":"http", "proxyPort":8080},
            "Beta": {"proxyHost":"192.0.2.14", "proxyType":"tsubasa", "proxyPort":3345}
        }
    });
    let state = dialog_state(&initial);
    let dialog = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("ProxySwitchSettingsDlg"),
            w!("Delete test"),
            WS_POPUP,
            0,
            0,
            520,
            640,
            None,
            None,
            Some(instance),
            Some((&raw const state).cast()),
        )
        .unwrap()
    };
    create_controls(&state, dialog, instance, &|dip| dip, &initial);
    let control = |key| state.borrow().control(key);
    let combo = control("activeProfile");
    let beta = state
        .borrow()
        .profile_names
        .iter()
        .position(|name| name == "Beta")
        .unwrap();
    unsafe { SendMessageW(combo, CB_SETCURSEL, Some(WPARAM(beta)), None) };
    select_profile(&state, combo);
    unsafe { SetWindowTextW(control("healthInterval"), w!("25")).unwrap() };
    assert_eq!(read_hwnd_text(control("proxyHost")), "192.0.2.14");

    set_dialog_save_buttons_enabled(dialog, false);
    assert!(is_save_in_progress(dialog));
    let left = json!({
        "activeProfile": MAIN_PROFILE, "settingsVersion": 8,
        "proxyProfiles": {(MAIN_PROFILE): initial["proxyProfiles"][MAIN_PROFILE]}
    });
    let done: Result<Value, String> = Ok(left);
    unsafe {
        SendMessageW(
            dialog,
            WM_DELETE_DONE,
            None,
            Some(LPARAM(Box::into_raw(Box::new(done)) as isize)),
        );
    }
    assert!(!is_save_in_progress(dialog));
    assert_eq!(state.borrow().profile_names, [MAIN_PROFILE]);
    assert_eq!(unsafe { SendMessageW(combo, CB_GETCOUNT, None, None) }.0, 1);
    assert_eq!(read_hwnd_text(combo), MAIN_PROFILE);
    assert_eq!(read_hwnd_text(control("proxyHost")), "192.0.2.1");
    assert_eq!(read_hwnd_text(control("proxyUser")), "main");
    assert_eq!(read_hwnd_text(control("healthInterval")), "25");
    assert!(unsafe { IsWindowEnabled(control("proxyUser")) }.as_bool());
    assert_eq!(state.borrow().initial["settingsVersion"], 8);
    assert!(state.borrow().saved_ok.get());

    // Escape closes the dialog, but not while the service is still answering.
    let escape = || unsafe {
        SendMessageW(dialog, WM_COMMAND, Some(WPARAM(IDCANCEL.0 as usize)), None);
        IsWindow(Some(dialog)).as_bool()
    };
    set_dialog_save_buttons_enabled(dialog, false);
    assert!(escape());
    set_dialog_save_buttons_enabled(dialog, true);
    assert!(!escape());
    unsafe {
        let _ = PeekMessageW(&mut MSG::default(), None, WM_QUIT, WM_QUIT, PM_REMOVE);
    }
}

#[test]
fn selection_updates_native_fields_during_a_reentrant_window_message() {
    let instance = HINSTANCE(unsafe { GetModuleHandleW(None).unwrap() }.0);
    register_class(instance);
    let initial = json!({"activeProfile": MAIN_PROFILE, "proxyProfiles": {
        (MAIN_PROFILE): {"proxyHost":"192.0.2.1", "proxyUser":"old", "proxyType":"http"},
        "Beta": {"proxyHost":"192.0.2.14", "proxyPort":3345, "proxyType":"tsubasa", "expectedExitIp":"192.0.2.15"},
        "VM": {"proxyHost":"198.51.100.2", "proxyUser":"guest", "proxyPort":8245, "proxyType":"http"}
    }});
    let state = dialog_state(&initial);
    let dialog = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("ProxySwitchSettingsDlg"),
            w!("Profiles test"),
            WS_POPUP,
            0,
            0,
            520,
            640,
            None,
            None,
            Some(instance),
            Some((&raw const state).cast()),
        )
        .unwrap()
    };
    create_controls(&state, dialog, instance, &|dip| dip, &initial);
    let controls = state.borrow();
    let control = |key| {
        controls
            .controls
            .iter()
            .find(|(name, _)| *name == key)
            .unwrap()
            .1
    };
    let combo = control("activeProfile");
    let index = controls
        .profile_names
        .iter()
        .position(|name| name == "VM")
        .unwrap();
    unsafe {
        SetWindowTextW(control("password"), w!("unsaved")).unwrap();
        SendMessageW(combo, CB_SETCURSEL, Some(WPARAM(index)), None);
        SendMessageW(
            dialog,
            WM_COMMAND,
            Some(WPARAM(
                ID_PROFILE as usize | ((CBN_SELCHANGE as usize) << 16),
            )),
            Some(LPARAM(combo.0 as isize)),
        );
    }
    assert_eq!(read_hwnd_text(control("proxyHost")), "198.51.100.2");
    assert_eq!(read_hwnd_text(control("proxyUser")), "guest");
    assert_eq!(read_hwnd_text(control("proxyPort")), "8245");
    assert!(read_hwnd_text(control("password")).is_empty());
    assert_eq!(*controls.loaded_profile.borrow(), "VM");
    let kind = control("proxyType");
    let change_protocol = |index| unsafe {
        SendMessageW(kind, CB_SETCURSEL, Some(WPARAM(index)), None);
        SendMessageW(
            dialog,
            WM_COMMAND,
            Some(WPARAM(ID_TYPE as usize | ((CBN_SELCHANGE as usize) << 16))),
            Some(LPARAM(kind.0 as isize)),
        );
    };
    unsafe { SetWindowTextW(control("password"), w!("not-for-tsubasa")).unwrap() };
    change_protocol(2);
    assert!(!unsafe { IsWindowEnabled(control("proxyUser")) }.as_bool());
    assert_eq!(read_hwnd_text(combo), "Tsubasa");
    assert!(read_hwnd_text(control("proxyUser")).is_empty());
    assert!(read_hwnd_text(control("password")).is_empty());
    assert!(read_hwnd_text(control("proxyHost")).is_empty());
    assert_eq!(read_hwnd_text(control("proxyPort")), "15300");
    unsafe {
        SetWindowTextW(control("password"), w!("beta-only")).unwrap();
        SetWindowTextW(control("proxyHost"), w!("203.0.113.8")).unwrap();
        SetWindowTextW(control("proxyPort"), w!("3346")).unwrap();
    }
    change_protocol(1);
    assert!(unsafe { IsWindowEnabled(control("proxyUser")) }.as_bool());
    assert!(read_hwnd_text(control("password")).is_empty());
    assert_eq!(read_hwnd_text(control("proxyHost")), "203.0.113.8");
    assert_eq!(read_hwnd_text(control("proxyPort")), "3346");

    let beta_index = controls
        .profile_names
        .iter()
        .position(|name| name == "Beta")
        .unwrap();
    unsafe { SendMessageW(combo, CB_SETCURSEL, Some(WPARAM(beta_index)), None) };
    select_profile(&state, combo);
    assert_eq!(read_hwnd_text(control("proxyHost")), "192.0.2.14");
    unsafe { SetWindowTextW(control("password"), w!("beta-only")).unwrap() };
    change_protocol(0);
    assert!(read_hwnd_text(control("password")).is_empty());
    assert!(read_hwnd_text(control("proxyHost")).is_empty());
    assert_eq!(read_hwnd_text(control("proxyPort")), "8080");
    assert!(read_hwnd_text(control("expectedExitIp")).is_empty());
    unsafe {
        DestroyWindow(dialog).unwrap();
        let _ = PeekMessageW(&mut MSG::default(), None, WM_QUIT, WM_QUIT, PM_REMOVE);
    }
}

#[test]
fn reentrant_paint_messages_do_not_panic_while_dialog_state_is_mutably_borrowed() {
    let instance = HINSTANCE(unsafe { GetModuleHandleW(None).unwrap() }.0);
    register_class(instance);
    let initial = json!({"activeProfile": MAIN_PROFILE, "proxyProfiles": {}});
    let state = dialog_state(&initial);
    let dialog = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("ProxySwitchSettingsDlg"),
            w!("Reentrant test"),
            WS_POPUP,
            0,
            0,
            520,
            640,
            None,
            None,
            Some(instance),
            Some((&raw const state).cast()),
        )
        .unwrap()
    };
    create_controls(&state, dialog, instance, &|dip| dip, &initial);
    {
        let _mutable_guard = state.borrow_mut();
        unsafe {
            SendMessageW(dialog, WM_ERASEBKGND, Some(WPARAM(0)), Some(LPARAM(0)));
            SendMessageW(dialog, WM_CTLCOLORSTATIC, Some(WPARAM(0)), Some(LPARAM(0)));
            SendMessageW(dialog, WM_CTLCOLOREDIT, Some(WPARAM(0)), Some(LPARAM(0)));
        }
    }
    unsafe {
        DestroyWindow(dialog).unwrap();
        let _ = PeekMessageW(&mut MSG::default(), None, WM_QUIT, WM_QUIT, PM_REMOVE);
    }
}
