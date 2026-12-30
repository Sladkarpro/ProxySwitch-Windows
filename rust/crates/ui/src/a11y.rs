//! MSAA Dynamic Annotation (`IAccPropServices`) for owner-drawn controls and ProtocolSwitch
//! (task 4.2).

use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Accessibility::{
    CAccPropServices, IAccPropServices, NotifyWinEvent, PROPID_ACC_NAME, PROPID_ACC_ROLE,
    PROPID_ACC_STATE, ROLE_SYSTEM_CHECKBUTTON,
};
use windows::Win32::UI::Controls::STATE_SYSTEM_UNAVAILABLE;
use windows::Win32::UI::WindowsAndMessaging::{
    EVENT_OBJECT_STATECHANGE, OBJID_CLIENT, STATE_SYSTEM_CHECKED, STATE_SYSTEM_MIXED,
    SetWindowTextW,
};
use windows::core::{BSTR, PCWSTR};

pub struct A11y {
    svc: Option<IAccPropServices>,
}

impl A11y {
    pub fn new() -> Self {
        // SAFETY: COM is initialized on the UI thread before `A11y::new`.
        let svc = unsafe { CoCreateInstance(&CAccPropServices, None, CLSCTX_INPROC_SERVER) }.ok();
        Self { svc }
    }

    pub fn set_name(&self, hwnd: HWND, name: &str) {
        let name = BSTR::from(name);
        unsafe {
            let _ = SetWindowTextW(hwnd, PCWSTR(name.as_ptr()));
        }
        let Some(svc) = &self.svc else { return };
        let val = VARIANT::from(name);
        // SAFETY: `hwnd` is a valid child control and `PROPID_ACC_NAME` takes a BSTR variant.
        unsafe {
            let _ = svc.SetHwndProp(hwnd, OBJID_CLIENT.0 as u32, 0, PROPID_ACC_NAME, &val);
        }
    }

    pub fn set_protocol_switch(&self, hwnd: HWND, checked: Option<bool>, enabled: bool) {
        if let Some(svc) = &self.svc {
            let role = VARIANT::from(ROLE_SYSTEM_CHECKBUTTON as i32);
            let mut state_bits = match checked {
                Some(true) => STATE_SYSTEM_CHECKED as i32,
                Some(false) => 0i32,
                None => STATE_SYSTEM_MIXED as i32,
            };
            if !enabled {
                state_bits |= STATE_SYSTEM_UNAVAILABLE.0 as i32;
            }
            let state = VARIANT::from(state_bits);
            // SAFETY: `hwnd` is a valid child control; `ROLE` and `STATE` take VT_I4 variants.
            unsafe {
                let _ = svc.SetHwndProp(hwnd, OBJID_CLIENT.0 as u32, 0, PROPID_ACC_ROLE, &role);
                let _ = svc.SetHwndProp(hwnd, OBJID_CLIENT.0 as u32, 0, PROPID_ACC_STATE, &state);
            }
        }
        // SAFETY: notifies screen readers of state change on `hwnd`.
        unsafe { NotifyWinEvent(EVENT_OBJECT_STATECHANGE, hwnd, OBJID_CLIENT.0, 0) };
    }
}

impl Default for A11y {
    fn default() -> Self {
        Self::new()
    }
}
