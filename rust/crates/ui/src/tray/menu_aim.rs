use std::cell::Cell;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::ClientToScreen;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Input::{
    GetCurrentInputMessageSource, IMDT_PEN, IMDT_TOUCH, INPUT_MESSAGE_SOURCE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, GetMenuItemCount, GetMenuItemRect, GetMenuState, GetSubMenu, HMENU, KillTimer,
    MF_BYPOSITION, MF_HILITE, MSG, MSGF_MENU, PostMessageW, SetTimer, SetWindowsHookExW,
    TrackPopupMenuEx, UnhookWindowsHookEx, WH_MSGFILTER, WM_KEYFIRST, WM_KEYLAST, WM_MOUSEFIRST,
    WM_MOUSELAST, WM_MOUSEMOVE, WM_TIMER,
};

#[derive(Clone, Copy)]
struct Travel {
    root: HMENU,
    index: u32,
    child: HMENU,
    anchor: Option<POINT>,
    last_x: i32,
    held: Option<MSG>,
    timer: usize,
}

thread_local! { static TRAVEL: Cell<Option<Travel>> = const { Cell::new(None) }; }

fn towards(anchor: POINT, p: POINT, last_x: i32, bounds: RECT) -> bool {
    let edge = if anchor.x <= bounds.left {
        bounds.left
    } else {
        bounds.right
    };
    let distance = i64::from(edge) - i64::from(anchor.x);
    let progress = i64::from(p.x) - i64::from(anchor.x);
    if progress * distance.signum() <= 0
        || progress.abs() > distance.abs()
        || (i64::from(p.x) - i64::from(last_x)) * distance.signum() < -1
    {
        return false;
    }
    let y = f64::from(anchor.y)
        + (f64::from(p.y) - f64::from(anchor.y)) * distance as f64 / progress as f64;
    y >= f64::from(bounds.top) - 3.0 && y <= f64::from(bounds.bottom) + 3.0
}

impl Travel {
    fn clear_timer(&mut self) {
        if self.timer != 0 {
            unsafe {
                let _ = KillTimer(None, self.timer);
            }
            self.timer = 0;
        }
        self.held = None;
    }

    fn filter(&mut self, msg: MSG) -> bool {
        if self.timer != 0
            && msg.message == WM_TIMER
            && msg.hwnd.is_invalid()
            && msg.wParam.0 == self.timer
        {
            let held = self.held;
            self.clear_timer();
            self.anchor = None;
            if let Some(m) = held {
                // Let USER32 select the row under a stationary mouse.
                unsafe {
                    let _ = PostMessageW(Some(m.hwnd), WM_MOUSEMOVE, m.wParam, m.lParam);
                }
            }
            return true;
        }
        if msg.message != WM_MOUSEMOVE {
            if (WM_MOUSEFIRST..=WM_MOUSELAST).contains(&msg.message)
                || (WM_KEYFIRST..=WM_KEYLAST).contains(&msg.message)
            {
                self.clear_timer();
                self.anchor = None;
            }
            return false;
        }

        let mut source = INPUT_MESSAGE_SOURCE::default();
        let mut p = POINT {
            x: msg.lParam.0 as i16 as i32,
            y: (msg.lParam.0 >> 16) as i16 as i32,
        };
        let mut row = RECT::default();
        unsafe {
            if (GetCurrentInputMessageSource(&mut source).is_ok()
                && matches!(source.deviceType, IMDT_TOUCH | IMDT_PEN))
                || !ClientToScreen(msg.hwnd, &mut p).as_bool()
                || GetMenuItemRect(None, self.root, self.index, &mut row).is_err()
            {
                self.clear_timer();
                self.anchor = None;
                return false;
            }
            if p.x >= row.left && p.x < row.right && p.y >= row.top && p.y < row.bottom {
                self.clear_timer();
                self.anchor = Some(p);
                self.last_x = p.x;
                return false;
            }
            if let Some(anchor) = self.anchor {
                let mut first = RECT::default();
                let mut last = RECT::default();
                let count = GetMenuItemCount(Some(self.child));
                if count > 0
                    && p.x >= row.left
                    && p.x < row.right
                    && GetMenuState(self.root, self.index, MF_BYPOSITION) & MF_HILITE.0 != 0
                    && GetMenuItemRect(None, self.child, 0, &mut first).is_ok()
                    && GetMenuItemRect(None, self.child, (count - 1) as u32, &mut last).is_ok()
                    && towards(
                        anchor,
                        p,
                        self.last_x,
                        RECT {
                            bottom: last.bottom,
                            ..first
                        },
                    )
                {
                    let timer = SetTimer(None, self.timer, 300, None);
                    if timer != 0 {
                        self.timer = timer;
                        self.held = Some(msg);
                        self.last_x = p.x;
                        return true;
                    }
                }
            }
        }
        self.clear_timer();
        self.anchor = None;
        false
    }
}

unsafe extern "system" fn menu_filter(code: i32, w: WPARAM, l: LPARAM) -> LRESULT {
    // MSGF_MENU supplies a valid MSG for our own thread's native menu loop.
    if code == MSGF_MENU as i32
        && let Some(mut travel) = TRAVEL.take()
    {
        let held = travel.filter(unsafe { *(l.0 as *const MSG) });
        TRAVEL.set(Some(travel));
        if held {
            return LRESULT(1);
        }
    }
    unsafe { CallNextHookEx(None, code, w, l) }
}

pub(super) fn track_popup(root: HMENU, flags: u32, point: POINT, owner: HWND) -> i32 {
    let show = || unsafe { TrackPopupMenuEx(root, flags, point.x, point.y, owner, None).0 };
    // Profiles is the tray's only cascading branch. Flat menus use USER32 directly.
    let branch = (0..unsafe { GetMenuItemCount(Some(root)) }).find_map(|i| {
        let child = unsafe { GetSubMenu(root, i) };
        (!child.is_invalid()).then_some((i as u32, child))
    });
    let Some((index, child)) = branch else {
        return show();
    };
    let Ok(hook) =
        (unsafe { SetWindowsHookExW(WH_MSGFILTER, Some(menu_filter), None, GetCurrentThreadId()) })
    else {
        return show();
    };
    TRAVEL.set(Some(Travel {
        root,
        index,
        child,
        anchor: None,
        last_x: 0,
        held: None,
        timer: 0,
    }));
    let result = show();
    unsafe {
        let _ = UnhookWindowsHookEx(hook);
    }
    if let Some(mut travel) = TRAVEL.take() {
        travel.clear_timer();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirrored_diagonals_hold_but_vertical_movement_and_reversal_release() {
        let panel = RECT {
            left: 100,
            right: 190,
            top: 40,
            bottom: 110,
        };
        let p = |x, y| POINT { x, y };
        assert!(towards(p(10, 50), p(65, 75), 60, panel));
        assert!(towards(p(280, 50), p(225, 75), 230, panel));
        assert!(!towards(p(10, 50), p(10, 80), 10, panel));
        assert!(!towards(p(10, 50), p(65, 75), 72, panel));
        assert!(!towards(p(10, 50), p(65, 120), 60, panel));
    }
}
