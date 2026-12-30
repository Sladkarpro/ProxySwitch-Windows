//! Fast Startup can suspend a service. Seal direct access before returning to Windows.

use crate::wfp;
use std::sync::Mutex;
use tokio_util::sync::CancellationToken;
use windows::Win32::Foundation::{CloseHandle, ERROR_NO_SUCH_LOGON_SESSION, HANDLE, LUID};
use windows::Win32::Security::Authentication::Identity::{
    LsaFreeReturnBuffer, LsaGetLogonSessionData, LsaNtStatusToWinError,
};
use windows::Win32::Security::{GetTokenInformation, TOKEN_STATISTICS, TokenStatistics};
use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows::core::Result;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PowerSignal {
    Suspend,
    ResumeAutomatic,
    ResumeSuspend,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WakeDecision {
    AlreadyAwake,
    DeferUntilConsole,
    FromSealedSleep { restore_manual_off: bool },
}

#[derive(Default)]
pub(crate) struct SleepGuard(Mutex<Phase>);

#[derive(Default)]
enum Phase {
    #[default]
    Awake,
    Sleeping {
        paused_logon: Option<LUID>,
    },
}

impl Phase {
    fn wake(
        &mut self,
        console: Option<LUID>,
        logon_ended: impl FnOnce(LUID) -> bool,
    ) -> WakeDecision {
        match *self {
            Self::Awake => WakeDecision::AlreadyAwake,
            Self::Sleeping { paused_logon } => {
                if console.is_none() && paused_logon.is_some_and(|id| !logon_ended(id)) {
                    return WakeDecision::DeferUntilConsole;
                }
                *self = Self::Awake;
                WakeDecision::FromSealedSleep {
                    restore_manual_off: paused_logon.is_some() && paused_logon == console,
                }
            }
        }
    }
}

impl SleepGuard {
    pub(crate) fn suspend(&self) -> Result<()> {
        self.suspend_with(
            || wfp::policy_state().is_ok_and(|policy| policy.paused),
            console_logon,
            wfp::seal_for_power_transition,
        )
    }

    fn suspend_with(
        &self,
        is_policy_paused: impl FnOnce() -> bool,
        active_console_logon: impl FnOnce() -> Option<LUID>,
        seal_for_transition: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let is_currently_awake = matches!(
            *self
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            Phase::Awake
        );
        let paused_logon = if is_currently_awake && is_policy_paused() {
            active_console_logon()
        } else {
            None
        };
        {
            let mut phase = self
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if matches!(*phase, Phase::Awake) {
                *phase = Phase::Sleeping { paused_logon };
            }
        }
        seal_for_transition()
    }

    pub(crate) fn resume(&self, cancel: &CancellationToken) -> WakeDecision {
        let mut phase = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if matches!(*phase, Phase::Awake) {
            return WakeDecision::AlreadyAwake;
        }
        let decision = phase.wake(console_logon(), logon_has_ended);
        if matches!(decision, WakeDecision::FromSealedSleep { .. }) {
            cancel.cancel();
        }
        decision
    }

    pub(crate) fn pause(&self, cancel: &CancellationToken) -> Result<bool> {
        self.pause_with(cancel, wfp::pause_until_boot, || Ok(true))
    }

    fn pause_with(
        &self,
        cancel: &CancellationToken,
        install_pause: impl FnOnce() -> Result<()>,
        confirm_paused: impl FnOnce() -> Result<bool>,
    ) -> Result<bool> {
        {
            let phase = self
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !matches!(*phase, Phase::Awake) || cancel.is_cancelled() {
                return Ok(false);
            }
            install_pause()?;
        }
        let is_paused = confirm_paused()?;
        let phase = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(is_paused && matches!(*phase, Phase::Awake) && !cancel.is_cancelled())
    }
}

fn logon_has_ended(id: LUID) -> bool {
    let mut session = std::ptr::null_mut();
    let status = unsafe { LsaGetLogonSessionData(&id, &mut session) };
    if status.is_ok() && !session.is_null() {
        let _ = unsafe { LsaFreeReturnBuffer(session.cast()) };
    }
    unsafe { LsaNtStatusToWinError(status) == ERROR_NO_SUCH_LOGON_SESSION.0 }
}

/// The authentication LUID identifies one interactive logon; a console session number can be reused.
fn console_logon() -> Option<LUID> {
    // SAFETY: Windows supplies the active physical console session, or u32::MAX during a transition.
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == u32::MAX {
        return None;
    }
    let mut token = HANDLE::default();
    // SAFETY: this LocalSystem service obtains an owned handle and closes it below.
    unsafe { WTSQueryUserToken(session, &mut token) }.ok()?;
    let mut stats = TOKEN_STATISTICS::default();
    let mut used = 0;
    // SAFETY: stats is a properly sized and aligned buffer for TokenStatistics.
    let result = unsafe {
        GetTokenInformation(
            token,
            TokenStatistics,
            Some((&raw mut stats).cast()),
            size_of::<TOKEN_STATISTICS>() as u32,
            &mut used,
        )
    };
    unsafe {
        let _ = CloseHandle(token);
    }
    result.ok().map(|_| stats.AuthenticationId)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_same_interactive_logon_can_reopen_a_manual_pause_after_sleep() {
        let a = Some(LUID {
            LowPart: 100,
            HighPart: 0,
        });
        let b = Some(LUID {
            LowPart: 101,
            HighPart: 0,
        });
        for (before, after, restore) in [
            (a, a, true),
            (a, b, false),
            (None, a, false),
            (None, None, false),
        ] {
            let mut state = Phase::Sleeping {
                paused_logon: before,
            };
            assert_eq!(
                state.wake(after, |_| false),
                WakeDecision::FromSealedSleep {
                    restore_manual_off: restore
                }
            );
            assert_eq!(state.wake(after, |_| false), WakeDecision::AlreadyAwake);
        }
    }

    #[test]
    fn delayed_console_keeps_the_saved_logon_until_it_can_be_confirmed() {
        let logon = Some(LUID {
            LowPart: 200,
            HighPart: 0,
        });
        let mut state = Phase::Sleeping {
            paused_logon: logon,
        };
        for _ in 0..3 {
            assert_eq!(state.wake(None, |_| false), WakeDecision::DeferUntilConsole);
        }
        assert_eq!(
            state.wake(logon, |_| false),
            WakeDecision::FromSealedSleep {
                restore_manual_off: true
            }
        );
        assert_eq!(state.wake(logon, |_| false), WakeDecision::AlreadyAwake);

        let mut fast_startup_state = Phase::Sleeping {
            paused_logon: logon,
        };
        assert_eq!(
            fast_startup_state.wake(None, |saved| Some(saved) == logon),
            WakeDecision::FromSealedSleep {
                restore_manual_off: false
            }
        );
    }

    #[test]
    fn lsa_recognizes_an_id_that_was_never_used_for_a_logon() {
        let mut unused = LUID::default();
        unsafe { windows::Win32::Security::AllocateLocallyUniqueId(&mut unused) }.unwrap();
        assert!(logon_has_ended(unused));
    }

    #[test]
    fn suspend_and_pause_release_phase_mutex_around_safe_wfp_calls() {
        let guard = SleepGuard::default();
        let cancel = CancellationToken::new();
        let logon = Some(LUID {
            LowPart: 300,
            HighPart: 0,
        });

        let paused = guard
            .pause_with(
                &cancel,
                || {
                    assert!(guard.0.try_lock().is_err());
                    Ok(())
                },
                || {
                    assert!(guard.0.try_lock().is_ok());
                    Ok(true)
                },
            )
            .unwrap();
        assert!(paused);

        guard
            .suspend_with(
                || {
                    assert!(guard.0.try_lock().is_ok());
                    true
                },
                || logon,
                || {
                    assert!(guard.0.try_lock().is_ok());
                    assert!(matches!(
                        *guard.0.lock().unwrap(),
                        Phase::Sleeping { paused_logon } if paused_logon == logon
                    ));
                    Ok(())
                },
            )
            .unwrap();

        let paused_while_sleeping = guard
            .pause_with(
                &cancel,
                || panic!("must not pause while sleeping"),
                || Ok(true),
            )
            .unwrap();
        assert!(!paused_while_sleeping);
    }
}
