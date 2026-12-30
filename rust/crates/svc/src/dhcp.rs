//! Bounded DHCP lease renewal (`Repair-MissingUplinkLease`, task 3.4).

use crate::{netwatch, wfp};
use proxyswitch_core::journal::Event;
use proxyswitch_core::supervisor::Lease;
use proxyswitch_core::uplink;
use std::collections::HashSet;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToIndex, GetInterfaceInfo, IP_ADAPTER_INDEX_MAP, IP_INTERFACE_INFO,
    IpRenewAddress,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

pub const RENEW_TIMEOUT: Duration = Duration::from_secs(12);

/// Tracks per-LUID in-flight `IpRenewAddress` calls so at most one unconfirmed operation runs per
/// adapter at any time.
#[derive(Clone, Default)]
pub struct DhcpTracker {
    in_flight: Arc<Mutex<HashSet<u64>>>,
}

struct InFlightGuard {
    set: Arc<Mutex<HashSet<u64>>>,
    luid: u64,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.set.lock() {
            guard.remove(&self.luid);
        }
    }
}

impl DhcpTracker {
    fn try_claim(&self, luid: u64) -> Option<InFlightGuard> {
        let mut guard = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.insert(luid) {
            return None;
        }
        Some(InFlightGuard {
            set: Arc::clone(&self.in_flight),
            luid,
        })
    }
}

pub async fn renew_lease<S, SFut>(
    tracker: &DhcpTracker,
    luid: u64,
    record: impl FnMut(Event),
    stop_engine: S,
    cancel: &CancellationToken,
) -> Lease
where
    S: FnOnce() -> SFut,
    SFut: Future<Output = Result<(), String>>,
{
    let worker_cancel = cancel.clone();
    run_renew_with(
        tracker,
        luid,
        RENEW_TIMEOUT,
        || async {
            tokio::task::spawn_blocking(|| {
                let Ok(snap) = netwatch::snapshot_network() else {
                    return false;
                };
                if uplink::select(&snap.adapters, &snap.routes, &snap.addresses).is_ok() {
                    return false;
                }
                wfp::base_present().unwrap_or(false)
            })
            .await
            .unwrap_or(false)
        },
        stop_engine,
        record,
        move |guard| async move {
            tokio::task::spawn_blocking(move || {
                let _guard = guard;
                !worker_cancel.is_cancelled() && ip_renew_by_luid(luid)
            })
            .await
            .unwrap_or(false)
        },
        cancel,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_renew_with<CheckFn, CheckFut, S, SFut, F, Fut>(
    tracker: &DhcpTracker,
    luid: u64,
    timeout: Duration,
    still_needs_renew: CheckFn,
    stop_engine: S,
    mut record: impl FnMut(Event),
    renew_fn: F,
    cancel: &CancellationToken,
) -> Lease
where
    CheckFn: FnOnce() -> CheckFut,
    CheckFut: Future<Output = bool>,
    S: FnOnce() -> SFut,
    SFut: Future<Output = Result<(), String>>,
    F: FnOnce(InFlightGuard) -> Fut,
    Fut: Future<Output = bool> + Send + 'static,
{
    if cancel.is_cancelled() || !still_needs_renew().await || cancel.is_cancelled() {
        return Lease::Skipped;
    }
    let Some(guard) = tracker.try_claim(luid) else {
        return Lease::Unconfirmed;
    };
    let stopped = stop_engine().await;
    if cancel.is_cancelled() {
        return Lease::Skipped;
    }
    if stopped.is_err() {
        record(Event::DhcpRenewUnconfirmed);
        return Lease::Unconfirmed;
    }
    record(Event::DhcpRenewStart);
    let mut handle = tokio::spawn(renew_fn(guard));
    let outcome = tokio::select! {
        biased;
        _ = cancel.cancelled() => None,
        _ = tokio::time::sleep(timeout) => None,
        res = &mut handle => res.ok(),
    };
    match outcome {
        Some(true) => {
            record(Event::DhcpRenewReturned);
            Lease::Returned
        }
        _ => {
            record(Event::DhcpRenewUnconfirmed);
            Lease::Unconfirmed
        }
    }
}

fn ip_renew_by_luid(luid: u64) -> bool {
    let Some(adapter) = adapter_index_map(luid) else {
        return false;
    };
    // SAFETY: `adapter` is a valid `IP_ADAPTER_INDEX_MAP` obtained from `GetInterfaceInfo`.
    let err = unsafe { IpRenewAddress(&adapter) };
    err == NO_ERROR.0
}

fn adapter_index_map(luid: u64) -> Option<IP_ADAPTER_INDEX_MAP> {
    let mut index = 0u32;
    let net_luid = NET_LUID_LH { Value: luid };
    // SAFETY: `net_luid` is by value and `index` is a valid out-parameter.
    let err = unsafe { ConvertInterfaceLuidToIndex(&net_luid, &mut index) };
    if err.0 != 0 {
        return None;
    }
    let mut size = 0u32;
    // SAFETY: probing required buffer size with `None`.
    let err = unsafe { GetInterfaceInfo(None, &mut size) };
    if err != ERROR_INSUFFICIENT_BUFFER.0 || size < size_of::<IP_INTERFACE_INFO>() as u32 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let info_ptr = buf.as_mut_ptr().cast::<IP_INTERFACE_INFO>();
    // SAFETY: `buf` has `size` writable bytes for `IP_INTERFACE_INFO`.
    let err = unsafe { GetInterfaceInfo(Some(info_ptr), &mut size) };
    if err != NO_ERROR.0 {
        return None;
    }
    // SAFETY: `NumAdapters` elements follow `Adapter[0]` inside `buf`.
    let adapters = unsafe {
        let info = &*info_ptr;
        std::slice::from_raw_parts(info.Adapter.as_ptr(), info.NumAdapters as usize)
    };
    adapters.iter().copied().find(|a| a.Index == index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn skipped_does_not_stop_engine_or_journal() {
        let tracker = DhcpTracker::default();
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped_bg = Arc::clone(&stopped);
        let mut events = Vec::new();
        let res = run_renew_with(
            &tracker,
            10,
            Duration::from_millis(100),
            || async { false },
            move || async move {
                stopped_bg.store(true, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            },
            |e| events.push(e),
            |_guard| async { true },
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(res, Lease::Skipped);
        assert!(!stopped.load(std::sync::atomic::Ordering::Relaxed));
        assert!(events.is_empty());
    }

    #[tokio::test]
    async fn timeout_returns_unconfirmed_and_keeps_claim_until_renew_completes() {
        let tracker = DhcpTracker::default();
        let mut events = Vec::new();
        let release = Arc::new(tokio::sync::Notify::new());
        let release_bg = Arc::clone(&release);
        let res = run_renew_with(
            &tracker,
            11,
            Duration::from_millis(20),
            || async { true },
            || async { Ok(()) },
            |e| events.push(e),
            move |guard| async move {
                let _guard = guard;
                release_bg.notified().await;
                true
            },
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(res, Lease::Unconfirmed);
        assert_eq!(events, [Event::DhcpRenewStart, Event::DhcpRenewUnconfirmed]);
        // Claim remains held while the slow IpRenewAddress worker is still blocked.
        assert!(tracker.try_claim(11).is_none());
        release.notify_one();
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        // Once the slow worker returns, the claim is released.
        assert!(tracker.try_claim(11).is_some());
    }

    #[tokio::test]
    async fn duplicate_in_flight_is_refused() {
        let tracker = DhcpTracker::default();
        let _held = tracker.try_claim(12).unwrap();
        let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let called_bg = Arc::clone(&called);
        let res = run_renew_with(
            &tracker,
            12,
            Duration::from_millis(50),
            || async { true },
            move || async move {
                called_bg.store(true, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            },
            |_| {},
            |_guard| async { true },
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(res, Lease::Unconfirmed);
        assert!(!called.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[tokio::test]
    async fn cancel_aborts_wait_cleanly() {
        let tracker = DhcpTracker::default();
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let (release, finish) = tokio::sync::oneshot::channel::<()>();
        let res = run_renew_with(
            &tracker,
            13,
            Duration::from_secs(5),
            || async { true },
            || async { Ok(()) },
            |_| {},
            move |guard| async move {
                let _guard = guard;
                cancel_bg.cancel();
                let _ = finish.await;
                true
            },
            &cancel,
        )
        .await;
        assert_eq!(res, Lease::Unconfirmed);
        assert!(tracker.try_claim(13).is_none());
        release.send(()).unwrap();
    }

    #[tokio::test]
    async fn cancellation_while_the_engine_stops_never_starts_a_new_dhcp_request() {
        let tracker = DhcpTracker::default();
        let cancel = CancellationToken::new();
        let mut events = Vec::new();
        let res = run_renew_with(
            &tracker,
            14,
            RENEW_TIMEOUT,
            || async { true },
            || async {
                cancel.cancel();
                Ok(())
            },
            |event| events.push(event),
            |_| -> std::future::Ready<bool> {
                panic!("a superseded operation started a DHCP request")
            },
            &cancel,
        )
        .await;
        assert_eq!(res, Lease::Skipped);
        assert!(events.is_empty());
        assert!(tracker.try_claim(14).is_some());
    }
}
