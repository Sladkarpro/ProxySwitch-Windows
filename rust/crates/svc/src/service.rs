//! Windows Service Control Manager integration for `ProxySwitchSvc` (task 3.9).

use crate::{
    paths,
    power::{PowerSignal, SleepGuard},
    runner,
};
use std::ffi::OsString;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use windows_service::service::{
    PowerEventParam, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::{define_windows_service, service_dispatcher};

define_windows_service!(ffi_service_main, service_main);

pub fn dispatch() -> windows_service::Result<()> {
    service_dispatcher::start(paths::SERVICE_NAME, ffi_service_main)
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(err) = run_service() {
        eprintln!("ProxySwitchSvc: {err}");
    }
}

fn report_status(
    handle: &ServiceStatusHandle,
    state: ServiceState,
    exit_code: ServiceExitCode,
    wait_hint: Duration,
) {
    let controls = if state == ServiceState::Running {
        ServiceControlAccept::STOP
            | ServiceControlAccept::PRESHUTDOWN
            | ServiceControlAccept::POWER_EVENT
    } else {
        ServiceControlAccept::empty()
    };
    let _ = handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: controls,
        exit_code,
        checkpoint: 0,
        wait_hint,
        process_id: None,
    });
}

fn run_service() -> Result<(), String> {
    let (stop_tx, stop_rx) = oneshot::channel();
    let (power_tx, power_rx) = mpsc::unbounded_channel::<PowerSignal>();
    let mut stop_tx = Some(stop_tx);
    let sleep_guard = Arc::new(SleepGuard::default());
    let sleep_for_cb = Arc::clone(&sleep_guard);
    let handle_slot: Arc<OnceLock<ServiceStatusHandle>> = Arc::new(OnceLock::new());
    let handle_for_cb = Arc::clone(&handle_slot);

    let status_handle =
        service_control_handler::register(paths::SERVICE_NAME, move |control_event| {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                    if let Some(h) = handle_for_cb.get() {
                        report_status(
                            h,
                            ServiceState::StopPending,
                            ServiceExitCode::Win32(0),
                            Duration::from_secs(15),
                        );
                    }
                    if let Some(tx) = stop_tx.take() {
                        let reason = if matches!(control_event, ServiceControl::Stop) {
                            runner::StopReason::Service
                        } else {
                            runner::StopReason::WindowsShutdown
                        };
                        let _ = tx.send(reason);
                    }
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::PowerEvent(PowerEventParam::Suspend) => {
                    let _ = power_tx.send(PowerSignal::Suspend);
                    match sleep_for_cb.suspend() {
                        Ok(()) => ServiceControlHandlerResult::NoError,
                        Err(e) => ServiceControlHandlerResult::Other(e.code().0 as u32),
                    }
                }
                ServiceControl::PowerEvent(PowerEventParam::ResumeAutomatic) => {
                    let _ = power_tx.send(PowerSignal::ResumeAutomatic);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::PowerEvent(PowerEventParam::ResumeSuspend) => {
                    let _ = power_tx.send(PowerSignal::ResumeSuspend);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        })
        .map_err(|e| format!("register control handler: {e}"))?;
    let _ = handle_slot.set(status_handle);

    report_status(
        &status_handle,
        ServiceState::StartPending,
        ServiceExitCode::Win32(0),
        Duration::from_secs(10),
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;
    report_status(
        &status_handle,
        ServiceState::Running,
        ServiceExitCode::Win32(0),
        Duration::ZERO,
    );

    let result = rt.block_on(runner::run_loop(stop_rx, power_rx, sleep_guard));
    report_status(
        &status_handle,
        ServiceState::StopPending,
        ServiceExitCode::Win32(0),
        Duration::from_secs(5),
    );
    // Never hang SCM stop indefinitely on a stuck blocking task (e.g. IpRenewAddress / PowerShell).
    rt.shutdown_timeout(Duration::from_secs(2));
    let exit = if result.is_ok() {
        ServiceExitCode::Win32(0)
    } else {
        ServiceExitCode::ServiceSpecific(1)
    };
    report_status(&status_handle, ServiceState::Stopped, exit, Duration::ZERO);
    result
}
