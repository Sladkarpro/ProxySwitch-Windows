//! Stopping and starting ProxySwitchSvc through the service control manager.

use std::ffi::OsStr;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject};
use windows_service::service::{ServiceAccess, ServiceStartType, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const STOP_WAIT: Duration = Duration::from_secs(30);

/// `None`: the service is not installed.
pub fn state(name: &str) -> windows_service::Result<Option<ServiceState>> {
    match open(name, ServiceAccess::QUERY_STATUS)? {
        Some(service) => Ok(Some(service.query_status()?.current_state)),
        None => Ok(None),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfflineOwner {
    Absent,
    DisabledAndStopped,
}

/// Confirm the service cannot run, including after a reboot, before recovery without state.json.
pub fn offline_owner(name: &str) -> windows_service::Result<Option<OfflineOwner>> {
    let Some(service) = open(
        name,
        ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
    )?
    else {
        return Ok(Some(OfflineOwner::Absent));
    };
    let disabled = service.query_config()?.start_type == ServiceStartType::Disabled;
    let stopped = service.query_status()?.current_state == ServiceState::Stopped;
    Ok((disabled && stopped).then_some(OfflineOwner::DisabledAndStopped))
}

/// Stops the service and waits up to 30 s. Returns whether it was running.
pub fn stop(name: &str) -> windows_service::Result<bool> {
    let Some(service) = open(name, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)? else {
        return Ok(false);
    };
    let status = service.query_status()?;
    if status.current_state == ServiceState::Stopped {
        return Ok(false);
    }
    let pid = status.process_id.filter(|pid| *pid != 0).ok_or_else(|| {
        windows_service::Error::Winapi(io::Error::other(
            "SCM не подтвердил PID службы ProxySwitchSvc",
        ))
    })?;
    let process = match owner_process(pid) {
        Ok(process) => process,
        Err(err)
            if err.raw_os_error() == Some(87)
                && service.query_status()?.current_state == ServiceState::Stopped =>
        {
            return Ok(true);
        }
        Err(err) => return Err(windows_service::Error::Winapi(err)),
    };
    if status.current_state != ServiceState::StopPending
        && let Err(err) = service.stop()
        && service.query_status()?.current_state != ServiceState::Stopped
    {
        return Err(err);
    }
    let deadline = Instant::now() + STOP_WAIT;
    wait_for_owner_exit(&process, deadline.saturating_duration_since(Instant::now()))
        .map_err(windows_service::Error::Winapi)?;
    while service.query_status()?.current_state != ServiceState::Stopped {
        if Instant::now() >= deadline {
            return Err(windows_service::Error::Winapi(
                std::io::ErrorKind::TimedOut.into(),
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(true)
}

fn owner_process(pid: u32) -> io::Result<OwnedHandle> {
    // SAFETY: read-only synchronization access to the PID returned by SCM.
    let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }.map_err(io::Error::from)?;
    // SAFETY: the fresh handle is owned exactly once.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw.0) })
}

fn wait_for_owner_exit(process: &OwnedHandle, remaining: Duration) -> io::Result<()> {
    let timeout = remaining.as_millis().min(u128::from(u32::MAX - 1)) as u32;
    // SAFETY: the process handle stays open for the entire wait.
    match unsafe { WaitForSingleObject(HANDLE(process.as_raw_handle()), timeout) } {
        WAIT_OBJECT_0 => Ok(()),
        WAIT_TIMEOUT => Err(io::ErrorKind::TimedOut.into()),
        _ => Err(io::Error::last_os_error()),
    }
}

pub fn start(name: &str) -> windows_service::Result<()> {
    match open(name, ServiceAccess::START)? {
        Some(service) => service.start::<&OsStr>(&[]),
        None => Err(windows_service::Error::Winapi(
            io::ErrorKind::NotFound.into(),
        )),
    }
}

fn open(
    name: &str,
    access: ServiceAccess,
) -> windows_service::Result<Option<windows_service::service::Service>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    match manager.open_service(name, access) {
        Ok(service) => Ok(Some(service)),
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_state_of_services() {
        assert_eq!(state("ProxySwitchSvc-not-installed").unwrap(), None);
        assert_eq!(state("Dhcp").unwrap(), Some(ServiceState::Running));
    }

    #[test]
    fn waiting_for_the_process_distinguishes_reported_stop_from_exit() {
        use std::os::windows::process::CommandExt;
        let mut child = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 30",
            ])
            .creation_flags(windows::Win32::System::Threading::CREATE_NO_WINDOW.0)
            .spawn()
            .unwrap();
        let process = owner_process(child.id()).unwrap();
        let alive = wait_for_owner_exit(&process, Duration::ZERO);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(alive.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(wait_for_owner_exit(&process, Duration::from_secs(1)).is_ok());
    }
}
