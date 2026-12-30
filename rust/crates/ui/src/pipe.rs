//! Synchronous named-pipe client for `\\.\pipe\ProxySwitchCtl` with service PID verification
//! (tasks 3.10, 4.3, 4.5).

use proxyswitch_core::ipc::{
    Command, Outcome, PIPE_NAME, Reply, Request, ServerFrame, Snapshot, VERSION, decode_server,
    encode, read_frame, write_frame,
};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_PIPE_BUSY, HANDLE, WAIT_FAILED, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
use windows::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, ReadFile, WriteFile};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
};
use windows::Win32::System::Threading::{
    CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};
use windows::core::PCWSTR;

pub const SERVICE_NAME: &str = "ProxySwitchSvc";

pub(crate) struct ManualResetEvent(OwnedHandle);

impl ManualResetEvent {
    pub(crate) fn new() -> io::Result<Self> {
        let event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }?;
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(event.0) }))
    }

    pub(crate) fn raw_event(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }

    pub(crate) fn signal(&self) {
        let _ = unsafe { SetEvent(self.raw_event()) };
    }

    pub(crate) fn reset(&self) {
        let _ = unsafe { ResetEvent(self.raw_event()) };
    }

    pub(crate) fn wait(&self, timeout_ms: u32) -> bool {
        unsafe { WaitForSingleObject(self.raw_event(), timeout_ms) == WAIT_OBJECT_0 }
    }
}

struct PipeStream {
    file: File,
    completed: ManualResetEvent,
    interrupt: Option<Arc<ManualResetEvent>>,
    deadline: Option<Instant>,
}

impl PipeStream {
    fn transfer(
        &self,
        start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> windows::core::Result<()>,
    ) -> io::Result<usize> {
        let handle = HANDLE(self.file.as_raw_handle());
        let completed = self.completed.raw_event();
        let mut operation = OVERLAPPED {
            hEvent: completed,
            ..Default::default()
        };
        let timeout = self.deadline.map_or(INFINITE, |deadline| {
            deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u32
        });
        if self.interrupt.as_ref().is_some_and(|event| event.wait(0)) {
            return Err(io::Error::other("Чтение канала отменено."));
        }
        if timeout == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.completed.reset();
        let mut transferred = 0;
        if let Err(error) = start(handle, &raw mut operation) {
            if error.code() != ERROR_IO_PENDING.to_hresult() {
                return Err(error.into());
            }
            let handles = [
                completed,
                self.interrupt.as_ref().map_or(completed, |e| e.raw_event()),
            ];
            let count = if self.interrupt.is_some() { 2 } else { 1 };
            let result = unsafe { WaitForMultipleObjects(&handles[..count], false, timeout) };
            if result != WAIT_OBJECT_0 {
                let error = if result == WAIT_TIMEOUT {
                    io::ErrorKind::TimedOut.into()
                } else if result == WAIT_FAILED {
                    io::Error::last_os_error()
                } else {
                    io::Error::other("Чтение канала отменено.")
                };
                unsafe {
                    let _ = CancelIoEx(handle, Some(&operation));
                    let _ = GetOverlappedResult(handle, &operation, &mut transferred, true);
                }
                return Err(error);
            }
        }
        unsafe { GetOverlappedResult(handle, &operation, &mut transferred, false) }?;
        Ok(transferred as usize)
    }
}

impl Read for PipeStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.transfer(|handle, operation| unsafe {
            ReadFile(handle, Some(buffer), None, Some(operation))
        })
    }
}

impl Write for PipeStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.transfer(|handle, operation| unsafe {
            WriteFile(handle, Some(buffer), None, Some(operation))
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum PipeError {
    Transport(String),
    Service(String),
}

impl PipeError {
    pub fn into_message(self) -> String {
        match self {
            Self::Transport(msg) | Self::Service(msg) => msg,
        }
    }
}

pub struct PipeClient {
    stream: PipeStream,
    events: VecDeque<Snapshot>,
}

impl PipeClient {
    pub fn connect_default() -> Result<Self, String> {
        Self::connect(PIPE_NAME)
    }

    pub fn connect_command_only() -> Result<Self, String> {
        Self::open_verified(PIPE_NAME, None, true, |client| {
            client.verify_service_pid(SERVICE_NAME).map(|_| ())
        })
    }

    pub fn connect(pipe_name: &str) -> Result<Self, String> {
        Self::open(pipe_name, None)
    }

    pub(crate) fn open(
        pipe_name: &str,
        interrupt: Option<Arc<ManualResetEvent>>,
    ) -> Result<Self, String> {
        Self::open_verified(pipe_name, interrupt, false, |client| {
            client.verify_service_pid(SERVICE_NAME).map(|_| ())
        })
    }

    fn open_verified(
        pipe_name: &str,
        interrupt: Option<Arc<ManualResetEvent>>,
        no_events: bool,
        verify_server: impl FnOnce(&Self) -> Result<(), String>,
    ) -> Result<Self, String> {
        let file = open_pipe(pipe_name, interrupt.is_none())?;
        let mut client = Self {
            stream: PipeStream {
                file,
                completed: ManualResetEvent::new().map_err(|error| error.to_string())?,
                interrupt,
                deadline: None,
            },
            events: VecDeque::new(),
        };
        verify_server(&client)?;
        match client.request(Command::Hello {
            v: VERSION,
            no_events,
        })? {
            Reply::Hello { v } if v == VERSION => Ok(client),
            Reply::Hello { v } => Err(format!(
                "Версии ProxySwitch не совпадают (служба {v}, клиент {VERSION})."
            )),
            _ => Err("Неожиданный ответ службы на Hello.".into()),
        }
    }

    pub fn request(&mut self, cmd: Command) -> Result<Reply, String> {
        self.request_with_id(random_request_id(), cmd, true)
            .map_err(PipeError::into_message)
    }

    pub fn send_command_with_id(&mut self, id: u64, cmd: Command) -> Result<Reply, PipeError> {
        self.request_with_id(id, cmd, false)
    }

    fn request_with_id(
        &mut self,
        id: u64,
        cmd: Command,
        retain_events: bool,
    ) -> Result<Reply, PipeError> {
        self.stream.deadline = Some(Instant::now() + Duration::from_secs(15));
        let mut payload = encode(&Request {
            v: VERSION,
            id,
            cmd,
        });
        let write_result = write_frame(&mut self.stream, &payload)
            .map_err(|e| PipeError::Transport(e.to_string()));
        proxyswitch_core::secret::zeroize_vec(&mut payload);
        write_result?;
        loop {
            let body =
                read_frame(&mut self.stream).map_err(|e| PipeError::Transport(e.to_string()))?;
            match decode_server(&body).map_err(PipeError::Transport)? {
                ServerFrame::Event(ev) => {
                    if retain_events {
                        self.events.push_back(ev.snapshot);
                    }
                }
                ServerFrame::Response(resp) if resp.id == id => match resp.outcome {
                    Outcome::Ok(reply) => return Ok(reply),
                    Outcome::Err(err) => return Err(PipeError::Service(err.message)),
                },
                ServerFrame::Response(_) => {}
            }
        }
    }

    pub fn next_event(&mut self) -> Result<Snapshot, String> {
        self.stream.deadline = None;
        if let Some(ev) = self.events.pop_front() {
            return Ok(ev);
        }
        loop {
            let body = read_frame(&mut self.stream).map_err(|e| e.to_string())?;
            if let ServerFrame::Event(ev) = decode_server(&body)? {
                return Ok(ev.snapshot);
            }
        }
    }

    pub fn watch_snapshots(&mut self, mut publish: impl FnMut(Snapshot)) -> Result<(), String> {
        let Reply::Snapshot { snapshot } = self.request(Command::GetSnapshot)? else {
            return Err("Неожиданный ответ на GetSnapshot.".into());
        };
        let mut last_seq = snapshot.seq;
        publish(*snapshot);
        loop {
            let event = self.next_event()?;
            if event.seq > last_seq {
                last_seq = event.seq;
                publish(event);
            }
        }
    }

    fn server_pid(&self) -> Result<u32, String> {
        let mut pipe_pid = 0u32;
        unsafe {
            GetNamedPipeServerProcessId(HANDLE(self.stream.file.as_raw_handle()), &mut pipe_pid)
        }
        .map_err(|e| format!("Не удалось определить PID сервера канала: {e}"))?;
        Ok(pipe_pid)
    }

    pub fn verify_service_pid(&self, service_name: &str) -> Result<u32, String> {
        let pipe_pid = self.server_pid()?;
        let svc_pid = query_service_pid(service_name)?;
        if pipe_pid == 0 || pipe_pid != svc_pid {
            return Err(format!(
                "Процесс канала (PID {pipe_pid}) не совпадает со службой {service_name} (PID {svc_pid})."
            ));
        }
        Ok(pipe_pid)
    }
}

/// Read + write pipe access without `FILE_CREATE_PIPE_INSTANCE` (0x0004), matching the server's
/// owner SDDL `0x12019b` (plan reference "Протокол").
const PIPE_CLIENT_ACCESS: u32 = 0x0012_019b;

fn open_pipe(pipe_name: &str, retry_busy: bool) -> Result<File, String> {
    let path = Path::new(pipe_name);
    let wait_schedule_ms = [150u32, 350, 750];
    for attempt in 0..=wait_schedule_ms.len() {
        match OpenOptions::new()
            .access_mode(PIPE_CLIENT_ACCESS)
            .custom_flags(FILE_FLAG_OVERLAPPED.0)
            .open(path)
        {
            Ok(file) => return Ok(file),
            Err(err)
                if retry_busy
                    && attempt < wait_schedule_ms.len()
                    && (err.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32)
                        || err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND.0 as i32)) =>
            {
                let wide: Vec<u16> = pipe_name.encode_utf16().chain([0]).collect();
                let waited =
                    unsafe { WaitNamedPipeW(PCWSTR(wide.as_ptr()), wait_schedule_ms[attempt]) }
                        .as_bool();
                if !waited && err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND.0 as i32) {
                    std::thread::sleep(std::time::Duration::from_millis(u64::from(
                        wait_schedule_ms[attempt],
                    )));
                }
            }
            Err(err) => return Err(format!("Служба ProxySwitch не отвечает: {err}")),
        }
    }
    Err("Служба ProxySwitch занята.".into())
}

struct ScmGuard(SC_HANDLE);

impl Drop for ScmGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: handle opened by OpenSCManagerW or OpenServiceW.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

pub fn query_service_pid(service_name: &str) -> Result<u32, String> {
    // SAFETY: local SCM connect-only handle, closed on drop.
    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|e| format!("Не удалось открыть диспетчер служб: {e}"))?;
    let scm = ScmGuard(scm);
    let name_w: Vec<u16> = service_name.encode_utf16().chain([0]).collect();
    // SAFETY: `scm.0` is valid and `name_w` is NUL-terminated.
    let svc = unsafe { OpenServiceW(scm.0, PCWSTR(name_w.as_ptr()), SERVICE_QUERY_STATUS) }
        .map_err(|e| format!("Не удалось открыть службу {service_name}: {e}"))?;
    let svc = ScmGuard(svc);
    let mut info = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    // SAFETY: `info` is the buffer for `SC_STATUS_PROCESS_INFO`.
    unsafe {
        let bytes = std::slice::from_raw_parts_mut(
            (&raw mut info).cast::<u8>(),
            size_of::<SERVICE_STATUS_PROCESS>(),
        );
        QueryServiceStatusEx(svc.0, SC_STATUS_PROCESS_INFO, Some(bytes), &mut needed)
    }
    .map_err(|e| format!("Не удалось прочитать статус службы {service_name}: {e}"))?;
    Ok(info.dwProcessId)
}

/// Generates a random non-zero 64-bit request ID so separate `PipeClient` instances (UI,
/// dialogs, `proxyswitch-ctl`, reconnections) never collide in the service's reply cache.
pub(crate) fn random_request_id() -> u64 {
    static FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 8];
    // SAFETY: `bytes` is an 8-byte writable buffer and the system preferred RNG requires no handle.
    let status = unsafe { BCryptGenRandom(None, &mut bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    let candidate = if status.0 == 0 {
        u64::from_le_bytes(bytes)
    } else {
        let nanos = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let seq = FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = u64::from(std::process::id());
        nanos ^ pid.rotate_left(21) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
    };
    if candidate == 0 { 1 } else { candidate }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxyswitch_core::ipc::{Event, Response, SettingsSummary};
    use proxyswitch_core::supervisor::Supervisor;
    use std::sync::mpsc;
    use windows::Win32::Foundation::{ERROR_NO_DATA, ERROR_PIPE_CONNECTED};
    use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, PIPE_TYPE_BYTE};

    #[test]
    fn subscription_ignores_stale_frames_accepts_a_restart_and_interrupts_an_idle_pipe() {
        let name = format!(r"\\.\pipe\proxyswitch-ui-test-{}", random_request_id());
        let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
        let wake = Arc::new(ManualResetEvent::new().unwrap());
        for initial_seq in [9, 1] {
            wake.reset();
            let handle = unsafe {
                CreateNamedPipeW(
                    PCWSTR(wide.as_ptr()),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE,
                    1,
                    8192,
                    8192,
                    0,
                    None,
                )
            };
            assert!(!handle.is_invalid(), "{}", io::Error::last_os_error());
            let mut server = unsafe { File::from_raw_handle(handle.0) };
            std::thread::scope(|scope| {
                let (finish_tx, finish_rx) = mpsc::channel();
                scope.spawn(move || {
                    if let Err(error) =
                        unsafe { ConnectNamedPipe(HANDLE(server.as_raw_handle()), None) }
                    {
                        assert_eq!(error.code(), ERROR_PIPE_CONNECTED.to_hresult());
                    }
                    let request = |server: &mut File| {
                        serde_json::from_slice::<Request>(&read_frame(server).unwrap()).unwrap()
                    };
                    let hello = request(&mut server);
                    write_frame(
                        &mut server,
                        &encode(&Response::ok(hello.id, Reply::Hello { v: VERSION })),
                    )
                    .unwrap();
                    let get_snapshot = request(&mut server);
                    let mut snapshot = Supervisor::new(
                        SettingsSummary {
                            configured: true,
                            password_stored: false,
                            password_migration_pending: false,
                            version: 1,
                            health_interval: 15,
                            proxy: None,
                            bypass_domains: Vec::new(),
                            tsubasa: false,
                            tsubasa_configured: false,
                            normal_configured: true,
                            proxy_profiles: Default::default(),
                        },
                        30,
                    )
                    .snapshot();
                    snapshot.seq = initial_seq - 1;
                    write_frame(&mut server, &encode(&Event::new(snapshot.clone()))).unwrap();
                    snapshot.seq = initial_seq;
                    let reply = Reply::Snapshot {
                        snapshot: Box::new(snapshot.clone()),
                    };
                    write_frame(&mut server, &encode(&Response::ok(get_snapshot.id, reply)))
                        .unwrap();
                    write_frame(&mut server, &encode(&Event::new(snapshot.clone()))).unwrap();
                    snapshot.seq += 1;
                    write_frame(&mut server, &encode(&Event::new(snapshot))).unwrap();
                    let _ = finish_rx.recv_timeout(Duration::from_secs(5));
                });
                let (snapshot_tx, snapshot_rx) = mpsc::channel();
                let (done_tx, done_rx) = mpsc::channel();
                let mut client =
                    PipeClient::open_verified(&name, Some(Arc::clone(&wake)), false, |peer| {
                        assert_eq!(peer.server_pid()?, std::process::id());
                        Ok(())
                    })
                    .unwrap();
                scope.spawn(move || {
                    let result =
                        client.watch_snapshots(|snapshot| snapshot_tx.send(snapshot.seq).unwrap());
                    done_tx.send(result).unwrap();
                });
                let timeout = Duration::from_secs(2);
                assert_eq!(snapshot_rx.recv_timeout(timeout).unwrap(), initial_seq);
                assert_eq!(snapshot_rx.recv_timeout(timeout).unwrap(), initial_seq + 1);
                wake.signal();
                assert!(done_rx.recv_timeout(timeout).unwrap().is_err());
                assert!(snapshot_rx.try_recv().is_err());
                finish_tx.send(()).unwrap();
            });
        }
    }

    #[test]
    fn random_request_ids_are_nonzero_and_distinct() {
        let a = random_request_id();
        let b = random_request_id();
        let c = random_request_id();
        assert!(a != 0 && b != 0 && c != 0);
        assert!(a != b && b != c && a != c);
    }

    #[test]
    fn connect_rejects_unverified_pipe_server_before_sending_hello() {
        let pipe_name = format!(r"\\.\pipe\proxyswitch-ui-pid-test-{}", random_request_id());
        let wide_name: Vec<u16> = pipe_name.encode_utf16().chain([0]).collect();
        let raw_pipe = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide_name.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE,
                1,
                8192,
                8192,
                0,
                None,
            )
        };
        assert!(!raw_pipe.is_invalid(), "{}", io::Error::last_os_error());
        let mut server = unsafe { File::from_raw_handle(raw_pipe.0) };
        std::thread::scope(|scope| {
            let server_thread = scope.spawn(move || {
                if let Err(error) =
                    unsafe { ConnectNamedPipe(HANDLE(server.as_raw_handle()), None) }
                {
                    assert!(
                        error.code() == ERROR_PIPE_CONNECTED.to_hresult()
                            || error.code() == ERROR_NO_DATA.to_hresult(),
                        "unexpected ConnectNamedPipe error: {:?}",
                        error.code()
                    );
                }
                read_frame(&mut server)
            });
            let connect_result = PipeClient::connect(&pipe_name);
            assert!(connect_result.is_err());
            let read_result = server_thread.join().unwrap();
            assert!(read_result.is_err());
        });
    }

    #[test]
    fn command_only_requests_discard_interleaved_broadcast_events() {
        let pipe_name = format!(r"\\.\pipe\proxyswitch-ui-cmd-only-{}", random_request_id());
        let wide_name: Vec<u16> = pipe_name.encode_utf16().chain([0]).collect();
        let raw_pipe = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide_name.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE,
                1,
                8192,
                8192,
                0,
                None,
            )
        };
        assert!(!raw_pipe.is_invalid(), "{}", io::Error::last_os_error());
        let mut server = unsafe { File::from_raw_handle(raw_pipe.0) };
        std::thread::scope(|scope| {
            scope.spawn(move || {
                if let Err(error) =
                    unsafe { ConnectNamedPipe(HANDLE(server.as_raw_handle()), None) }
                {
                    assert_eq!(error.code(), ERROR_PIPE_CONNECTED.to_hresult());
                }
                let hello: Request =
                    serde_json::from_slice(&read_frame(&mut server).unwrap()).unwrap();
                write_frame(
                    &mut server,
                    &encode(&Response::ok(hello.id, Reply::Hello { v: VERSION })),
                )
                .unwrap();
                let command_req: Request =
                    serde_json::from_slice(&read_frame(&mut server).unwrap()).unwrap();
                let snapshot = Supervisor::new(
                    SettingsSummary {
                        configured: true,
                        password_stored: false,
                        password_migration_pending: false,
                        version: 1,
                        health_interval: 15,
                        proxy: None,
                        bypass_domains: Vec::new(),
                        tsubasa: false,
                        tsubasa_configured: false,
                        normal_configured: true,
                        proxy_profiles: Default::default(),
                    },
                    30,
                )
                .snapshot();
                for seq in 1..=5 {
                    let mut event_snapshot = snapshot.clone();
                    event_snapshot.seq = seq;
                    write_frame(&mut server, &encode(&Event::new(event_snapshot))).unwrap();
                }
                write_frame(
                    &mut server,
                    &encode(&Response::ok(command_req.id, Reply::Done)),
                )
                .unwrap();
            });

            let mut client = PipeClient::open_verified(&pipe_name, None, true, |_| Ok(())).unwrap();
            let reply = client
                .send_command_with_id(42, Command::Disconnect)
                .unwrap();
            assert_eq!(reply, Reply::Done);
            assert!(client.events.is_empty());
        });
    }

    #[test]
    fn distinguishes_service_errors_from_transport_errors() {
        let pipe_name = format!(r"\\.\pipe\proxyswitch-ui-svc-err-{}", random_request_id());
        let wide_name: Vec<u16> = pipe_name.encode_utf16().chain([0]).collect();
        let raw_pipe = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide_name.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE,
                1,
                8192,
                8192,
                0,
                None,
            )
        };
        assert!(!raw_pipe.is_invalid(), "{}", io::Error::last_os_error());
        let mut server = unsafe { File::from_raw_handle(raw_pipe.0) };
        std::thread::scope(|scope| {
            scope.spawn(move || {
                if let Err(error) =
                    unsafe { ConnectNamedPipe(HANDLE(server.as_raw_handle()), None) }
                {
                    assert_eq!(error.code(), ERROR_PIPE_CONNECTED.to_hresult());
                }
                let hello: Request =
                    serde_json::from_slice(&read_frame(&mut server).unwrap()).unwrap();
                write_frame(
                    &mut server,
                    &encode(&Response::ok(hello.id, Reply::Hello { v: VERSION })),
                )
                .unwrap();
                let command_req: Request =
                    serde_json::from_slice(&read_frame(&mut server).unwrap()).unwrap();
                write_frame(
                    &mut server,
                    &encode(&Response::err(
                        command_req.id,
                        "invalid_request",
                        "Сначала отключите туннель.",
                    )),
                )
                .unwrap();
            });

            let mut client = PipeClient::open_verified(&pipe_name, None, true, |_| Ok(())).unwrap();
            assert_eq!(
                client.send_command_with_id(77, Command::Reconnect),
                Err(PipeError::Service("Сначала отключите туннель.".into()))
            );
            assert!(matches!(
                client.send_command_with_id(78, Command::Disconnect),
                Err(PipeError::Transport(_))
            ));
        });
    }
}
