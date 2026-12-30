//! Local named-pipe server `\\.\pipe\ProxySwitchCtl` (task 3.7).

use proxyswitch_core::ipc::{
    CODE_FORBIDDEN, Caller, Command, Event, MAX_FRAME, Response, Snapshot, decode_request, encode,
};
use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::{Semaphore, broadcast, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, EqualSid, GetTokenInformation, IsWellKnownSid,
    PSECURITY_DESCRIPTOR, PSID, RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
use windows::core::{BOOL, PCWSTR, PWSTR};

#[derive(Debug)]
pub struct ServiceRequest {
    pub caller: Caller,
    pub id: u64,
    pub cmd: Command,
    pub reply: oneshot::Sender<Response>,
}

const IPC_RETRY_INITIAL_BACKOFF: std::time::Duration = std::time::Duration::from_millis(50);
const IPC_RETRY_MAX_BACKOFF: std::time::Duration = std::time::Duration::from_secs(2);
const MAX_CONCURRENT_IPC_CLIENTS: usize = 32;
const IPC_FRAME_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

fn compute_next_ipc_retry_backoff(current_backoff: std::time::Duration) -> std::time::Duration {
    current_backoff.saturating_mul(2).min(IPC_RETRY_MAX_BACKOFF)
}

async fn create_next_pipe_listener<Listener, CreateError, CreateFn, ReportFn>(
    shutdown: &CancellationToken,
    mut create_listener: CreateFn,
    mut report_error: ReportFn,
) -> Option<Listener>
where
    CreateFn: FnMut() -> Result<Listener, CreateError>,
    ReportFn: FnMut(&CreateError, std::time::Duration),
{
    let mut retry_backoff = IPC_RETRY_INITIAL_BACKOFF;
    loop {
        if shutdown.is_cancelled() {
            return None;
        }
        match create_listener() {
            Ok(next_listener) => return Some(next_listener),
            Err(create_error) => {
                report_error(&create_error, retry_backoff);
                tokio::select! {
                    _ = shutdown.cancelled() => return None,
                    _ = tokio::time::sleep(retry_backoff) => {}
                }
                retry_backoff = compute_next_ipc_retry_backoff(retry_backoff);
            }
        }
    }
}

pub fn spawn_ipc_server(
    pipe_name: String,
    owner_sid: String,
    cmd_tx: mpsc::Sender<ServiceRequest>,
    broadcast_tx: broadcast::Sender<Arc<[u8]>>,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;{owner_sid})");
    spawn_ipc_server_with_limits(
        pipe_name,
        owner_sid,
        sddl,
        cmd_tx,
        broadcast_tx,
        shutdown,
        MAX_CONCURRENT_IPC_CLIENTS,
        IPC_FRAME_READ_TIMEOUT,
    )
}

#[allow(clippy::too_many_arguments)]
fn spawn_ipc_server_with_limits(
    pipe_name: String,
    owner_sid: String,
    sddl: String,
    cmd_tx: mpsc::Sender<ServiceRequest>,
    broadcast_tx: broadcast::Sender<Arc<[u8]>>,
    shutdown: CancellationToken,
    max_clients: usize,
    read_timeout: std::time::Duration,
) -> io::Result<()> {
    let compiled_sd = Arc::new(PipeSd::parse(&sddl)?);
    let owner_matcher = Arc::new(OwnerSidMatcher::new(owner_sid));
    let client_semaphore = Arc::new(Semaphore::new(max_clients));
    let first_permit = Arc::clone(&client_semaphore)
        .try_acquire_owned()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "max_clients must be nonzero"))?;
    let first = create_instance(&pipe_name, &compiled_sd, true, max_clients)?;
    tokio::spawn(async move {
        let mut listener = first;
        let mut listener_permit = first_permit;
        let mut accept_backoff = IPC_RETRY_INITIAL_BACKOFF;
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                connect_result = listener.connect() => {
                    if let Err(accept_error) = connect_result {
                        eprintln!(
                            "ProxySwitchSvc: IPC accept error on {pipe_name}: {accept_error}; retrying in {}ms",
                            accept_backoff.as_millis()
                        );
                        tokio::select! {
                            _ = shutdown.cancelled() => break,
                            _ = tokio::time::sleep(accept_backoff) => {}
                        }
                        accept_backoff = compute_next_ipc_retry_backoff(accept_backoff);
                        continue;
                    }
                    accept_backoff = IPC_RETRY_INITIAL_BACKOFF;
                    let accepted_pipe = listener;
                    let active_permit = listener_permit;
                    let owner = Arc::clone(&owner_matcher);
                    let tx = cmd_tx.clone();
                    let bcast = broadcast_tx.clone();
                    let cancel = shutdown.clone();
                    tokio::spawn(async move {
                        handle_client(accepted_pipe, &owner, tx, bcast, cancel, read_timeout).await;
                        drop(active_permit);
                    });
                    let next_permit = tokio::select! {
                        _ = shutdown.cancelled() => break,
                        acquired = Arc::clone(&client_semaphore).acquire_owned() => match acquired {
                            Ok(permit) => permit,
                            Err(_) => break,
                        }
                    };
                    let Some(next_listener) = create_next_pipe_listener(
                        &shutdown,
                        || create_instance(&pipe_name, &compiled_sd, false, max_clients),
                        |create_error, retry_backoff| {
                            eprintln!(
                                "ProxySwitchSvc: IPC pipe creation failed on {pipe_name}: {create_error}; retrying in {}ms",
                                retry_backoff.as_millis()
                            );
                        },
                    )
                    .await
                    else {
                        break;
                    };
                    listener = next_listener;
                    listener_permit = next_permit;
                }
            }
        }
    });
    Ok(())
}

struct PipeSd(PSECURITY_DESCRIPTOR);

unsafe impl Send for PipeSd {}
unsafe impl Sync for PipeSd {}

impl PipeSd {
    fn parse(sddl: &str) -> io::Result<Self> {
        let sddl_w: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut sd = Self(PSECURITY_DESCRIPTOR::default());
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut sd.0,
                None,
            )
        }
        .map_err(io::Error::from)?;
        Ok(sd)
    }
}

impl Drop for PipeSd {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
        }
    }
}

struct OwnedSid(PSID);

unsafe impl Send for OwnedSid {}
unsafe impl Sync for OwnedSid {}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
        }
    }
}

struct OwnerSidMatcher {
    text: String,
    binary: Option<OwnedSid>,
}

impl OwnerSidMatcher {
    fn new(text: String) -> Self {
        let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
        let mut raw_sid = PSID::default();
        let binary = unsafe { ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut raw_sid) }
            .ok()
            .map(|()| OwnedSid(raw_sid));
        Self { text, binary }
    }

    fn matches(&self, candidate: PSID) -> bool {
        if let Some(expected) = &self.binary {
            return unsafe { EqualSid(candidate, expected.0) }.is_ok();
        }
        sid_string(candidate).is_some_and(|s| s.eq_ignore_ascii_case(&self.text))
    }
}

fn create_instance(
    pipe_name: &str,
    sd: &PipeSd,
    first: bool,
    max_instances: usize,
) -> io::Result<NamedPipeServer> {
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0.0,
        bInheritHandle: BOOL(0),
    };
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first)
        .reject_remote_clients(true)
        .max_instances(max_instances);
    unsafe { opts.create_with_security_attributes_raw(pipe_name, (&raw mut sa).cast::<c_void>()) }
}

async fn read_pipe_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    continuation_timeout: std::time::Duration,
) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    let first_read = reader.read(&mut header).await?;
    if first_read == 0 {
        return Ok(None);
    }
    let mut filled = first_read;
    let read_remainder = async {
        while filled < 4 {
            let bytes_read = reader.read(&mut header[filled..]).await?;
            if bytes_read == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated"));
            }
            filled += bytes_read;
        }
        let len = u32::from_le_bytes(header) as usize;
        if len > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("frame {len} > {MAX_FRAME}"),
            ));
        }
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).await?;
        Ok(Some(body))
    };
    tokio::time::timeout(continuation_timeout, read_remainder)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "frame read timed out"))?
}

async fn write_pipe_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, body: &[u8]) -> io::Result<()> {
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame too big"));
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(body);
    write_preframed(writer, &frame).await
}

async fn write_preframed<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    framed: &[u8],
) -> io::Result<()> {
    writer.write_all(framed).await?;
    writer.flush().await
}

async fn handle_client(
    pipe: NamedPipeServer,
    owner: &OwnerSidMatcher,
    cmd_tx: mpsc::Sender<ServiceRequest>,
    broadcast_tx: broadcast::Sender<Arc<[u8]>>,
    cancel: CancellationToken,
    read_timeout: std::time::Duration,
) {
    handle_client_with_identifier(
        pipe,
        cmd_tx,
        broadcast_tx,
        cancel,
        read_timeout,
        |connected_pipe| identify_caller(HANDLE(connected_pipe.as_raw_handle()), owner),
    )
    .await;
}

async fn handle_client_with_identifier(
    mut pipe: NamedPipeServer,
    cmd_tx: mpsc::Sender<ServiceRequest>,
    broadcast_tx: broadcast::Sender<Arc<[u8]>>,
    cancel: CancellationToken,
    read_timeout: std::time::Duration,
    resolve_caller: impl FnOnce(&NamedPipeServer) -> Caller,
) {
    let mut first = tokio::select! {
        _ = cancel.cancelled() => return,
        read_result = tokio::time::timeout(
            read_timeout,
            read_pipe_frame(&mut pipe, read_timeout),
        ) => match read_result {
            Ok(Ok(Some(body))) => body,
            _ => return,
        }
    };
    let caller = resolve_caller(&pipe);
    let first_decoded = decode_request(&first);
    proxyswitch_core::secret::zeroize_vec(&mut first);
    if caller == Caller::Other {
        let request_id = match first_decoded {
            Ok(request) => request.id,
            Err(error_response) => error_response.id,
        };
        let forbidden_response = Response::err(
            request_id,
            CODE_FORBIDDEN,
            "Команда доступна только владельцу.",
        );
        let encoded_response = encode(&forbidden_response);
        let _ = tokio::time::timeout(read_timeout, write_pipe_frame(&mut pipe, &encoded_response))
            .await;
        return;
    }
    let wants_broadcasts = !matches!(
        &first_decoded,
        Ok(request) if matches!(request.cmd, Command::Hello { no_events: true, .. })
    );
    let mut broadcast_rx = wants_broadcasts.then(|| broadcast_tx.subscribe());
    let (mut reader, mut writer) = tokio::io::split(pipe);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);

    let write_cancel = cancel.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            match broadcast_rx.as_mut() {
                Some(rx) => {
                    tokio::select! {
                        _ = write_cancel.cancelled() => break,
                        direct = out_rx.recv() => match direct {
                            Some(body) => {
                                if write_pipe_frame(&mut writer, &body).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        },
                        event = rx.recv() => match event {
                            Ok(framed) => {
                                if write_preframed(&mut writer, &framed).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
                None => {
                    tokio::select! {
                        _ = write_cancel.cancelled() => break,
                        direct = out_rx.recv() => match direct {
                            Some(body) => {
                                if write_pipe_frame(&mut writer, &body).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        },
                    }
                }
            }
        }
    });

    let first_ok = dispatch_decoded(first_decoded, caller, &cmd_tx, &out_tx).await;
    if first_ok {
        loop {
            let mut body = tokio::select! {
                _ = cancel.cancelled() => break,
                res = read_pipe_frame(&mut reader, read_timeout) => match res {
                    Ok(Some(body)) => body,
                    _ => break,
                }
            };
            let decoded = decode_request(&body);
            proxyswitch_core::secret::zeroize_vec(&mut body);
            if !dispatch_decoded(decoded, caller, &cmd_tx, &out_tx).await {
                break;
            }
        }
    }
    drop(out_tx);
    let _ = writer_task.await;
}

async fn dispatch_decoded(
    decoded: Result<proxyswitch_core::ipc::Request, Response>,
    caller: Caller,
    cmd_tx: &mpsc::Sender<ServiceRequest>,
    out_tx: &mpsc::Sender<Vec<u8>>,
) -> bool {
    let response = match decoded {
        Err(err_resp) => err_resp,
        Ok(req) => {
            if !req.cmd.permitted(caller) {
                Response::err(req.id, CODE_FORBIDDEN, "Команда доступна только владельцу.")
            } else {
                let (reply_tx, reply_rx) = oneshot::channel();
                if cmd_tx
                    .send(ServiceRequest {
                        caller,
                        id: req.id,
                        cmd: req.cmd,
                        reply: reply_tx,
                    })
                    .await
                    .is_err()
                {
                    return false;
                }
                match reply_rx.await {
                    Ok(resp) => resp,
                    Err(_) => return false,
                }
            }
        }
    };
    out_tx.send(encode(&response)).await.is_ok()
}

pub fn encode_snapshot_event(snapshot: Snapshot) -> Arc<[u8]> {
    let body = encode(&Event::new(snapshot));
    let mut framed = Vec::with_capacity(4 + body.len());
    framed.extend_from_slice(&(body.len() as u32).to_le_bytes());
    framed.extend_from_slice(&body);
    Arc::from(framed)
}

fn identify_caller(pipe: HANDLE, owner: &OwnerSidMatcher) -> Caller {
    struct RevertGuard;
    impl Drop for RevertGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RevertToSelf();
            }
        }
    }

    if unsafe { ImpersonateNamedPipeClient(pipe) }.is_err() {
        return Caller::Other;
    }
    let guard = RevertGuard;
    let mut raw_token = HANDLE::default();
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut raw_token) };
    drop(guard);
    if opened.is_err() {
        return Caller::Other;
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw_token.0) };
    let token_h = HANDLE(token.as_raw_handle());

    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token_h, TokenUser, None, 0, &mut needed) };
    if needed == 0 {
        return Caller::Other;
    }
    let mut buf = vec![0u8; needed as usize];
    if unsafe {
        GetTokenInformation(
            token_h,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
    }
    .is_err()
    {
        return Caller::Other;
    }
    let user_sid = unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };

    if owner.matches(user_sid) {
        return Caller::Owner;
    }
    if is_system_or_admin(user_sid, token_h) {
        return Caller::Admin;
    }
    Caller::Other
}

fn sid_string(sid: PSID) -> Option<String> {
    let mut ptr = PWSTR::null();
    unsafe { ConvertSidToStringSidW(sid, &mut ptr) }.ok()?;
    let text = unsafe { ptr.to_string() }.ok();
    unsafe { LocalFree(Some(HLOCAL(ptr.0.cast()))) };
    text
}

static ADMIN_SID_BYTES: OnceLock<Option<Vec<u8>>> = OnceLock::new();

fn is_system_or_admin(user_sid: PSID, token: HANDLE) -> bool {
    if unsafe { IsWellKnownSid(user_sid, WinLocalSystemSid) }.as_bool() {
        return true;
    }
    let Some(admin_bytes) = ADMIN_SID_BYTES
        .get_or_init(|| {
            let mut admin_sid_buf = vec![0u8; 64];
            let mut cb = admin_sid_buf.len() as u32;
            let admin_psid = PSID(admin_sid_buf.as_mut_ptr().cast());
            unsafe {
                CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(admin_psid), &mut cb)
            }
            .ok()?;
            admin_sid_buf.truncate(cb as usize);
            Some(admin_sid_buf)
        })
        .as_ref()
    else {
        return false;
    };
    let admin_psid = PSID(admin_bytes.as_ptr().cast_mut().cast());
    let mut is_member = BOOL(0);
    unsafe { CheckTokenMembership(Some(token), admin_psid, &mut is_member) }.is_ok()
        && is_member.as_bool()
}

/// Returns the current process user's SID string (helper for tests).
#[cfg(test)]
pub(crate) fn current_user_sid() -> String {
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut raw = HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) }.unwrap();
    let token = unsafe { OwnedHandle::from_raw_handle(raw.0) };
    let token_h = HANDLE(token.as_raw_handle());
    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token_h, TokenUser, None, 0, &mut needed) };
    let mut buf = vec![0u8; needed as usize];
    unsafe {
        GetTokenInformation(
            token_h,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
    }
    .unwrap();
    let user_sid = unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    sid_string(user_sid).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxyswitch_core::ipc::{
        CODE_INCOMPATIBLE_VERSION, Desired, Outcome, Protection, Reply, Request, ServerFrame,
        SettingsSummary, Tunnel, VERSION, decode_server, read_frame, write_frame,
    };
    use std::collections::VecDeque;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;

    const PIPE_CLIENT_ACCESS: u32 = 0x0012_019b;

    fn sample_snapshot(seq: u64) -> Snapshot {
        Snapshot {
            seq,
            desired: Desired::Off,
            routing_mode: proxyswitch_core::ipc::ConnectMode::Normal,
            protection: Protection::Absent,
            tunnel: Tunnel::Down,
            uplink: None,
            session: None,
            engine: None,
            busy: None,
            settings: SettingsSummary {
                tsubasa: false,
                tsubasa_configured: false,
                normal_configured: true,
                proxy_profiles: Default::default(),
                configured: false,
                password_stored: false,
                password_migration_pending: false,
                version: 1,
                health_interval: 15,
                proxy: None,
                bypass_domains: Vec::new(),
            },
            last_error: None,
            connected_since: None,
            exit_ip: None,
        }
    }

    #[tokio::test]
    async fn exchanges_frames_enforces_permissions_and_broadcasts_snapshots() {
        let sid = current_user_sid();
        let pipe = format!(
            r"\\.\pipe\ProxySwitchCtl-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<ServiceRequest>(16);
        let (bcast_tx, _) = broadcast::channel::<Arc<[u8]>>(16);
        let cancel = CancellationToken::new();
        spawn_ipc_server(
            pipe.clone(),
            sid.clone(),
            cmd_tx,
            bcast_tx.clone(),
            cancel.clone(),
        )
        .unwrap();

        let srv = tokio::spawn(async move {
            let mut seen: VecDeque<(u64, Response)> = VecDeque::new();
            while let Some(req) = cmd_rx.recv().await {
                assert_eq!(req.caller, Caller::Owner);
                if let Some((_, cached)) = seen.iter().find(|(id, _)| *id == req.id) {
                    let _ = req.reply.send(cached.clone());
                    continue;
                }
                let resp = match req.cmd {
                    Command::Hello { .. } => Response::ok(req.id, Reply::Hello { v: VERSION }),
                    Command::GetSnapshot => Response::ok(
                        req.id,
                        Reply::Snapshot {
                            snapshot: Box::new(sample_snapshot(1)),
                        },
                    ),
                    _ => Response::ok(req.id, Reply::Done),
                };
                if seen.len() == 64 {
                    seen.pop_front();
                }
                seen.push_back((req.id, resp.clone()));
                let _ = req.reply.send(resp);
            }
        });

        let pipe_for_bad = format!("{pipe}-oversized");
        let (bad_tx, _bad_rx) = mpsc::channel::<ServiceRequest>(4);
        let (bad_bcast, _) = broadcast::channel::<Arc<[u8]>>(4);
        spawn_ipc_server(pipe_for_bad.clone(), sid, bad_tx, bad_bcast, cancel.clone()).unwrap();

        let pipe_for_client = pipe.clone();
        let bcast_for_client = bcast_tx.clone();
        tokio::task::spawn_blocking(move || {
            let mut client = OpenOptions::new()
                .access_mode(PIPE_CLIENT_ACCESS)
                .open(&pipe_for_client)
                .unwrap();
            let hello = encode(&Request {
                v: VERSION,
                id: 1,
                cmd: Command::Hello {
                    v: VERSION,
                    no_events: false,
                },
            });
            write_frame(&mut client, &hello).unwrap();
            let raw = read_frame(&mut client).unwrap();
            assert!(matches!(
                decode_server(&raw).unwrap(),
                ServerFrame::Response(Response {
                    id: 1,
                    outcome: Outcome::Ok(Reply::Hello { v: 1 }),
                    ..
                })
            ));

            // Incompatible version returns clear error without closing pipe.
            write_frame(
                &mut client,
                br#"{"v":99,"id":2,"cmd":{"type":"getSnapshot"}}"#,
            )
            .unwrap();
            let raw = read_frame(&mut client).unwrap();
            match decode_server(&raw).unwrap() {
                ServerFrame::Response(Response {
                    id: 2,
                    outcome: Outcome::Err(err),
                    ..
                }) => assert_eq!(err.code, CODE_INCOMPATIBLE_VERSION),
                other => panic!("{other:?}"),
            }

            // Broadcast snapshot reaches client.
            bcast_for_client
                .send(encode_snapshot_event(sample_snapshot(2)))
                .unwrap();
            let raw = read_frame(&mut client).unwrap();
            assert!(matches!(
                decode_server(&raw).unwrap(),
                ServerFrame::Event(ev) if ev.seq == 2
            ));

            // Oversized frame closes cleanly without allocating `MAX_FRAME + 1`.
            let mut bad_client = OpenOptions::new()
                .access_mode(PIPE_CLIENT_ACCESS)
                .open(&pipe_for_bad)
                .unwrap();
            let too_big = ((MAX_FRAME + 1) as u32).to_le_bytes();
            bad_client.write_all(&too_big).unwrap();
            assert!(read_frame(&mut bad_client).is_err());
        })
        .await
        .unwrap();

        cancel.cancel();
        let _ = srv.await;
    }

    #[tokio::test]
    async fn retries_transient_pipe_creation_errors_with_bounded_backoff() {
        let shutdown = CancellationToken::new();
        let mut attempts = 0usize;
        let mut recorded_backoffs = Vec::new();

        let listener = create_next_pipe_listener(
            &shutdown,
            || {
                attempts += 1;
                if attempts < 4 {
                    Err(io::Error::other(format!("transient failure {attempts}")))
                } else {
                    Ok(attempts)
                }
            },
            |_error, backoff| recorded_backoffs.push(backoff),
        )
        .await;

        assert_eq!(listener, Some(4));
        assert_eq!(
            recorded_backoffs,
            vec![
                std::time::Duration::from_millis(50),
                std::time::Duration::from_millis(100),
                std::time::Duration::from_millis(200),
            ]
        );
        assert_eq!(
            compute_next_ipc_retry_backoff(std::time::Duration::from_millis(1600)),
            IPC_RETRY_MAX_BACKOFF
        );
        assert_eq!(
            compute_next_ipc_retry_backoff(IPC_RETRY_MAX_BACKOFF),
            IPC_RETRY_MAX_BACKOFF
        );
    }

    #[tokio::test]
    async fn stops_retrying_pipe_creation_when_shutdown_is_cancelled() {
        let shutdown = CancellationToken::new();
        let cancel_trigger = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            cancel_trigger.cancel();
        });

        let mut error_count = 0usize;
        let listener: Option<()> = create_next_pipe_listener(
            &shutdown,
            || Err(io::Error::other("pipe busy")),
            |_error, _backoff| error_count += 1,
        )
        .await;

        assert_eq!(listener, None);
        assert!(error_count >= 1);
    }

    #[tokio::test]
    async fn caller_other_receives_forbidden_and_closes_without_broadcasts() {
        let sid = current_user_sid();
        let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;{sid})");
        let pipe_name = format!(
            r"\\.\pipe\ProxySwitchCtl-other-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let pipe_sd = PipeSd::parse(&sddl).unwrap();
        let server_pipe = create_instance(&pipe_name, &pipe_sd, true, 1).unwrap();
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<ServiceRequest>(4);
        let (bcast_tx, _) = broadcast::channel::<Arc<[u8]>>(4);
        let cancel = CancellationToken::new();

        let server_task = tokio::spawn({
            let bcast_tx = bcast_tx.clone();
            let cancel = cancel.clone();
            async move {
                server_pipe.connect().await.unwrap();
                handle_client_with_identifier(
                    server_pipe,
                    cmd_tx,
                    bcast_tx,
                    cancel,
                    std::time::Duration::from_secs(2),
                    |_| Caller::Other,
                )
                .await;
            }
        });

        let client_pipe_name = pipe_name.clone();
        let bcast_sender = bcast_tx.clone();
        tokio::task::spawn_blocking(move || {
            let mut client = OpenOptions::new()
                .access_mode(PIPE_CLIENT_ACCESS)
                .open(&client_pipe_name)
                .unwrap();
            let hello = encode(&Request {
                v: VERSION,
                id: 77,
                cmd: Command::Hello {
                    v: VERSION,
                    no_events: false,
                },
            });
            write_frame(&mut client, &hello).unwrap();
            let _ = bcast_sender.send(encode_snapshot_event(sample_snapshot(9)));
            let raw = read_frame(&mut client).unwrap();
            match decode_server(&raw).unwrap() {
                ServerFrame::Response(Response {
                    id: 77,
                    outcome: Outcome::Err(err),
                    ..
                }) => assert_eq!(err.code, CODE_FORBIDDEN),
                other => panic!("unexpected frame: {other:?}"),
            }
            assert!(read_frame(&mut client).is_err());
        })
        .await
        .unwrap();

        server_task.await.unwrap();
        assert_eq!(bcast_tx.receiver_count(), 0);
        assert!(cmd_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn bounds_concurrent_clients_with_semaphore_and_max_instances() {
        let sid = current_user_sid();
        let pipe_name = format!(
            r"\\.\pipe\ProxySwitchCtl-limit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<ServiceRequest>(16);
        let (bcast_tx, _) = broadcast::channel::<Arc<[u8]>>(4);
        let cancel = CancellationToken::new();
        let test_sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})");
        spawn_ipc_server_with_limits(
            pipe_name.clone(),
            sid,
            test_sddl,
            cmd_tx,
            bcast_tx,
            cancel.clone(),
            2,
            std::time::Duration::from_secs(2),
        )
        .unwrap();

        let service_loop = tokio::spawn(async move {
            while let Some(request) = cmd_rx.recv().await {
                let _ = request
                    .reply
                    .send(Response::ok(request.id, Reply::Hello { v: VERSION }));
            }
        });

        let client_pipe_name = pipe_name.clone();
        tokio::task::spawn_blocking(move || {
            let hello = encode(&Request {
                v: VERSION,
                id: 1,
                cmd: Command::Hello {
                    v: VERSION,
                    no_events: false,
                },
            });
            let open_with_retry = || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
                loop {
                    match OpenOptions::new()
                        .access_mode(PIPE_CLIENT_ACCESS)
                        .open(&client_pipe_name)
                    {
                        Ok(opened) => return opened,
                        Err(_) if std::time::Instant::now() < deadline => {
                            std::thread::sleep(std::time::Duration::from_millis(20));
                        }
                        Err(error) => panic!("client failed to open pipe: {error}"),
                    }
                }
            };
            let mut first_client = open_with_retry();
            write_frame(&mut first_client, &hello).unwrap();
            let _ = read_frame(&mut first_client).unwrap();

            let mut second_client = open_with_retry();
            write_frame(&mut second_client, &hello).unwrap();
            let _ = read_frame(&mut second_client).unwrap();

            std::thread::sleep(std::time::Duration::from_millis(60));
            let rejected_third = OpenOptions::new()
                .access_mode(PIPE_CLIENT_ACCESS)
                .open(&client_pipe_name);
            assert!(rejected_third.is_err());

            drop(first_client);
            let mut recovered_third = open_with_retry();
            write_frame(&mut recovered_third, &hello).unwrap();
            let raw = read_frame(&mut recovered_third).unwrap();
            assert!(matches!(
                decode_server(&raw).unwrap(),
                ServerFrame::Response(Response {
                    id: 1,
                    outcome: Outcome::Ok(Reply::Hello { v: 1 }),
                    ..
                })
            ));
        })
        .await
        .unwrap();

        cancel.cancel();
        let _ = service_loop.await;
    }

    #[tokio::test]
    async fn closes_silent_client_after_handshake_read_timeout() {
        let sid = current_user_sid();
        let pipe_name = format!(
            r"\\.\pipe\ProxySwitchCtl-timeout-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<ServiceRequest>(8);
        let (bcast_tx, _) = broadcast::channel::<Arc<[u8]>>(4);
        let cancel = CancellationToken::new();
        let test_sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})");
        spawn_ipc_server_with_limits(
            pipe_name.clone(),
            sid,
            test_sddl,
            cmd_tx,
            bcast_tx,
            cancel.clone(),
            1,
            std::time::Duration::from_millis(120),
        )
        .unwrap();

        let service_loop = tokio::spawn(async move {
            while let Some(request) = cmd_rx.recv().await {
                let _ = request
                    .reply
                    .send(Response::ok(request.id, Reply::Hello { v: VERSION }));
            }
        });

        let client_pipe_name = pipe_name.clone();
        tokio::task::spawn_blocking(move || {
            let mut silent_client = OpenOptions::new()
                .access_mode(PIPE_CLIENT_ACCESS)
                .open(&client_pipe_name)
                .unwrap();
            let started = std::time::Instant::now();
            assert!(read_frame(&mut silent_client).is_err());
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
            drop(silent_client);

            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            let mut healthy_client = loop {
                match OpenOptions::new()
                    .access_mode(PIPE_CLIENT_ACCESS)
                    .open(&client_pipe_name)
                {
                    Ok(opened) => break opened,
                    Err(_) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(error) => panic!("slot did not recover after timeout: {error}"),
                }
            };
            let hello = encode(&Request {
                v: VERSION,
                id: 9,
                cmd: Command::Hello {
                    v: VERSION,
                    no_events: false,
                },
            });
            write_frame(&mut healthy_client, &hello).unwrap();
            let raw = read_frame(&mut healthy_client).unwrap();
            assert!(matches!(
                decode_server(&raw).unwrap(),
                ServerFrame::Response(Response {
                    id: 9,
                    outcome: Outcome::Ok(Reply::Hello { v: 1 }),
                    ..
                })
            ));
        })
        .await
        .unwrap();

        cancel.cancel();
        let _ = service_loop.await;
    }

    #[tokio::test]
    async fn command_only_hello_skips_broadcast_subscription() {
        let sid = current_user_sid();
        let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;{sid})");
        let pipe_name = format!(
            r"\\.\pipe\ProxySwitchCtl-noevents-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let pipe_sd = PipeSd::parse(&sddl).unwrap();
        let server_pipe = create_instance(&pipe_name, &pipe_sd, true, 1).unwrap();
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<ServiceRequest>(4);
        let (bcast_tx, _) = broadcast::channel::<Arc<[u8]>>(4);
        let cancel = CancellationToken::new();

        let service_loop = tokio::spawn(async move {
            while let Some(request) = cmd_rx.recv().await {
                let reply = match request.cmd {
                    Command::Hello { .. } => Reply::Hello { v: VERSION },
                    _ => Reply::Done,
                };
                let _ = request.reply.send(Response::ok(request.id, reply));
            }
        });
        let server_task = tokio::spawn({
            let bcast_tx = bcast_tx.clone();
            let cancel = cancel.clone();
            async move {
                server_pipe.connect().await.unwrap();
                handle_client_with_identifier(
                    server_pipe,
                    cmd_tx,
                    bcast_tx,
                    cancel,
                    std::time::Duration::from_secs(2),
                    |_| Caller::Owner,
                )
                .await;
            }
        });

        let client_pipe = pipe_name.clone();
        let bcast_check = bcast_tx.clone();
        tokio::task::spawn_blocking(move || {
            let mut client = OpenOptions::new()
                .access_mode(PIPE_CLIENT_ACCESS)
                .open(&client_pipe)
                .unwrap();
            write_frame(
                &mut client,
                &encode(&Request {
                    v: VERSION,
                    id: 1,
                    cmd: Command::Hello {
                        v: VERSION,
                        no_events: true,
                    },
                }),
            )
            .unwrap();
            let raw = read_frame(&mut client).unwrap();
            assert!(matches!(
                decode_server(&raw).unwrap(),
                ServerFrame::Response(Response {
                    id: 1,
                    outcome: Outcome::Ok(Reply::Hello { v: 1 }),
                    ..
                })
            ));
            assert_eq!(bcast_check.receiver_count(), 0);
        })
        .await
        .unwrap();

        server_task.await.unwrap();
        cancel.cancel();
        let _ = service_loop.await;
    }
}
