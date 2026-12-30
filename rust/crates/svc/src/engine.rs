//! The sing-box process (task 3.2): `check`, `run`, `is_ready`, `stop`, log rotation and DNS flush.

use proxyswitch_core::engine_config::TUN_NAME;
use proxyswitch_core::secret::zeroize_vec;
use proxyswitch_core::win::job;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, sync_channel};
use std::time::{Duration, Instant, SystemTime};
use tokio_util::sync::CancellationToken;
use windows::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HLOCAL,
    LocalFree, WAIT_OBJECT_0,
};
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2,
};
use windows::Win32::NetworkManagement::Ndis::{
    IfOperStatusNotPresent, IfOperStatusUp, NET_LUID_LH,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::Cryptography::{
    BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE, BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS,
    BCRYPT_SHA256_ALGORITHM, BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptCreateHash, BCryptDestroyHash,
    BCryptFinishHash, BCryptGenRandom, BCryptHashData, BCryptOpenAlgorithmProvider,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateEventW, GetCurrentProcess, INFINITE, SetEvent, WaitForMultipleObjects,
    WaitForSingleObject,
};
use windows::core::{BOOL, PCWSTR, s, w};

pub const PINNED_SING_BOX_SHA256: &str =
    "D514023DF6F91150E86D53A24320FBAD02F2B6D745416687B5EE01BA1005A116";

const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
const SHA256_READ_BUFFER_BYTES: usize = 256 * 1024;
const SING_BOX_GOMEMLIMIT: &str = "192MiB";

pub const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
pub const KILL_GRACE: Duration = Duration::from_secs(3);
pub const ENGINE_LOG_ROTATE_ABOVE: u64 = 2 * 1024 * 1024;
pub const TUN_APPEAR_TRIES: usize = 100;
pub const TUN_APPEAR_PAUSE: Duration = Duration::from_millis(150);
pub const TUN_APPEAR_TIMEOUT: Duration = Duration::from_secs(15);
pub const GRACEFUL_STOP_WAIT: Duration = Duration::from_secs(2);
pub const STOP_WAIT: Duration = Duration::from_secs(8);
pub const TUN_VANISH_TRIES: usize = 400;
pub const TUN_VANISH_PAUSE: Duration = Duration::from_millis(25);

static STOP_EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

struct EventSecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for EventSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0.0)));
            }
        }
    }
}

fn build_stop_event_sddl() -> String {
    match crate::commands::current_process_sid() {
        Some(caller_sid) if !caller_sid.eq_ignore_ascii_case("S-1-5-18") => {
            format!("D:P(A;;GA;;;SY)(A;;GA;;;{caller_sid})")
        }
        _ => "D:P(A;;GA;;;SY)".to_owned(),
    }
}

fn generate_stop_event_name(prefix: &str) -> String {
    let mut random_bytes = [0u8; 16];
    let rng_status =
        unsafe { BCryptGenRandom(None, &mut random_bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    let seq = STOP_EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
    if rng_status.0 == 0 {
        let random_hex: String = random_bytes.iter().map(|b| format!("{b:02x}")).collect();
        format!(r"{prefix}-{}-{seq}-{random_hex}", std::process::id())
    } else {
        format!(r"{prefix}-{}-{seq}", std::process::id())
    }
}

#[derive(Debug)]
struct StopEvent(OwnedHandle);

impl StopEvent {
    fn create_named(name: &str) -> io::Result<Self> {
        let sddl_wide: Vec<u16> = build_stop_event_sddl().encode_utf16().chain([0]).collect();
        let mut descriptor = EventSecurityDescriptor(PSECURITY_DESCRIPTOR::default());
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_wide.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor.0,
                None,
            )
        }
        .map_err(io::Error::from)?;
        let security_attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0.0,
            bInheritHandle: BOOL(0),
        };
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let handle = unsafe {
            CreateEventW(
                Some((&raw const security_attributes).cast::<SECURITY_ATTRIBUTES>()),
                true,
                false,
                PCWSTR(wide.as_ptr()),
            )
        }?;
        let last_error = unsafe { GetLastError() };
        let owned = unsafe { OwnedHandle::from_raw_handle(handle.0) };
        if last_error == ERROR_ALREADY_EXISTS {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Именованное событие остановки уже существует.",
            ));
        }
        Ok(Self(owned))
    }

    fn signal(&self) -> io::Result<()> {
        unsafe { SetEvent(HANDLE(self.0.as_raw_handle())) }.map_err(io::Error::from)
    }
}

struct SharedSha256Alg(BCRYPT_ALG_HANDLE);

unsafe impl Send for SharedSha256Alg {}
unsafe impl Sync for SharedSha256Alg {}

static SHA256_ALG_PROVIDER: OnceLock<SharedSha256Alg> = OnceLock::new();

fn sha256_alg_handle() -> io::Result<BCRYPT_ALG_HANDLE> {
    if let Some(shared) = SHA256_ALG_PROVIDER.get() {
        return Ok(shared.0);
    }
    let mut alg_handle = BCRYPT_ALG_HANDLE::default();
    let open_status = unsafe {
        BCryptOpenAlgorithmProvider(
            &mut alg_handle,
            BCRYPT_SHA256_ALGORITHM,
            PCWSTR::null(),
            BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
        )
    };
    if open_status.is_err() {
        return Err(io::Error::other(format!(
            "BCryptOpenAlgorithmProvider failed: {:?}",
            open_status
        )));
    }
    let _ = SHA256_ALG_PROVIDER.set(SharedSha256Alg(alg_handle));
    Ok(SHA256_ALG_PROVIDER
        .get()
        .map_or(alg_handle, |shared| shared.0))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEngineBinaries {
    pub exe_path: String,
    pub exe_size_bytes: u64,
    pub exe_modified: Option<SystemTime>,
}

pub fn read_engine_binary_stamp(exe_path: &Path) -> io::Result<VerifiedEngineBinaries> {
    let exe_meta = std::fs::metadata(exe_path)?;
    Ok(VerifiedEngineBinaries {
        exe_path: exe_path.display().to_string(),
        exe_size_bytes: exe_meta.len(),
        exe_modified: exe_meta.modified().ok(),
    })
}

pub fn sha256_file_upper_hex(path: &Path) -> io::Result<String> {
    struct HashGuard(BCRYPT_HASH_HANDLE);
    impl Drop for HashGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = BCryptDestroyHash(self.0);
                }
            }
        }
    }

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
        .open(path)?;
    let alg_handle = sha256_alg_handle()?;

    let mut hash_handle = BCRYPT_HASH_HANDLE::default();
    let create_status = unsafe { BCryptCreateHash(alg_handle, &mut hash_handle, None, None, 0) };
    if create_status.is_err() {
        return Err(io::Error::other(format!(
            "BCryptCreateHash failed: {:?}",
            create_status
        )));
    }
    let _hash_guard = HashGuard(hash_handle);

    let mut chunk = vec![0u8; SHA256_READ_BUFFER_BYTES];
    loop {
        let bytes_read = file.read(&mut chunk)?;
        if bytes_read == 0 {
            break;
        }
        let hash_status = unsafe { BCryptHashData(hash_handle, &chunk[..bytes_read], 0) };
        if hash_status.is_err() {
            return Err(io::Error::other(format!(
                "BCryptHashData failed: {:?}",
                hash_status
            )));
        }
    }

    let mut digest = [0u8; 32];
    let finish_status = unsafe { BCryptFinishHash(hash_handle, &mut digest, 0) };
    if finish_status.is_err() {
        return Err(io::Error::other(format!(
            "BCryptFinishHash failed: {:?}",
            finish_status
        )));
    }
    Ok(digest.iter().map(|byte| format!("{byte:02X}")).collect())
}

pub fn verify_engine_binaries_with_pin(
    exe_path: &Path,
    expected_exe_sha256: &str,
) -> Result<VerifiedEngineBinaries, String> {
    if !exe_path.is_file() {
        return Err(format!(
            "Не найден sing-box: {}. Переустановите ProxySwitch.",
            exe_path.display()
        ));
    }
    let initial_stamp = read_engine_binary_stamp(exe_path)
        .map_err(|e| format!("Не удалось прочитать атрибуты файлов движка: {e}"))?;
    let actual_exe_hash = sha256_file_upper_hex(exe_path)
        .map_err(|e| format!("Не удалось проверить SHA-256 sing-box.exe: {e}"))?;
    if !actual_exe_hash.eq_ignore_ascii_case(expected_exe_sha256) {
        return Err(
            "Контрольная сумма sing-box.exe не соответствует сборке ProxySwitch. Переустановите ProxySwitch."
                .into(),
        );
    }
    let final_stamp = read_engine_binary_stamp(exe_path)
        .map_err(|e| format!("Не удалось повторно проверить атрибуты файлов движка: {e}"))?;
    if final_stamp != initial_stamp {
        return Err("Файлы движка изменились во время проверки целостности.".into());
    }
    Ok(final_stamp)
}

pub fn verify_installed_engine_binaries(exe_path: &Path) -> Result<VerifiedEngineBinaries, String> {
    verify_engine_binaries_with_pin(exe_path, PINNED_SING_BOX_SHA256)
}
pub const TUN_DOWN_SETTLE_TRIES: usize = 8;

#[derive(Debug)]
pub(crate) struct SignalEvent(OwnedHandle);

impl SignalEvent {
    pub(crate) fn create_manual_reset() -> io::Result<Self> {
        let handle = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }?;
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle.0) }))
    }

    pub(crate) fn signal(&self) -> io::Result<()> {
        unsafe { SetEvent(HANDLE(self.0.as_raw_handle())) }.map_err(io::Error::from)
    }

    pub(crate) fn duplicate(&self) -> io::Result<OwnedHandle> {
        let current_process = unsafe { GetCurrentProcess() };
        let mut duplicated = HANDLE::default();
        unsafe {
            DuplicateHandle(
                current_process,
                HANDLE(self.0.as_raw_handle()),
                current_process,
                &mut duplicated,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
        }
        .map_err(io::Error::from)?;
        Ok(unsafe { OwnedHandle::from_raw_handle(duplicated.0) })
    }
}

pub(crate) fn wait_for_process_exit_or_cancel(
    process_handle: OwnedHandle,
    cancel_handle: OwnedHandle,
) -> bool {
    let handles = [
        HANDLE(process_handle.as_raw_handle()),
        HANDLE(cancel_handle.as_raw_handle()),
    ];
    let wait_result = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
    wait_result == WAIT_OBJECT_0
}

/// `sing-box check -c stdin` with the config bytes on a pipe that is closed after writing;
/// at most 10 s, then the process is killed (`Write-EngineConfig`, `ProxySwitch.ps1:380-401`).
pub fn check(exe: &Path, config: &[u8]) -> Result<(), String> {
    if !exe.is_file() {
        return Err(format!(
            "Не найден sing-box: {}. Переустановите ProxySwitch.",
            exe.display()
        ));
    }
    let mut child = Command::new(exe)
        .args(["check", "-c", "stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW.0)
        .spawn()
        .map_err(|e| format!("Не удалось запустить проверку sing-box: {e}"))?;
    let writer = write_config(&mut child, config);
    let status = wait(&mut child, CHECK_TIMEOUT);
    if status.is_none() {
        let _ = child.kill();
        let _ = wait(&mut child, KILL_GRACE);
    }
    match status {
        None => Err("Проверка конфигурации sing-box не завершилась за 10 секунд.".into()),
        Some(status) if status.success() => match writer.recv_timeout(KILL_GRACE) {
            Ok(Ok(())) => Ok(()),
            _ => Err("Не удалось передать конфигурацию sing-box.".into()),
        },
        Some(status) => match status.code() {
            Some(code) => Err(format!("sing-box check завершился с кодом {code}.")),
            None => Err("Не удалось получить код завершения проверки sing-box.".into()),
        },
    }
}

fn write_config(child: &mut Child, config: &[u8]) -> Receiver<io::Result<()>> {
    let mut stdin = child.stdin.take().expect("stdin is piped");
    let mut owned_config = config.to_vec();
    let (tx, rx) = sync_channel(1);
    std::thread::spawn(move || {
        let written = stdin.write_all(&owned_config);
        zeroize_vec(&mut owned_config);
        drop(stdin);
        let _ = tx.send(written);
    });
    rx
}

/// Rotates `engine.log` when it exceeds 2 MiB (`Invoke-RotateEngineLog`, `ProxySwitch.ps1:403-410`).
pub fn rotate_log(path: &Path) {
    if std::fs::metadata(path).is_ok_and(|m| m.len() > ENGINE_LOG_ROTATE_ABOVE) {
        let mut previous = path.as_os_str().to_owned();
        previous.push(".previous");
        let _ = std::fs::rename(path, previous);
    }
}

/// Returns `(luid, is_up)` for an interface alias, or `None` when the adapter does not exist
/// or is `IfOperStatusNotPresent`.
pub fn tun_oper_luid(alias: &str) -> Option<(u64, bool)> {
    let wide: Vec<u16> = alias.encode_utf16().chain([0]).collect();
    let mut luid = NET_LUID_LH::default();
    // SAFETY: `wide` is NUL-terminated and `luid` is a valid out-parameter.
    let err = unsafe { ConvertInterfaceAliasToLuid(PCWSTR(wide.as_ptr()), &mut luid) };
    if err.0 != 0 {
        return None;
    }
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: luid,
        ..Default::default()
    };
    // SAFETY: `row.InterfaceLuid` is initialized and `GetIfEntry2` populates the rest.
    let err = unsafe { GetIfEntry2(&mut row) };
    if err.0 != 0 || row.OperStatus == IfOperStatusNotPresent {
        return None;
    }
    // SAFETY: `NET_LUID_LH` is a C union over `Value: u64`.
    let value = unsafe { luid.Value };
    Some((value, row.OperStatus == IfOperStatusUp))
}

fn tun_stop_done(state: Option<(u64, bool)>, down_ticks: &mut usize) -> bool {
    match state {
        None => true,
        Some((_, false)) => {
            *down_ticks += 1;
            *down_ticks >= TUN_DOWN_SETTLE_TRIES
        }
        Some((_, true)) => {
            *down_ticks = 0;
            false
        }
    }
}

type DnsFlushResolverCacheFn = unsafe extern "system" fn() -> i32;

static DNS_FLUSH_FN: OnceLock<Option<DnsFlushResolverCacheFn>> = OnceLock::new();

pub fn flush_dns_cache() {
    let flush_fn = *DNS_FLUSH_FN.get_or_init(|| unsafe {
        let Ok(module) = LoadLibraryW(w!("dnsapi.dll")) else {
            return None;
        };
        GetProcAddress(module, s!("DnsFlushResolverCache"))
            .map(|proc| std::mem::transmute::<_, DnsFlushResolverCacheFn>(proc))
    });
    if let Some(flush) = flush_fn {
        unsafe {
            let _ = flush();
        }
    }
}

/// Live `sing-box` child owned by the service within its kill-on-close Job Object.
#[derive(Debug)]
pub struct RunningEngine {
    child: Child,
    stop_event: Option<StopEvent>,
    stopping: bool,
    pub pid: u32,
    pub tun_luid: u64,
}

impl RunningEngine {
    /// Starts `sing-box run -c stdin`, writes `config` and closes stdin, then waits up to 15 s
    /// for the `ProxySwitch` TUN adapter to become operational.
    pub async fn start(
        exe: &Path,
        config: &[u8],
        engine_log: &Path,
        stderr_log: &Path,
        http_retry_file: Option<&Path>,
        cancel: &CancellationToken,
    ) -> Result<Self, String> {
        if !job::is_entered() {
            return Err("Служба не находится в Job Object: запуск sing-box запрещён.".into());
        }
        if !exe.is_file() {
            return Err(format!(
                "Не найден sing-box: {}. Переустановите ProxySwitch.",
                exe.display()
            ));
        }
        if matches!(tun_oper_luid(TUN_NAME), Some((_, true))) {
            return Err("Адаптер ProxySwitch уже занят другим процессом.".into());
        }
        rotate_log(engine_log);
        let stderr = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(stderr_log)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());
        let stop_name = generate_stop_event_name(r"Local\ProxySwitchStop");
        let stop_event = StopEvent::create_named(&stop_name).ok();
        let mut command = Command::new(exe);
        command.env_remove("PROXYSWITCH_HTTP_RETRY_FILE");
        command.env_remove("PROXYSWITCH_STOP_EVENT");
        command.env("GOMEMLIMIT", SING_BOX_GOMEMLIMIT);
        if let Some(file) = http_retry_file {
            command.env("PROXYSWITCH_HTTP_RETRY_FILE", file);
        }
        if stop_event.is_some() {
            command.env("PROXYSWITCH_STOP_EVENT", &stop_name);
        }
        let mut child = command
            .args(["run", "-c", "stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(stderr)
            .creation_flags(CREATE_NO_WINDOW.0)
            .spawn()
            .map_err(|e| format!("Не удалось запустить sing-box: {e}"))?;
        let pid = child.id();
        let writer = write_config(&mut child, config);
        let mut config_sent = false;
        let deadline = Instant::now() + TUN_APPEAR_TIMEOUT;
        let mut attempt = 0usize;

        while Instant::now() < deadline {
            let pause = if attempt == 0 {
                Duration::from_millis(10)
            } else if attempt < 30 {
                Duration::from_millis(15)
            } else {
                Duration::from_millis(50)
            };
            attempt += 1;
            tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = child.kill();
                    let _ = wait(&mut child, KILL_GRACE);
                    return Err("Операция отменена.".into());
                }
                _ = tokio::time::sleep(pause) => {}
            }
            if !matches!(child.try_wait(), Ok(None)) {
                return Err("Ядро остановилось. Подробности в engine-stderr.log.".into());
            }
            if !config_sent {
                match writer.try_recv() {
                    Ok(Ok(())) => config_sent = true,
                    Err(TryRecvError::Empty) => continue,
                    Ok(Err(_)) | Err(TryRecvError::Disconnected) => {
                        let _ = child.kill();
                        let _ = wait(&mut child, KILL_GRACE);
                        return Err("Не удалось передать конфигурацию sing-box.".into());
                    }
                }
            }
            if let Some((tun_luid, true)) = tun_oper_luid(TUN_NAME) {
                if !matches!(child.try_wait(), Ok(None)) {
                    return Err("Ядро остановилось. Подробности в engine-stderr.log.".into());
                }
                flush_dns_cache();
                return Ok(Self {
                    child,
                    stop_event,
                    stopping: false,
                    pid,
                    tun_luid,
                });
            }
        }
        let _ = child.kill();
        let _ = wait(&mut child, KILL_GRACE);
        Err("Туннель ProxySwitch не поднялся.".into())
    }

    pub fn duplicate_wait_handle(&self) -> Option<OwnedHandle> {
        let current_process = unsafe { GetCurrentProcess() };
        let mut duplicated = HANDLE::default();
        unsafe {
            DuplicateHandle(
                current_process,
                HANDLE(self.child.as_raw_handle()),
                current_process,
                &mut duplicated,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
        }
        .ok()?;
        Some(unsafe { OwnedHandle::from_raw_handle(duplicated.0) })
    }

    pub fn is_ready(&mut self) -> bool {
        !self.stopping
            && matches!(self.child.try_wait(), Ok(None))
            && tun_oper_luid(TUN_NAME).is_some_and(|(luid, up)| up && luid == self.tun_luid)
    }

    pub fn try_wait_exited(&mut self) -> Option<u32> {
        if self.stopping {
            // A failed stop retains this handle until teardown confirms its TUN has gone.
            return None;
        }
        match self.child.try_wait() {
            Ok(Some(_)) => Some(self.pid),
            _ => None,
        }
    }

    /// Stops only this session's child process and waits for the `ProxySwitch` TUN adapter to
    /// disappear (`Stop-Engine`, `ProxySwitch.ps1:416-427`). Signals `PROXYSWITCH_STOP_EVENT` first
    /// so `sing-box` closes upstream TCP sockets cleanly before falling back to `TerminateProcess`.
    pub fn stop(&mut self) -> Result<(), String> {
        self.stopping = true;
        let exited_gracefully = self
            .stop_event
            .as_ref()
            .is_some_and(|ev| ev.signal().is_ok())
            && wait(&mut self.child, GRACEFUL_STOP_WAIT).is_some();
        if !exited_gracefully {
            let _ = self.child.kill();
            if wait(&mut self.child, STOP_WAIT).is_none() {
                return Err("sing-box не завершился.".into());
            }
        }
        let mut down_ticks = 0usize;
        for _ in 0..TUN_VANISH_TRIES {
            if tun_stop_done(tun_oper_luid(TUN_NAME), &mut down_ticks) {
                return Ok(());
            }
            std::thread::sleep(TUN_VANISH_PAUSE);
        }
        Err("Адаптер ProxySwitch не исчез после остановки sing-box.".into())
    }
}

/// Ensures `File` is imported only when used; keep helper clean.
#[allow(dead_code)]
fn _touch_file_type(_: Option<File>) {}

pub(crate) fn wait(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    if let Ok(Some(status)) = child.try_wait() {
        return Some(status);
    }
    let timeout_ms = timeout.as_millis().min(u128::from(u32::MAX - 1)) as u32;
    let wait_result = unsafe { WaitForSingleObject(HANDLE(child.as_raw_handle()), timeout_ms) };
    if wait_result == WAIT_OBJECT_0 {
        child
            .try_wait()
            .ok()
            .flatten()
            .or_else(|| child.wait().ok())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn bundled() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(r"..\..\..\bin\sing-box-1.14.4-windows-amd64\sing-box.exe")
    }

    #[test]
    fn a_missing_engine_is_reported() {
        let err = check(Path::new(r"C:\nowhere\sing-box.exe"), b"{}").unwrap_err();
        assert_eq!(
            err,
            r"Не найден sing-box: C:\nowhere\sing-box.exe. Переустановите ProxySwitch."
        );
    }

    #[test]
    fn blocked_config_writer_does_not_hold_the_process_owner() {
        let mut child = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 5",
            ])
            .stdin(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW.0)
            .spawn()
            .unwrap();
        let writer = write_config(&mut child, &vec![b'x'; 1024 * 1024]);
        let blocked = writer.recv_timeout(Duration::from_millis(50)).is_err();
        let _ = child.kill();
        let _ = child.wait();
        assert!(blocked);
        assert!(writer.recv_timeout(KILL_GRACE).unwrap().is_err());
    }

    #[tokio::test]
    async fn start_refuses_without_job_object() {
        if job::is_entered() {
            return;
        }
        let err = RunningEngine::start(
            &bundled(),
            b"{}",
            Path::new(r"C:\nowhere\engine.log"),
            Path::new(r"C:\nowhere\engine-stderr.log"),
            None,
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("Job Object"), "{err}");
    }

    #[test]
    fn rotate_log_rotates_only_above_two_mebibytes() {
        let dir = std::env::temp_dir().join(format!("proxyswitch-englog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engine.log");
        let prev = dir.join("engine.log.previous");
        std::fs::write(&path, vec![b'a'; ENGINE_LOG_ROTATE_ABOVE as usize]).unwrap();
        rotate_log(&path);
        assert!(!prev.exists());
        assert!(path.exists());

        std::fs::write(&path, vec![b'b'; ENGINE_LOG_ROTATE_ABOVE as usize + 1]).unwrap();
        rotate_log(&path);
        assert!(!path.exists());
        assert_eq!(
            std::fs::metadata(&prev).unwrap().len(),
            ENGINE_LOG_ROTATE_ABOVE + 1
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_tun_returns_none() {
        assert_eq!(tun_oper_luid("ProxySwitch-nonexistent-adapter-999"), None);
    }

    #[test]
    fn tun_stop_done_handles_none_down_and_up() {
        let mut ticks = 0;
        assert!(tun_stop_done(None, &mut ticks));

        // Down adapter settles after TUN_DOWN_SETTLE_TRIES consecutive ticks.
        let mut ticks = 0;
        for _ in 0..TUN_DOWN_SETTLE_TRIES - 1 {
            assert!(!tun_stop_done(Some((42, false)), &mut ticks));
        }
        assert!(tun_stop_done(Some((42, false)), &mut ticks));

        // If the adapter goes back Up, the settle counter resets and never completes.
        let mut ticks = 0;
        for _ in 0..TUN_DOWN_SETTLE_TRIES - 1 {
            assert!(!tun_stop_done(Some((42, false)), &mut ticks));
        }
        assert!(!tun_stop_done(Some((42, true)), &mut ticks));
        assert_eq!(ticks, 0);
    }

    #[test]
    fn stop_event_creates_and_signals() {
        use windows::Win32::Foundation::WAIT_OBJECT_0;
        use windows::Win32::System::Threading::{
            OpenEventW, SYNCHRONIZATION_ACCESS_RIGHTS, WaitForSingleObject,
        };

        const EVENT_SYNCHRONIZE: SYNCHRONIZATION_ACCESS_RIGHTS =
            SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0000);
        let name = format!(
            r"Local\ProxySwitchStopTest-{}-{}",
            std::process::id(),
            STOP_EVENT_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let ev = StopEvent::create_named(&name).unwrap();
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: `wide` is NUL-terminated; the opened handle is closed via `OwnedHandle`.
        let opened =
            unsafe { OpenEventW(EVENT_SYNCHRONIZE, false, PCWSTR(wide.as_ptr())) }.unwrap();
        // SAFETY: `opened` is a fresh handle returned by `OpenEventW`.
        let opened = unsafe { OwnedHandle::from_raw_handle(opened.0) };
        ev.signal().unwrap();
        // SAFETY: `opened` is an open event handle.
        let status = unsafe { WaitForSingleObject(HANDLE(opened.as_raw_handle()), 1000) };
        assert_eq!(status, WAIT_OBJECT_0);
        let duplicate_err = StopEvent::create_named(&name).unwrap_err();
        assert_eq!(duplicate_err.kind(), io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn verifies_engine_sha256_and_rejects_tampered_exe() {
        let dir = std::env::temp_dir().join(format!("proxyswitch-sha256-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe_path = dir.join("sing-box.exe");
        std::fs::write(&exe_path, b"abc").unwrap();

        let abc_sha256 = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        assert_eq!(sha256_file_upper_hex(&exe_path).unwrap(), abc_sha256);

        let verified = verify_engine_binaries_with_pin(&exe_path, abc_sha256).unwrap();
        assert_eq!(verified.exe_size_bytes, 3);

        assert!(
            verify_engine_binaries_with_pin(
                &exe_path,
                "0000000000000000000000000000000000000000000000000000000000000000",
            )
            .is_err()
        );
        std::fs::write(&exe_path, b"tampered-exe").unwrap();
        assert!(verify_engine_binaries_with_pin(&exe_path, abc_sha256).is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[ignore = "хост: sing-box 1.14.4 в bin"]
    fn sing_box_checks_through_stdin() {
        assert_eq!(check(&bundled(), br#"{"log":{"level":"warn"}}"#), Ok(()));
        assert_eq!(
            check(&bundled(), br#"{"outbounds":[{"type":"nope"}]}"#),
            Err("sing-box check завершился с кодом 1.".into())
        );
    }
}
