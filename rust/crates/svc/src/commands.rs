//! Standalone commands of `proxyswitch-svc.exe` (task 2.2). They need neither the running
//! service nor IPC, so Off restores the network even when the service is broken.

use crate::state::{Loaded, State};
use crate::{engine, happ, hyperv, paths, runner, scm, secret_store, service, state, wfp};
use proxyswitch_core::engine_config::{self, EngineMode};
use proxyswitch_core::journal::{self, Event};
use proxyswitch_core::{Millis, happ as core_happ, settings};
use std::os::windows::process::CommandExt;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT,
};
use windows::Win32::System::Threading::CREATE_NO_WINDOW;
use windows::Win32::UI::WindowsAndMessaging::{
    MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MessageBoxW,
};
use windows::core::PCWSTR;

const CHILD_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CHILD_PIPE_BYTES: usize = 256 * 1024;
const NEED_DISABLED_SERVICE: &str = "сохранить отметку Off. В оснастке «Службы» задайте ProxySwitchSvc тип запуска «Отключена», остановите службу и повторите аварийный Off";
const LOST_RECOVERY_RECORDS: &str =
    "подтвердить исходное состояние адаптеров по записи восстановления";
const OFF_NOT_SAVED: &str = "сохранить отметку Off. Перед повторным включением службы восстановите доступ к файлу состояния и повторите Off";

/// `ProxySwitch.ps1:1125`.
pub fn partial_message(errors: &[&str]) -> String {
    format!(
        "Восстановление выполнено частично. Не удалось: {}. Повторите Restore.vbs после устранения причины.",
        errors.join(", ")
    )
}

/// Save Off, stop the owner, restore direct access and undo the adapter and Hyper-V changes.
/// Keep the next boot armed while the service is installed and enabled.
pub fn off(notify: bool) -> ExitCode {
    let now = now();
    let (message, failed) = match restore_off(now) {
        Ok(true) => ("Настройки сети восстановлены.".to_owned(), false),
        Ok(false) => ("Прямое подключение разрешено.".to_owned(), false),
        Err(errors) => (partial_message(&errors), true),
    };
    if paths::data_dir().is_dir() {
        journal::append(
            &paths::journal_file(),
            if failed {
                Event::RestorePartial
            } else {
                Event::SessionOff
            },
            0.0,
            now,
        );
    }
    if failed {
        eprintln!("{message}");
    } else {
        println!("{message}");
    }
    if notify {
        show(&message, failed);
    }
    ExitCode::from(u8::from(failed))
}

fn restore_off(now: Millis) -> Result<bool, Vec<&'static str>> {
    let state_path = paths::state_file();
    let previous = state::try_load(&state_path);
    let missing_record = !matches!(&previous, Ok(Loaded::Ok(_)));
    let unknown_adapters =
        missing_record && !wfp::policy_state().is_ok_and(|policy| !policy.any_objects);
    let mut errors = Vec::new();
    let prepared = prepare_off(&state_path, now, || {
        scm::stop(paths::SERVICE_NAME).map_err(|e| e.to_string())
    });
    let (state, was_running, session_was_on) = match prepared {
        Ok(outcome) => {
            if unknown_adapters || matches!(previous, Ok(Loaded::Damaged)) {
                errors.push(LOST_RECOVERY_RECORDS);
            }
            outcome
        }
        Err(PrepareError::Stop) => {
            return Err(vec![
                "остановить службу ProxySwitchSvc и дождаться завершения её процесса",
            ]);
        }
        Err(PrepareError::State) => {
            let owner = scm::offline_owner(paths::SERVICE_NAME)
                .map_err(|_| vec!["проверить, отключена и остановлена ли служба ProxySwitchSvc"])?;
            let (state, warnings) = offline_recovery(owner, previous, unknown_adapters, now)
                .map_err(|err| vec![err])?;
            errors.extend(warnings);
            (state, false, unknown_adapters)
        }
    };
    let owner = scm::offline_owner(paths::SERVICE_NAME)
        .map_err(|_| vec!["проверить состояние службы перед восстановлением"])?;
    let keep_boot = owner.is_none();
    let paused = keep_boot && wfp::pause_until_boot().is_ok();
    // Explicit local rescue must still be able to release the network if arming fails.
    let released =
        paused || (wfp::remove_all().is_ok() && wfp::policy_state().is_ok_and(|p| !p.any_objects));
    if !released {
        errors.push("удалить фильтры WFP ProxySwitch");
    }
    errors.extend(happ::enable_disabled_adapters(&state.disabled_adapters));
    errors.extend(hyperv::remove_recorded_and_orphaned_vm_blocks(
        &state.hyper_v_rules,
    ));
    errors.dedup();
    engine::flush_dns_cache();
    if errors.is_empty()
        && (state.needs_restore() || state.boot_armed != paused)
        && state::update_saved(&state_path, &state, |saved| {
            saved.boot_armed = paused;
            saved.disabled_adapters.clear();
            saved.hyper_v_rules.clear();
        })
        .is_err()
    {
        errors.push("сохранить завершение восстановления");
    }
    // After a partial restore the service retries what state.json still records. Not while a
    // block may remain: the restarted service would read that as armed and reconnect.
    if was_running && released && scm::start(paths::SERVICE_NAME).is_err() {
        errors.push("снова запустить службу ProxySwitchSvc");
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    if keep_boot && !paused {
        return Err(vec![
            "подтвердить защиту следующей загрузки (прямая сеть восстановлена)",
        ]);
    }
    Ok(session_was_on)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrepareError {
    State,
    Stop,
}

fn offline_recovery(
    owner: Option<scm::OfflineOwner>,
    previous: std::io::Result<Loaded>,
    unknown_adapters: bool,
    now: Millis,
) -> Result<(State, Vec<&'static str>), &'static str> {
    let Some(owner) = owner else {
        return Err(NEED_DISABLED_SERVICE);
    };
    let mut warnings = Vec::new();
    let state = match previous {
        Ok(Loaded::Ok(s)) => {
            warnings.push(OFF_NOT_SAVED);
            s
        }
        Ok(Loaded::Missing) if owner == scm::OfflineOwner::Absent && !unknown_adapters => {
            State::off(None, now)
        }
        _ => {
            warnings.push(LOST_RECOVERY_RECORDS);
            if owner == scm::OfflineOwner::DisabledAndStopped {
                warnings.push(OFF_NOT_SAVED);
            }
            State::off(None, now)
        }
    };
    Ok((state, warnings))
}

/// Confirm a durable Off on both sides of SCM stop before removing protection. A concurrent
/// service command can change intent between the first write and its process exiting.
fn prepare_off(
    path: &std::path::Path,
    now: Millis,
    stop: impl FnOnce() -> Result<bool, String>,
) -> Result<(State, bool, bool), PrepareError> {
    let loaded = state::try_load(path).map_err(|_| PrepareError::State)?;
    let (previous, session_was_on) = match loaded {
        Loaded::Ok(s) => {
            let session_was_on = s.desired != proxyswitch_core::ipc::Desired::Off;
            (Some(s), session_was_on)
        }
        Loaded::Damaged => (None, true),
        Loaded::Missing => (None, false),
    };
    let mut off = State::off(previous.as_ref(), now);
    let persist_off = |old: &State| {
        state::update_saved(path, old, |latest| {
            let mut next = State::off(Some(latest), now);
            next.merge_recovery(old);
            *latest = next;
        })
        .map_err(|_| PrepareError::State)
    };
    off = persist_off(&off)?;
    let was_running = stop().map_err(|e| {
        eprintln!("Не удалось остановить службу {}: {e}", paths::SERVICE_NAME);
        PrepareError::Stop
    })?;
    off = persist_off(&off)?;
    Ok((off, was_running, session_was_on))
}

/// The saved mode, the service state and the ProxySwitch filters.
pub fn status() -> ExitCode {
    let saved = state::try_load(&paths::state_file());
    let service_status = scm::state(paths::SERVICE_NAME);
    let installed = wfp::inspect();
    let complete = saved.is_ok() && service_status.is_ok() && installed.is_ok();
    let mode = match saved {
        Ok(Loaded::Ok(state)) => format!("{:?}", state.desired).to_lowercase(),
        Ok(Loaded::Damaged) => "запись повреждена".into(),
        Ok(Loaded::Missing) => "записи нет".into(),
        Err(e) => format!("не удалось прочитать ({e})"),
    };
    let service = match service_status {
        Ok(None) => "не установлена".to_owned(),
        Ok(Some(windows_service::service::ServiceState::Running)) => "работает".into(),
        Ok(Some(windows_service::service::ServiceState::Stopped)) => "остановлена".into(),
        Ok(Some(other)) => format!("{other:?}"),
        Err(e) => format!("не удалось прочитать ({e})"),
    };
    let filters = match installed {
        Ok(filters) => {
            let persistent = filters
                .iter()
                .filter(|f| f.flags & FWPM_FILTER_FLAG_PERSISTENT.0 != 0)
                .count();
            let boot = filters
                .iter()
                .filter(|f| f.flags & FWPM_FILTER_FLAG_BOOTTIME.0 != 0)
                .count();
            let pause = filters
                .iter()
                .filter(|f| wfp::ids::PAUSE_FILTERS.contains(&f.key))
                .count();
            format!(
                "{} (постоянные {persistent}, загрузочные {boot}, ручной Off {pause}, прочие {})",
                filters.len(),
                filters.len().saturating_sub(persistent + boot + pause)
            )
        }
        Err(e) => format!("не удалось прочитать ({e})"),
    };
    println!(
        "Режим: {mode}\nСлужба {}: {service}\nФильтры WFP ProxySwitch: {filters}",
        paths::SERVICE_NAME
    );
    ExitCode::from(u8::from(!complete))
}

fn clean_off() -> bool {
    let saved_off = match state::try_load(&paths::state_file()) {
        Ok(Loaded::Missing) => true,
        Ok(Loaded::Ok(s)) => s.desired == proxyswitch_core::ipc::Desired::Off && !s.needs_restore(),
        _ => false,
    };
    saved_off && wfp::policy_state().is_ok_and(|p| !p.any_objects || p.paused)
}

pub fn check_off() -> ExitCode {
    if clean_off() {
        ExitCode::SUCCESS
    } else {
        eprintln!("Не удалось подтвердить ручной Off и разрешение прямых соединений.");
        ExitCode::FAILURE
    }
}

pub fn check_boot() -> ExitCode {
    if matches!(state::try_load(&paths::state_file()), Ok(Loaded::Ok(s)) if s.boot_armed)
        && wfp::policy_state().is_ok_and(|p| p.base_complete || p.paused)
    {
        ExitCode::SUCCESS
    } else {
        eprintln!("Загрузочная и постоянная защита ProxySwitch не подтверждены.");
        ExitCode::FAILURE
    }
}

/// Used after the uninstaller stops SCM. Never leave boot blocks without their recovery tool.
pub fn release_boot() -> ExitCode {
    if !matches!(scm::offline_owner(paths::SERVICE_NAME), Ok(Some(_))) || !clean_off() {
        eprintln!(
            "Для удаления загрузочной защиты нужны отключённая и остановленная служба и подтверждённый Off."
        );
        return ExitCode::FAILURE;
    }
    if wfp::remove_all().is_err() || !wfp::policy_state().is_ok_and(|p| !p.any_objects) {
        eprintln!("Часть объектов WFP ещё существует. Сохраните программу восстановления.");
        return ExitCode::FAILURE;
    }
    let path = paths::state_file();
    match state::try_load(&path) {
        Ok(Loaded::Missing) => ExitCode::SUCCESS,
        Ok(Loaded::Ok(s)) if !s.boot_armed => ExitCode::SUCCESS,
        Ok(Loaded::Ok(s))
            if state::update_saved(&path, &s, |saved| saved.boot_armed = false).is_ok() =>
        {
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!(
                "Прямая сеть разрешена. Не удалось подтвердить сохранение состояния после снятия загрузочной защиты."
            );
            ExitCode::FAILURE
        }
    }
}

/// Both modes from the machine settings through `sing-box check`, as `-Mode Check`
/// (`ProxySwitch.ps1:1171-1179`). The password stays out: the check needs only the structure.
pub fn check_config() -> ExitCode {
    match check_both() {
        Ok(()) => {
            println!("NORMAL_AND_PAYMENT_CONFIG_OK");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn check_both() -> Result<(), String> {
    let bytes =
        std::fs::read(paths::settings_file()).map_err(|_| settings::ERR_UNREADABLE.to_owned())?;
    let machine = settings::read_machine(&bytes).map_err(|e| e.to_string())?;
    let settings = machine
        .settings
        .ok_or_else(|| settings::ERR_HOST.to_owned())?;
    let secret = (settings.proxy_type == settings::ProxyType::Tsubasa)
        .then(|| proxyswitch_core::secret::Secret::new("offline-config-check".into()));
    let precheck =
        std::fs::read(paths::precheck_file()).map_err(|_| core_happ::ERR_NODE.to_owned())?;
    let node = core_happ::endpoint(&precheck, settings.proxy_host)?;
    let exe = paths::sing_box().map_err(|e| e.to_string())?;
    engine::verify_installed_engine_binaries(&exe)?;
    let log = paths::engine_log().display().to_string();
    for mode in [
        EngineMode::Normal,
        EngineMode::Payment { happ_node: node.ip },
    ] {
        engine::check(
            &exe,
            &engine_config::build(
                mode,
                &settings,
                &machine.bypass_domains,
                secret.as_ref(),
                "Wi-Fi",
                &log,
            ),
        )?;
    }
    Ok(())
}

/// Debug builds only: `install`, `remove`, and `hold [luid]`, which keeps a dynamic TUN permit
/// until the process ends (acceptance of task 2.3).
#[cfg(debug_assertions)]
pub fn dev_wfp(args: &[&str]) -> ExitCode {
    let result = match args {
        ["install"] => wfp::install_base(),
        ["remove"] => wfp::remove_all(),
        ["hold"] => hold(0x0047_0000_0000_0001),
        ["hold", luid] => match luid.parse() {
            Ok(luid) => hold(luid),
            Err(_) => return usage(),
        },
        _ => return usage(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(debug_assertions)]
fn hold(luid: u64) -> windows::core::Result<()> {
    let session = wfp::DynamicSession::open()?;
    let keys = session.add_tun(luid)?;
    println!(
        "Динамическое разрешение TUN держится ({keys:?}). Завершите процесс, чтобы его снять."
    );
    loop {
        std::thread::park();
    }
}

/// Runs the service supervisor in the foreground until Ctrl+C (without Off, task 2.2 / 3.9).
pub fn console() -> ExitCode {
    match runner::run_console() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// Runs as the Windows service `ProxySwitchSvc` under SCM (task 3.9).
pub fn run_service() -> ExitCode {
    match service::dispatch() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// Imports legacy `private\settings.json` into `%ProgramData%\ProxySwitch\settings.json` (task 5.1).
pub fn import_settings(legacy_path: &str, owner_sid: Option<&str>) -> ExitCode {
    let sid = match owner_sid {
        Some(s) => s.to_owned(),
        None => match current_process_sid() {
            Some(s) => s,
            None => {
                eprintln!("Не удалось определить SID текущего пользователя.");
                return ExitCode::FAILURE;
            }
        },
    };
    let probe = serde_json::json!({
        "settingsVersion": 1,
        "ownerSid": sid,
    })
    .to_string();
    if let Err(e) = settings::read_machine(probe.as_bytes()) {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }
    match secret_store::import_legacy_settings(
        std::path::Path::new(legacy_path),
        &paths::settings_file(),
        &sid,
    ) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn current_process_sid() -> Option<String> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::core::PWSTR;

    let mut raw = HANDLE::default();
    // SAFETY: current process pseudo-handle; token handle is closed by `OwnedHandle`.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) }.ok()?;
    let token = unsafe { OwnedHandle::from_raw_handle(raw.0) };
    let token_h = HANDLE(token.as_raw_handle());
    let mut needed = 0u32;
    // SAFETY: probing required size.
    let _ = unsafe { GetTokenInformation(token_h, TokenUser, None, 0, &mut needed) };
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` holds `needed` writable bytes.
    unsafe {
        GetTokenInformation(
            token_h,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
    }
    .ok()?;
    // SAFETY: `TOKEN_USER` is populated in `buf`.
    let sid = unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    let mut ptr = PWSTR::null();
    // SAFETY: `sid` is valid; `ptr` is freed via `LocalFree`.
    unsafe { ConvertSidToStringSidW(sid, &mut ptr) }.ok()?;
    let text = unsafe { ptr.to_string() }.ok();
    // SAFETY: `ptr` was allocated by `ConvertSidToStringSidW`.
    unsafe { LocalFree(Some(HLOCAL(ptr.0.cast()))) };
    text
}

pub fn usage() -> ExitCode {
    eprintln!(
        "Использование: proxyswitch-svc service | console | off [--notify] | status | check-off | check-boot | release-boot | check-config | import-settings <путь> [--owner-sid <SID>]"
    );
    ExitCode::from(2)
}

/// Re-enables the adapters ProxySwitch disabled and removes its Hyper-V rules, as
/// `Disable-Proxy` does (`ProxySwitch.ps1:1062-1066`, `1116-1120`).
#[cfg(test)]
fn restore_system(state: &State) -> Vec<&'static str> {
    let mut errors = happ::enable_disabled_adapters(&state.disabled_adapters);
    if !state.hyper_v_rules.is_empty() {
        errors.extend(hyperv::remove_recorded_vm_blocks(&state.hyper_v_rules));
    }
    errors.dedup();
    errors
}

/// A PowerShell single-quoted literal for a plain name; anything else is refused rather than
/// escaped.
pub(crate) fn quoted(name: &str) -> Option<String> {
    let plain = !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._-()".contains(&b));
    plain.then(|| format!("'{name}'"))
}

pub(crate) fn powershell(script: &str) -> bool {
    powershell_output(script).is_some()
}

fn drain_pipe_with_cap<R: std::io::Read>(mut pipe_reader: R, max_bytes: usize) -> Vec<u8> {
    let mut captured_bytes = Vec::new();
    let mut read_chunk = [0u8; 4096];
    loop {
        match pipe_reader.read(&mut read_chunk) {
            Ok(0) => break,
            Ok(bytes_read) => {
                let remaining_capacity = max_bytes.saturating_sub(captured_bytes.len());
                if remaining_capacity > 0 {
                    let bytes_to_keep = bytes_read.min(remaining_capacity);
                    captured_bytes.extend_from_slice(&read_chunk[..bytes_to_keep]);
                }
            }
            Err(read_error) if read_error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    captured_bytes
}

fn wait_child_and_capture_stdout(
    mut child: std::process::Child,
    timeout: Duration,
    max_bytes: usize,
) -> Option<String> {
    let stdout_reader_thread = child.stdout.take().map(|child_stdout| {
        std::thread::spawn(move || drain_pipe_with_cap(child_stdout, max_bytes))
    });
    match engine::wait(&mut child, timeout) {
        Some(exit_status) if exit_status.success() => {
            let captured_bytes = stdout_reader_thread
                .and_then(|reader_thread| reader_thread.join().ok())
                .unwrap_or_default();
            Some(String::from_utf8_lossy(&captured_bytes).into_owned())
        }
        Some(_) => None,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            None
        }
    }
}

pub(crate) fn powershell_output(script: &str) -> Option<String> {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let exe = format!(r"{system_root}\System32\WindowsPowerShell\v1.0\powershell.exe");
    let child = Command::new(exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        // Under PowerShell 7 this names its modules, which 5.1 finds first and cannot load.
        .env_remove("PSModulePath")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW.0)
        .spawn();
    let Ok(child) = child else { return None };
    wait_child_and_capture_stdout(child, CHILD_TIMEOUT, MAX_CHILD_PIPE_BYTES)
}

fn show(text: &str, warning: bool) {
    let text: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let title: Vec<u16> = "Proxy Switch".encode_utf16().chain([0]).collect();
    let icon = if warning {
        MB_ICONWARNING
    } else {
        MB_ICONINFORMATION
    };
    // SAFETY: both strings are NUL-terminated and live through the call.
    unsafe {
        MessageBoxW(
            None,
            PCWSTR(text.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_OK | icon,
        )
    };
}

fn now() -> Millis {
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    since_epoch.as_millis() as Millis
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_recovery_message_names_each_failed_step_and_the_manual_recovery_tool() {
        assert_eq!(
            partial_message(&[
                "остановить службу ProxySwitchSvc",
                "удалить фильтры WFP ProxySwitch"
            ]),
            "Восстановление выполнено частично. Не удалось: остановить службу ProxySwitchSvc, удалить фильтры WFP ProxySwitch. Повторите Restore.vbs после устранения причины."
        );
    }

    #[test]
    fn only_plain_names_reach_powershell() {
        assert_eq!(quoted("happ-xray").as_deref(), Some("'happ-xray'"));
        assert_eq!(quoted("Ethernet (2)").as_deref(), Some("'Ethernet (2)'"));
        for bad in [
            "",
            "a'; Remove-Item C:\\ -Recurse; '",
            "a\u{2019}b",
            "x$(calc)",
            &"a".repeat(129),
        ] {
            assert_eq!(quoted(bad), None, "{bad}");
        }
    }

    #[test]
    fn standalone_off_requires_durable_intent_and_a_stopped_owner() {
        let dir =
            std::env::temp_dir().join(format!("proxyswitch-prepare-off-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let mut on = State::off(None, 1);
        on.desired = proxyswitch_core::ipc::Desired::Normal;
        state::save(&path, &on).unwrap();
        std::fs::create_dir(dir.join("state.json.tmp")).unwrap();
        assert_eq!(
            prepare_off(&path, 2, || panic!("must not stop")),
            Err(PrepareError::State)
        );
        assert_eq!(state::load(&path), Loaded::Ok(on.clone()));
        std::fs::remove_dir(dir.join("state.json.tmp")).unwrap();
        assert_eq!(
            prepare_off(&path, 3, || Err("SCM timeout".into())),
            Err(PrepareError::Stop)
        );

        state::save(&path, &on).unwrap();
        let (saved, was_running, session_was_on) = prepare_off(&path, 4, || {
            let Loaded::Ok(before_stop) = state::load(&path) else {
                panic!("saved Off")
            };
            assert_eq!(before_stop.desired, proxyswitch_core::ipc::Desired::Off);
            on.disabled_adapters.push("happ-xray".into());
            state::save(&path, &on).unwrap();
            Ok(true)
        })
        .unwrap();
        assert!(was_running && session_was_on);
        assert_eq!(saved.desired, proxyswitch_core::ipc::Desired::Off);
        assert_eq!(saved.disabled_adapters, ["happ-xray"]);
        assert_eq!(state::load(&path), Loaded::Ok(saved));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn nothing_to_restore_runs_nothing() {
        assert!(restore_system(&State::off(None, 0)).is_empty());
        let foreign = State {
            hyper_v_rules: vec!["SomeoneElse-rule".into()],
            ..State::off(None, 0)
        };
        assert_eq!(restore_system(&foreign), ["удалить правило Hyper-V"]);
    }

    #[test]
    fn offline_recovery_releases_only_with_a_confirmed_inactive_owner() {
        assert_eq!(
            offline_recovery(None, Ok(Loaded::Missing), true, 0),
            Err(NEED_DISABLED_SERVICE)
        );
        let mut old = State::off(None, 0);
        old.disabled_adapters.push("happ-xray".into());
        let (known, warnings) = offline_recovery(
            Some(scm::OfflineOwner::DisabledAndStopped),
            Ok(Loaded::Ok(old.clone())),
            false,
            1,
        )
        .unwrap();
        assert_eq!(known, old);
        assert_eq!(warnings, [OFF_NOT_SAVED]);
        let (_, warnings) = offline_recovery(
            Some(scm::OfflineOwner::DisabledAndStopped),
            Ok(Loaded::Damaged),
            true,
            1,
        )
        .unwrap();
        assert_eq!(warnings, [LOST_RECOVERY_RECORDS, OFF_NOT_SAVED]);
        let (_, warnings) = offline_recovery(
            Some(scm::OfflineOwner::Absent),
            Ok(Loaded::Missing),
            true,
            1,
        )
        .unwrap();
        assert_eq!(warnings, [LOST_RECOVERY_RECORDS]);
        let (_, warnings) = offline_recovery(
            Some(scm::OfflineOwner::Absent),
            Ok(Loaded::Missing),
            false,
            1,
        )
        .unwrap();
        assert!(warnings.is_empty());
    }

    #[test]
    fn powershell_output_drains_large_stdout_concurrently_with_cap() {
        let output = powershell_output("[Console]::Out.Write('x' * 300000)").unwrap();
        assert_eq!(output.len(), MAX_CHILD_PIPE_BYTES);
        assert!(output.bytes().all(|byte| byte == b'x'));
    }
}
