//! Async runtime driving `core::supervisor` and executing effects (task 3.9).

use crate::engine::{RunningEngine, SignalEvent, VerifiedEngineBinaries};
use crate::ipc_server::{ServiceRequest, encode_snapshot_event, spawn_ipc_server};
use crate::power::{PowerSignal, SleepGuard, WakeDecision};
use crate::profiles::{self, ProfileUpdate};
use crate::state::{Loaded, State, Store};
use crate::wfp::DynamicSession;
use crate::{
    commands, dhcp, engine, happ, hyperv, netwatch, paths, probe, secret_store, state, wfp,
};
use proxyswitch_core::Millis;
use proxyswitch_core::engine_config;
use proxyswitch_core::happ as core_happ;
use proxyswitch_core::ipc::{
    CODE_INVALID_REQUEST, ClientEvent, Command as IpcCommand, Desired, PIPE_NAME, PasswordChange,
    Protection, Reply, Response, SettingsSummary, Tunnel,
};
use proxyswitch_core::journal::{self, Event, RestartReason};
use proxyswitch_core::secret::ZeroizingBytes;
use proxyswitch_core::settings::Machine;
use proxyswitch_core::supervisor::{
    BasePolicy, Command as SvCommand, Effect, Engine as SvEngine, Input, Outcome, Supervisor,
};
use proxyswitch_core::uplink;
use proxyswitch_core::win::job;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, broadcast, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use windows::core::GUID;

const MAX_REMEMBERED_REPLIES: usize = 64;
const DEFERRED_CONSOLE_WAKE_MS: u64 = 1_500;
const DUPLICATE_WAKE_SUPPRESS_WINDOW: Duration = Duration::from_secs(3);

enum JournalWrite {
    Event {
        event: Event,
        seconds: f64,
        utc: Millis,
    },
    Restart {
        reason: RestartReason,
        utc: Millis,
    },
    ProbeFailure {
        endpoint: String,
        reason: String,
        seconds: f64,
        utc: Millis,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DnsRefreshTrigger {
    Wake,
    Failover,
}

struct DnsRefreshResult {
    trigger: DnsRefreshTrigger,
    settings_version: u64,
    profile_name: String,
    lookup: Result<Vec<Ipv4Addr>, String>,
}

fn spawn_background_dns_refresh(
    trigger: DnsRefreshTrigger,
    machine: &Machine,
    is_protected: bool,
    tx: mpsc::Sender<DnsRefreshResult>,
    cancel: CancellationToken,
) -> bool {
    let Some(domain_host) = profiles::active_domain_host(machine) else {
        return false;
    };
    let settings_version = machine.settings_version;
    let profile_name = machine.profiles.active.clone();
    tokio::spawn(async move {
        let lookup = tokio::select! {
            _ = cancel.cancelled() => return,
            result = profiles::lookup_domain_ips(&domain_host, is_protected) => result,
        };
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(DnsRefreshResult {
                trigger,
                settings_version,
                profile_name,
                lookup,
            })
            .await;
    });
    true
}

async fn read_retry_deadline_async(retry_file: Option<std::path::PathBuf>) -> Option<Millis> {
    let file = retry_file?;
    tokio::task::spawn_blocking(move || {
        std::fs::read_to_string(file)
            .ok()?
            .trim()
            .parse::<Millis>()
            .ok()
    })
    .await
    .ok()
    .flatten()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirectCmdKind {
    SetTsubasa,
    SelectProfile,
    SaveProfile,
    DeleteProfile,
    SaveBypassDomains,
    SaveSettings,
    SetPassword,
    MigratePassword,
    Journal,
}

fn direct_cmd_kind(cmd: &IpcCommand) -> Option<DirectCmdKind> {
    match cmd {
        IpcCommand::SetTsubasa { .. } => Some(DirectCmdKind::SetTsubasa),
        IpcCommand::SelectProfile { .. } => Some(DirectCmdKind::SelectProfile),
        IpcCommand::SaveProfile { .. } => Some(DirectCmdKind::SaveProfile),
        IpcCommand::DeleteProfile { .. } => Some(DirectCmdKind::DeleteProfile),
        IpcCommand::SaveBypassDomains { .. } => Some(DirectCmdKind::SaveBypassDomains),
        IpcCommand::SaveSettings { .. } => Some(DirectCmdKind::SaveSettings),
        IpcCommand::SetPassword { .. } => Some(DirectCmdKind::SetPassword),
        IpcCommand::MigratePassword { .. } => Some(DirectCmdKind::MigratePassword),
        IpcCommand::Journal { .. } => Some(DirectCmdKind::Journal),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Service,
    WindowsShutdown,
}

pub fn run_console() -> Result<(), String> {
    let (stop_tx, stop_rx) = oneshot::channel();
    let (_power_tx, power_rx) = mpsc::unbounded_channel::<PowerSignal>();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("Не удалось создать runtime: {e}"))?;
    rt.block_on(async move {
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = stop_tx.send(StopReason::Service);
        });
        run_loop(stop_rx, power_rx, Arc::new(SleepGuard::default())).await
    })
}

pub(crate) async fn run_loop(
    mut stop_rx: oneshot::Receiver<StopReason>,
    mut power_rx: mpsc::UnboundedReceiver<PowerSignal>,
    sleep_guard: Arc<SleepGuard>,
) -> Result<(), String> {
    job::enter_process().map_err(|e| format!("Не удалось создать Job Object службы: {e}"))?;

    let mut machine = load_or_bootstrap_machine()?;
    let http_client = probe::build_client()?;

    let state_path = paths::state_file();
    let loaded = state::try_load(&state_path)
        .map_err(|e| format!("Не удалось прочитать состояние ProxySwitch: {e}"))?;
    let wfp_state =
        wfp::policy_state().map_err(|e| format!("Не удалось проверить состояние WFP: {e}"))?;
    let policy = if wfp_state.paused {
        BasePolicy::Paused
    } else if wfp_state.base_complete {
        BasePolicy::Complete
    } else if wfp_state.has_block {
        BasePolicy::Partial
    } else if wfp_state.any_objects {
        BasePolicy::Remnants
    } else if matches!(&loaded, Loaded::Damaged) || matches!(&loaded, Loaded::Ok(s) if s.boot_armed)
    {
        BasePolicy::MissingArmed
    } else {
        BasePolicy::Absent
    };
    let disk_state = match &loaded {
        Loaded::Ok(s) => s.clone(),
        _ => State::off(None, now_ms()),
    };
    let restore_pending =
        disk_state.needs_restore() || (wfp_state.paused && !disk_state.boot_armed);
    let persisted = match &loaded {
        Loaded::Ok(s) => s.persisted(),
        _ => None,
    };

    let summary = make_summary(&machine);
    let max_retry = machine.settings.as_ref().map_or(30, |s| s.max_retry_delay);
    let mut sv = Supervisor::new(summary, max_retry);

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<ServiceRequest>(64);
    let (bcast_tx, _) = broadcast::channel::<Arc<[u8]>>(64);
    let shutdown = CancellationToken::new();
    spawn_ipc_server(
        PIPE_NAME.to_owned(),
        machine.owner_sid.clone(),
        cmd_tx,
        bcast_tx.clone(),
        shutdown.clone(),
    )
    .map_err(|e| format!("Не удалось запустить IPC-сервер: {e}"))?;

    let (net_raw_tx, net_raw_rx) = mpsc::channel::<()>(64);
    let _net_watcher = match netwatch::NetWatcher::start(net_raw_tx) {
        Ok(watcher) => Some(watcher),
        Err(watcher_error) => {
            eprintln!("ProxySwitchSvc: failed to start network change watcher: {watcher_error}");
            None
        }
    };
    let mut net_changes = netwatch::notifications(net_raw_rx, netwatch::DEBOUNCE_QUIET);

    let (op_tx, mut op_rx) = mpsc::channel::<(u64, Outcome)>(32);
    let (timer_tx, mut timer_rx) = mpsc::channel::<u64>(32);
    let (dns_refresh_tx, mut dns_refresh_rx) = mpsc::channel::<DnsRefreshResult>(4);
    let (engine_exit_tx, mut engine_exit_rx) = mpsc::unbounded_channel::<u32>();
    let (journal_tx, mut journal_rx) = mpsc::unbounded_channel::<JournalWrite>();
    let journal_writer_task = tokio::task::spawn_blocking(move || {
        let mut writer = journal::JournalWriter::new(paths::journal_file());
        while let Some(entry) = journal_rx.blocking_recv() {
            match entry {
                JournalWrite::Event {
                    event,
                    seconds,
                    utc,
                } => {
                    let _ = writer.append(event, seconds, utc);
                }
                JournalWrite::Restart { reason, utc } => {
                    let _ = writer.append_restart(reason, utc);
                }
                JournalWrite::ProbeFailure {
                    endpoint,
                    reason,
                    seconds,
                    utc,
                } => {
                    let _ = writer.append_probe_failure(&endpoint, &reason, seconds, utc);
                }
            }
        }
    });

    let rt_ctx = Arc::new(RuntimeCtx {
        sleep_guard,
        owner_sid: machine.owner_sid.clone(),
        machine: StdMutex::new(machine.clone()),
        state: Store::new(state_path, disk_state),
        session: StdMutex::new(None),
        permits: StdMutex::new(PermitKeys::default()),
        engine: AsyncMutex::new(None),
        engine_exit_tx,
        engine_exit_cancel: StdMutex::new(None),
        effect_lock: AsyncMutex::new(()),
        dhcp: dhcp::DhcpTracker::default(),
        http_client,
        last_happ_ip: StdMutex::new(None),
        sing_box_app_id: StdMutex::new(None),
        verified_engine_binaries: StdMutex::new(None),
        journal_tx: StdMutex::new(Some(journal_tx)),
    });
    let warmup_ctx = Arc::clone(&rt_ctx);
    tokio::task::spawn_blocking(move || {
        if let Ok(exe_path) = paths::sing_box() {
            let _ = warmup_ctx.ensure_verified_engine_binaries(&exe_path);
        }
    });

    let mut active_op_cancel = CancellationToken::new();
    let mut dns_refresh_cancel = CancellationToken::new();
    let mut dns_refresh_in_flight = false;
    let mut pending_wake_dns_refresh = false;
    let mut console_retry_at = None;
    let mut last_sealed_wake_at: Option<Instant> = None;
    let mut pending_cmd_replies: HashMap<u64, oneshot::Sender<Response>> = HashMap::new();
    let mut non_sv_replies: VecDeque<(u64, DirectCmdKind, Response)> = VecDeque::new();
    let mut visited_failover_ips: HashSet<Ipv4Addr> = HashSet::new();
    let mut last_doh_failover: Option<(Instant, bool)> = None;

    let start_effects = rt_ctx.handle(
        &mut sv,
        Input::Start {
            saved: persisted,
            policy,
            restore_pending,
        },
    );
    execute_effects(
        start_effects,
        &rt_ctx,
        &mut pending_cmd_replies,
        &bcast_tx,
        &op_tx,
        &timer_tx,
        &mut active_op_cancel,
    )
    .await;

    let reason = loop {
        tokio::select! {
            biased;
            result = &mut stop_rx => break result.unwrap_or(StopReason::Service),
            Some(power_signal) = next_power_signal(&mut power_rx, console_retry_at) => {
                console_retry_at = None;
                let input = match power_signal {
                    PowerSignal::Suspend => {
                        last_sealed_wake_at = None;
                        Input::Suspending
                    }
                    PowerSignal::ResumeAutomatic | PowerSignal::ResumeSuspend => {
                        match rt_ctx.sleep_guard.resume(&active_op_cancel) {
                            WakeDecision::DeferUntilConsole => {
                                console_retry_at = Some(
                                    tokio::time::Instant::now() + Duration::from_millis(DEFERRED_CONSOLE_WAKE_MS)
                                );
                                continue;
                            }
                            WakeDecision::FromSealedSleep { restore_manual_off } => {
                                last_sealed_wake_at = Some(Instant::now());
                                spawn_wake_cleanup(now_ms());
                                Input::WakeFromSealedSleep { restore_manual_off }
                            }
                            WakeDecision::AlreadyAwake => {
                                if last_sealed_wake_at.is_some_and(|at| at.elapsed() < DUPLICATE_WAKE_SUPPRESS_WINDOW) {
                                    continue;
                                }
                                Input::Resumed
                            }
                        }
                    }
                };
                if matches!(input, Input::Suspending) {
                    dns_refresh_cancel.cancel();
                    dns_refresh_cancel = CancellationToken::new();
                    dns_refresh_in_flight = false;
                    pending_wake_dns_refresh = false;
                }
                let should_refresh_after_wake = matches!(
                    input,
                    Input::WakeFromSealedSleep {
                        restore_manual_off: false
                    } | Input::Resumed
                );
                let fx = rt_ctx.handle(&mut sv, input);
                if should_refresh_after_wake && sv.desired() != Desired::Off {
                    visited_failover_ips.clear();
                    last_doh_failover = None;
                    dns_refresh_cancel.cancel();
                    dns_refresh_cancel = CancellationToken::new();
                    dns_refresh_in_flight = false;
                    pending_wake_dns_refresh = profiles::active_domain_host(&machine).is_some();
                }
                execute_effects(fx, &rt_ctx, &mut pending_cmd_replies, &bcast_tx,
                    &op_tx, &timer_tx, &mut active_op_cancel).await;
            }
            Some(req) = cmd_rx.recv() => {
                match req.cmd {
                    IpcCommand::Connect { mode } => {
                        visited_failover_ips.clear();
                        last_doh_failover = None;
                        dns_refresh_cancel.cancel();
                        dns_refresh_cancel = CancellationToken::new();
                        dns_refresh_in_flight = false;
                        pending_wake_dns_refresh = false;
                        let mut fx = Vec::new();
                        if sv.desired() == Desired::Off && sv.snapshot().protection == Protection::Absent {
                            match profiles::refresh_active_address(&mut machine, &paths::settings_file()).await {
                                Ok(true) => {
                                    *rt_ctx.machine.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = machine.clone();
                                    fx = rt_ctx.handle(&mut sv, settings_input(&machine));
                                }
                                Ok(false) => {}
                                Err(error) => {
                                    let _ = req.reply.send(Response::err(req.id, CODE_INVALID_REQUEST, error));
                                    continue;
                                }
                            }
                        }
                        pending_cmd_replies.insert(req.id, req.reply);
                        fx.extend(rt_ctx.handle(&mut sv,
                            Input::Command {
                                id: req.id,
                                command: SvCommand::Connect(mode),
                            },
                        ));
                        execute_effects(
                            fx,
                            &rt_ctx,
                            &mut pending_cmd_replies,
                            &bcast_tx,
                            &op_tx,
                            &timer_tx,
                            &mut active_op_cancel,
                        )
                        .await;
                    }
                    IpcCommand::Disconnect => {
                        visited_failover_ips.clear();
                        last_doh_failover = None;
                        dns_refresh_cancel.cancel();
                        dns_refresh_cancel = CancellationToken::new();
                        dns_refresh_in_flight = false;
                        pending_wake_dns_refresh = false;
                        pending_cmd_replies.insert(req.id, req.reply);
                        let fx = rt_ctx.handle(&mut sv,
                            Input::Command {
                                id: req.id,
                                command: SvCommand::Disconnect,
                            },
                        );
                        execute_effects(
                            fx,
                            &rt_ctx,
                            &mut pending_cmd_replies,
                            &bcast_tx,
                            &op_tx,
                            &timer_tx,
                            &mut active_op_cancel,
                        )
                        .await;
                    }
                    IpcCommand::Reconnect => {
                        visited_failover_ips.clear();
                        last_doh_failover = None;
                        dns_refresh_cancel.cancel();
                        dns_refresh_cancel = CancellationToken::new();
                        dns_refresh_in_flight = false;
                        pending_wake_dns_refresh = false;
                        pending_cmd_replies.insert(req.id, req.reply);
                        let fx = rt_ctx.handle(&mut sv,
                            Input::Command {
                                id: req.id,
                                command: SvCommand::Reconnect,
                            },
                        );
                        execute_effects(
                            fx,
                            &rt_ctx,
                            &mut pending_cmd_replies,
                            &bcast_tx,
                            &op_tx,
                            &timer_tx,
                            &mut active_op_cancel,
                        )
                        .await;
                    }
                    other => {
                        let cache_kind = direct_cmd_kind(&other);
                        if let Some(kind) = cache_kind
                            && let Some((_, _, cached)) = non_sv_replies
                                .iter()
                                .find(|(id, seen_kind, _)| *id == req.id && *seen_kind == kind)
                        {
                            let _ = req.reply.send(cached.clone());
                            continue;
                        }
                        let previous_version = machine.settings_version;
                        let resp = handle_direct_command(
                            req.id,
                            other,
                            &mut machine,
                            &mut sv,
                            &rt_ctx,
                            &mut pending_cmd_replies,
                            &bcast_tx,
                            &op_tx,
                            &timer_tx,
                            &mut active_op_cancel,
                        )
                        .await;
                        if previous_version != machine.settings_version && matches!(
                            cache_kind,
                            Some(
                                DirectCmdKind::SelectProfile
                                    | DirectCmdKind::SetTsubasa
                                    | DirectCmdKind::SaveProfile
                                    | DirectCmdKind::SaveSettings
                            )
                        ) {
                            visited_failover_ips.clear();
                            last_doh_failover = None;
                            dns_refresh_cancel.cancel();
                            dns_refresh_cancel = CancellationToken::new();
                            dns_refresh_in_flight = false;
                            pending_wake_dns_refresh = false;
                        }
                        if let Some(kind) = cache_kind {
                            if non_sv_replies.len() == MAX_REMEMBERED_REPLIES {
                                non_sv_replies.pop_front();
                            }
                            non_sv_replies.push_back((req.id, kind, resp.clone()));
                        }
                        let _ = req.reply.send(resp);
                    }
                }
            }
            Some((op, outcome)) = op_rx.recv() => {
                let observed_uplink_ready =
                    matches!(&outcome, Outcome::Observed { uplink: Ok(_), .. });
                let probe_failed = matches!(&outcome, Outcome::Probed(None));
                let started_pid = match &outcome {
                    Outcome::Started(Ok(engine)) => Some(engine.pid),
                    _ => None,
                };
                let mut fx = rt_ctx.handle(&mut sv, Input::Done { op, outcome });
                let current_snapshot = sv.snapshot();
                if matches!(current_snapshot.tunnel, Tunnel::Verified { .. })
                    || current_snapshot.desired == Desired::Off
                {
                    visited_failover_ips.clear();
                    last_doh_failover = None;
                    if current_snapshot.desired == Desired::Off {
                        pending_wake_dns_refresh = false;
                    }
                } else if probe_failed && matches!(current_snapshot.tunnel, Tunnel::Retrying { .. }) {
                    if let Some((next_ip, cached_pool)) =
                        profiles::next_cached_failover_ip(&machine, &mut visited_failover_ips)
                    {
                        if let Ok(true) = profiles::persist_active_addresses_async(
                            &mut machine,
                            &paths::settings_file(),
                            next_ip,
                            &cached_pool,
                        )
                        .await
                        {
                            *rt_ctx
                                .machine
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner()) = machine.clone();
                            fx.extend(rt_ctx.handle(&mut sv, settings_input(&machine)));
                        }
                    } else if !dns_refresh_in_flight
                        && profiles::can_retry_doh_failover(last_doh_failover, Instant::now())
                    {
                        dns_refresh_in_flight = spawn_background_dns_refresh(
                            DnsRefreshTrigger::Failover,
                            &machine,
                            current_snapshot.protection != Protection::Absent,
                            dns_refresh_tx.clone(),
                            dns_refresh_cancel.clone(),
                        );
                    }
                }
                if observed_uplink_ready
                    && pending_wake_dns_refresh
                    && !dns_refresh_in_flight
                    && current_snapshot.desired != Desired::Off
                {
                    pending_wake_dns_refresh = false;
                    dns_refresh_in_flight = spawn_background_dns_refresh(
                        DnsRefreshTrigger::Wake,
                        &machine,
                        current_snapshot.protection != Protection::Absent,
                        dns_refresh_tx.clone(),
                        dns_refresh_cancel.clone(),
                    );
                }
                if let Some(pid) = started_pid
                    && sv.snapshot().engine == Some(pid)
                    && let Some(engine) = rt_ctx.engine.lock().await.as_ref()
                    && engine.pid == pid
                {
                    rt_ctx.watch_engine_exit(engine);
                }
                execute_effects(
                    fx,
                    &rt_ctx,
                    &mut pending_cmd_replies,
                    &bcast_tx,
                    &op_tx,
                    &timer_tx,
                    &mut active_op_cancel,
                )
                .await;
            }
            Some(refresh) = dns_refresh_rx.recv() => {
                dns_refresh_in_flight = false;
                if refresh.trigger == DnsRefreshTrigger::Failover {
                    last_doh_failover = Some((Instant::now(), refresh.lookup.is_ok()));
                }
                if let Ok(fresh_ips) = refresh.lookup
                    && machine.settings_version == refresh.settings_version
                    && machine.profiles.active == refresh.profile_name
                    && sv.desired() != Desired::Off
                {
                    let changed = match refresh.trigger {
                        DnsRefreshTrigger::Wake => {
                            profiles::apply_wake_resolved_ips(
                                &mut machine,
                                &paths::settings_file(),
                                &fresh_ips,
                            )
                            .await
                        }
                        DnsRefreshTrigger::Failover => {
                            profiles::apply_failover_resolved_ips(
                                &mut machine,
                                &paths::settings_file(),
                                &fresh_ips,
                                &visited_failover_ips,
                            )
                            .await
                        }
                    };
                    if let Ok(true) = changed {
                        *rt_ctx
                            .machine
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = machine.clone();
                        let fx = rt_ctx.handle(&mut sv, settings_input(&machine));
                        execute_effects(
                            fx,
                            &rt_ctx,
                            &mut pending_cmd_replies,
                            &bcast_tx,
                            &op_tx,
                            &timer_tx,
                            &mut active_op_cancel,
                        )
                        .await;
                    }
                }
            }
            Some(op) = timer_rx.recv() => {
                let fx = rt_ctx.handle(&mut sv, Input::Timer { op });
                execute_effects(
                    fx,
                    &rt_ctx,
                    &mut pending_cmd_replies,
                    &bcast_tx,
                    &op_tx,
                    &timer_tx,
                    &mut active_op_cancel,
                )
                .await;
            }
            Some(()) = net_changes.recv() => {
                let fx = rt_ctx.handle(&mut sv, Input::NetworkChanged);
                execute_effects(
                    fx,
                    &rt_ctx,
                    &mut pending_cmd_replies,
                    &bcast_tx,
                    &op_tx,
                    &timer_tx,
                    &mut active_op_cancel,
                )
                .await;
            }
            Some(exited_pid) = engine_exit_rx.recv() => {
                let should_report_exit = {
                    let mut guard = rt_ctx.engine.lock().await;
                    if let Some(eng) = guard.as_mut()
                        && eng.pid == exited_pid
                        && eng.try_wait_exited().is_some()
                    {
                        *guard = None;
                        true
                    } else {
                        false
                    }
                };
                if should_report_exit {
                    let fx = rt_ctx.handle(&mut sv, Input::EngineExited { pid: exited_pid });
                    execute_effects(
                        fx,
                        &rt_ctx,
                        &mut pending_cmd_replies,
                        &bcast_tx,
                        &op_tx,
                        &timer_tx,
                        &mut active_op_cancel,
                    )
                    .await;
                }
            }
        }
    };

    active_op_cancel.cancel();
    dns_refresh_cancel.cancel();
    shutdown.cancel();
    let _effect_guard = if reason == StopReason::WindowsShutdown {
        Some(rt_ctx.effect_lock.lock().await)
    } else {
        tokio::time::timeout(Duration::from_secs(5), rt_ctx.effect_lock.lock())
            .await
            .ok()
    };
    let armed = if reason == StopReason::WindowsShutdown {
        wfp::seal_for_power_transition()
            .map_err(|e| format!("Не удалось закрыть сеть перед выключением Windows: {e}"))
    } else {
        Ok(())
    };
    rt_ctx.revoke_tun_permits();
    let _ = tokio::time::timeout(Duration::from_secs(12), rt_ctx.stop_engine()).await;
    rt_ctx.close_dynamic_session();
    rt_ctx.close_journal_writer();
    let _ = tokio::time::timeout(Duration::from_millis(500), journal_writer_task).await;
    armed
}

async fn next_power_signal(
    events: &mut mpsc::UnboundedReceiver<PowerSignal>,
    console_retry_at: Option<tokio::time::Instant>,
) -> Option<PowerSignal> {
    let Some(deadline) = console_retry_at else {
        return events.recv().await;
    };
    tokio::select! {
        biased;
        signal = events.recv() => signal,
        _ = tokio::time::sleep_until(deadline) => Some(PowerSignal::ResumeAutomatic),
    }
}

#[derive(Default)]
struct PermitKeys {
    endpoints: Vec<GUID>,
    tun: Vec<GUID>,
}

fn replace_permits(
    keys: &mut Vec<GUID>,
    change: impl FnOnce(&[GUID]) -> windows::core::Result<Vec<GUID>>,
) -> windows::core::Result<()> {
    *keys = change(keys)?;
    Ok(())
}

struct RuntimeCtx {
    sleep_guard: Arc<SleepGuard>,
    owner_sid: String,
    machine: StdMutex<Machine>,
    state: Store,
    session: StdMutex<Option<DynamicSession>>,
    permits: StdMutex<PermitKeys>,
    engine: AsyncMutex<Option<RunningEngine>>,
    engine_exit_tx: mpsc::UnboundedSender<u32>,
    engine_exit_cancel: StdMutex<Option<SignalEvent>>,
    effect_lock: AsyncMutex<()>,
    dhcp: dhcp::DhcpTracker,
    http_client: reqwest::Client,
    last_happ_ip: StdMutex<Option<Ipv4Addr>>,
    sing_box_app_id: StdMutex<Option<(String, Vec<u8>)>>,
    verified_engine_binaries: StdMutex<Option<VerifiedEngineBinaries>>,
    journal_tx: StdMutex<Option<mpsc::UnboundedSender<JournalWrite>>>,
}

impl RuntimeCtx {
    fn handle(&self, sv: &mut Supervisor, input: Input) -> Vec<Effect> {
        let now = now_ms();
        sv.handle(input, now, |intent| {
            self.state.save_intent(intent, now)
                .map_err(|e| format!("Не удалось сохранить состояние ProxySwitch. Проверьте доступ к диску и повторите действие. {e}"))
        })
    }

    fn enqueue_journal(&self, entry: JournalWrite) {
        if let Some(sender) = self
            .journal_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
        {
            let _ = sender.send(entry);
        }
    }

    fn close_journal_writer(&self) {
        let _ = self
            .journal_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
    }

    fn cancel_engine_exit_watcher(&self) {
        if let Some(cancel_event) = self
            .engine_exit_cancel
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            let _ = cancel_event.signal();
        }
    }

    fn watch_engine_exit(&self, started: &RunningEngine) {
        self.cancel_engine_exit_watcher();
        let Ok(cancel_event) = SignalEvent::create_manual_reset() else {
            return;
        };
        let (Some(process_handle), Ok(cancel_handle)) =
            (started.duplicate_wait_handle(), cancel_event.duplicate())
        else {
            return;
        };
        *self
            .engine_exit_cancel
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(cancel_event);
        let pid = started.pid;
        let exit_tx = self.engine_exit_tx.clone();
        tokio::task::spawn_blocking(move || {
            if engine::wait_for_process_exit_or_cancel(process_handle, cancel_handle) {
                let _ = exit_tx.send(pid);
            }
        });
    }

    fn ensure_verified_engine_binaries(&self, exe_path: &Path) -> Result<(), String> {
        if let Ok(current_stamp) = engine::read_engine_binary_stamp(exe_path)
            && self
                .verified_engine_binaries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_ref()
                .is_some_and(|cached| *cached == current_stamp)
        {
            return Ok(());
        }
        let verified_stamp = engine::verify_installed_engine_binaries(exe_path)?;
        *self
            .verified_engine_binaries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(verified_stamp);
        Ok(())
    }

    fn cached_sing_box_app_id(&self, sing_box_path: &str) -> Result<Vec<u8>, String> {
        if let Some((cached_path, cached_id)) = self
            .sing_box_app_id
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            && cached_path == sing_box_path
        {
            return Ok(cached_id.clone());
        }
        let resolved = wfp::app_id(sing_box_path)
            .map_err(|e| format!("Не удалось получить AppId sing-box: {e}"))?;
        *self
            .sing_box_app_id
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some((sing_box_path.to_owned(), resolved.clone()));
        Ok(resolved)
    }

    fn revoke_tun_permits(&self) {
        let session_guard = self
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(session) = session_guard.as_ref() else {
            return;
        };
        let mut keys = self
            .permits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !keys.tun.is_empty() {
            let _ = replace_permits(&mut keys.tun, |old| session.change(old, &[]));
        }
    }

    fn close_dynamic_session(&self) {
        *self
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        *self
            .permits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = PermitKeys::default();
    }

    async fn stop_engine(&self) -> Result<(), String> {
        self.cancel_engine_exit_watcher();
        let Some(mut engine) = self.engine.lock().await.take() else {
            return Ok(());
        };
        let (engine, stopped) = tokio::task::spawn_blocking(move || {
            let stopped = engine.stop();
            (engine, stopped)
        })
        .await
        .map_err(|e| format!("Сбой остановки движка: {e}"))?;
        if stopped.is_err() {
            *self.engine.lock().await = Some(engine);
        }
        stopped
    }

    fn mask(&self, message: String) -> String {
        let ip = *self
            .last_happ_ip
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        core_happ::mask_node(&message, ip)
    }

    fn check_happ(&self) -> Result<proxyswitch_core::supervisor::HappNode, String> {
        let settings = self
            .machine
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .settings
            .clone()
            .ok_or_else(|| proxyswitch_core::settings::ERR_HOST.to_owned())?;
        let node = happ::assert_ready(
            &self.owner_sid,
            &settings.happ_path,
            settings.happ_port,
            &paths::precheck_file(),
            settings.proxy_host,
        )
        .map_err(|e| self.mask(e))?;
        *self
            .last_happ_ip
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(node.ip);
        Ok(node)
    }
}

async fn persist_machine(updated: Machine) -> Result<Machine, String> {
    tokio::task::spawn_blocking(move || {
        secret_store::save_machine(&paths::settings_file(), &updated).map(|()| updated)
    })
    .await
    .map_err(|error| error.to_string())?
    .map_err(|error| error.to_string())
}

#[allow(clippy::too_many_arguments)]
async fn handle_direct_command(
    id: u64,
    cmd: IpcCommand,
    machine: &mut Machine,
    sv: &mut Supervisor,
    rt_ctx: &Arc<RuntimeCtx>,
    pending_cmd_replies: &mut HashMap<u64, oneshot::Sender<Response>>,
    bcast_tx: &broadcast::Sender<Arc<[u8]>>,
    op_tx: &mpsc::Sender<(u64, Outcome)>,
    timer_tx: &mpsc::Sender<u64>,
    active_op_cancel: &mut CancellationToken,
) -> Response {
    let off_and_absent =
        sv.desired() == Desired::Off && sv.snapshot().protection == Protection::Absent;
    let clears_password = matches!(
        &cmd,
        IpcCommand::SetPassword {
            password: PasswordChange::Delete
        } | IpcCommand::SaveProfile {
            password: Some(PasswordChange::Delete),
            ..
        }
    );
    let deletes_profile = matches!(&cmd, IpcCommand::DeleteProfile { .. });
    let returns_settings = deletes_profile || matches!(&cmd, IpcCommand::SaveBypassDomains { .. });
    let cmd = match cmd {
        IpcCommand::SetTsubasa { enabled, version } => {
            let Some(name) = machine.profiles.for_protocol(enabled) else {
                return Response::err(
                    id,
                    CODE_INVALID_REQUEST,
                    if enabled {
                        "Нужен профиль с адресом и паролем сервера Tsubasa."
                    } else {
                        "Добавьте в настройках профиль HTTP или SOCKS5."
                    },
                );
            };
            IpcCommand::SelectProfile {
                name: name.to_owned(),
                version,
            }
        }
        IpcCommand::SaveSettings { settings } if machine.profiles.selected().is_some() => {
            IpcCommand::SaveProfile {
                name: machine.profiles.active.clone(),
                settings,
                password: None,
                activate: true,
                version: machine.settings_version,
            }
        }
        other => other,
    };
    let updated = match cmd {
        IpcCommand::Hello { .. } => {
            return Response::ok(
                id,
                Reply::Hello {
                    v: proxyswitch_core::ipc::VERSION,
                },
            );
        }
        IpcCommand::GetSnapshot => {
            return Response::ok(
                id,
                Reply::Snapshot {
                    snapshot: Box::new(sv.snapshot()),
                },
            );
        }
        IpcCommand::GetSettings => {
            return Response::ok(
                id,
                Reply::Settings {
                    settings: profiles::public_settings(machine),
                },
            );
        }
        save @ (IpcCommand::SaveSettings { .. }
        | IpcCommand::SaveProfile { .. }
        | IpcCommand::SelectProfile { .. }) => {
            if let IpcCommand::SelectProfile { ref name, version } = save {
                if !sv.snapshot().can_select_proxy_profile() {
                    return Response::err(
                        id,
                        CODE_INVALID_REQUEST,
                        "Дождитесь завершения операции.",
                    );
                }
                if version != machine.settings_version {
                    return Response::err(
                        id,
                        CODE_INVALID_REQUEST,
                        "Список профилей изменился. Выберите профиль ещё раз.",
                    );
                }
                if name == &machine.profiles.active {
                    return Response::ok(id, Reply::Done);
                }
            } else if !off_and_absent {
                return Response::err(
                    id,
                    CODE_INVALID_REQUEST,
                    "Сначала отключите туннель, затем измените настройки.",
                );
            }
            let saves_profile = !matches!(save, IpcCommand::SaveSettings { .. });
            let result = match save {
                IpcCommand::SelectProfile { name, version } => {
                    profiles::select(
                        machine,
                        name,
                        version,
                        &paths::secret_file(),
                        off_and_absent,
                    )
                    .await
                }
                IpcCommand::SaveProfile {
                    name,
                    settings,
                    password,
                    activate,
                    version,
                } => {
                    profiles::update(
                        machine,
                        ProfileUpdate {
                            name,
                            fields: settings,
                            password,
                            activate,
                            version,
                        },
                        &paths::secret_file(),
                    )
                    .await
                }
                IpcCommand::SaveSettings { settings } => secret_store::update_settings(
                    &paths::settings_file(),
                    &machine.owner_sid,
                    &settings,
                ),
                _ => unreachable!(),
            };
            match result {
                Ok(updated) => {
                    if saves_profile {
                        persist_machine(updated).await
                    } else {
                        Ok(updated)
                    }
                }
                Err(error) => Err(error),
            }
        }
        IpcCommand::DeleteProfile { name, version } => {
            if !off_and_absent {
                return Response::err(
                    id,
                    CODE_INVALID_REQUEST,
                    "Сначала отключите туннель, затем измените настройки.",
                );
            }
            match profiles::delete(machine, &name, version) {
                Ok(updated) => persist_machine(updated).await,
                Err(error) => Err(error),
            }
        }
        IpcCommand::SaveBypassDomains { domains, version } => {
            if !sv.snapshot().can_save_bypass_domains() {
                return Response::err(id, CODE_INVALID_REQUEST, "Дождитесь завершения операции.");
            }
            if version != machine.settings_version {
                return Response::err(
                    id,
                    CODE_INVALID_REQUEST,
                    "Настройки изменились. Откройте исключения ещё раз.",
                );
            }
            let normalized = match proxyswitch_core::settings::normalize_bypass_domains(&domains) {
                Ok(domains) => domains,
                Err(error) => return Response::err(id, CODE_INVALID_REQUEST, error.to_string()),
            };
            if normalized == machine.bypass_domains {
                return Response::ok(
                    id,
                    Reply::Settings {
                        settings: profiles::public_settings(machine),
                    },
                );
            }
            match profiles::save_bypass_domains(machine, normalized, version) {
                Ok(updated) => persist_machine(updated).await,
                Err(error) => Err(error),
            }
        }
        IpcCommand::SetPassword { password } => {
            if !off_and_absent {
                return Response::err(
                    id,
                    CODE_INVALID_REQUEST,
                    "Сначала отключите туннель, затем измените настройки.",
                );
            }
            if machine
                .settings
                .as_ref()
                .is_some_and(|s| s.proxy_type == proxyswitch_core::settings::ProxyType::Tsubasa)
                && !matches!(&password, PasswordChange::Replace(p) if !p.expose().trim().is_empty())
            {
                return Response::err(id, CODE_INVALID_REQUEST, "Введите пароль Tsubasa.");
            }
            secret_store::update_password(
                machine,
                &paths::settings_file(),
                &paths::secret_file(),
                match &password {
                    PasswordChange::Replace(value) => Some(value),
                    PasswordChange::Delete => None,
                },
            )
        }
        IpcCommand::MigratePassword { value } => {
            if !off_and_absent {
                return Response::err(
                    id,
                    CODE_INVALID_REQUEST,
                    "Миграция пароля возможна только при выключенном туннеле.",
                );
            }
            if !machine.password_migration_pending {
                return Response::ok(id, Reply::Done);
            }
            secret_store::migrate_secret(&paths::secret_file(), &paths::settings_file(), &value)
        }
        IpcCommand::Journal { event } => {
            let mapped = match event {
                ClientEvent::FeedbackMark => Event::FeedbackMark,
                ClientEvent::ActionFailed => Event::ActionFailed,
            };
            rt_ctx.enqueue_journal(JournalWrite::Event {
                event: mapped,
                seconds: 0.0,
                utc: now_ms(),
            });
            return Response::ok(id, Reply::Done);
        }
        IpcCommand::SetTsubasa { .. }
        | IpcCommand::Connect { .. }
        | IpcCommand::Disconnect
        | IpcCommand::Reconnect => {
            unreachable!("handled in select loop")
        }
    };
    let updated = match updated {
        Ok(updated) => updated,
        Err(message) => return Response::err(id, CODE_INVALID_REQUEST, message),
    };
    *machine = updated;
    *rt_ctx
        .machine
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = machine.clone();
    let fx = rt_ctx.handle(sv, settings_input(machine));
    execute_effects(
        fx,
        rt_ctx,
        pending_cmd_replies,
        bcast_tx,
        op_tx,
        timer_tx,
        active_op_cancel,
    )
    .await;
    let legacy_cleanup = if clears_password {
        secret_store::remove_cleared_legacy_password(machine, &paths::secret_file())
    } else if deletes_profile {
        secret_store::remove_orphaned_legacy_password(machine, &paths::secret_file())
    } else {
        Ok(())
    };
    if let Err(error) = legacy_cleanup {
        return Response::err(
            id,
            CODE_INVALID_REQUEST,
            format!("Настройки сохранены. Не удалось удалить прежний файл пароля: {error}"),
        );
    }
    if returns_settings {
        Response::ok(
            id,
            Reply::Settings {
                settings: profiles::public_settings(machine),
            },
        )
    } else {
        Response::ok(id, Reply::Done)
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_effects(
    effects: Vec<Effect>,
    rt_ctx: &Arc<RuntimeCtx>,
    pending_cmd_replies: &mut HashMap<u64, oneshot::Sender<Response>>,
    bcast_tx: &broadcast::Sender<Arc<[u8]>>,
    op_tx: &mpsc::Sender<(u64, Outcome)>,
    timer_tx: &mpsc::Sender<u64>,
    active_op_cancel: &mut CancellationToken,
) {
    for effect in effects {
        match effect {
            Effect::Reply { id, result } => {
                if let Some(tx) = pending_cmd_replies.remove(&id) {
                    let resp = match result {
                        Ok(()) => Response::ok(id, Reply::Done),
                        Err(msg) => Response::err(id, "command_failed", rt_ctx.mask(msg)),
                    };
                    let _ = tx.send(resp);
                }
            }
            Effect::Journal {
                restart: Some(reason),
                ..
            } => {
                rt_ctx.enqueue_journal(JournalWrite::Restart {
                    reason,
                    utc: now_ms(),
                });
            }
            Effect::Journal { event, seconds, .. } => {
                rt_ctx.enqueue_journal(JournalWrite::Event {
                    event,
                    seconds,
                    utc: now_ms(),
                });
            }
            Effect::Publish(snapshot) => {
                let _ = bcast_tx.send(encode_snapshot_event(*snapshot));
            }
            Effect::Timer { op, after_ms } => {
                active_op_cancel.cancel();
                *active_op_cancel = CancellationToken::new();
                let cancel = active_op_cancel.clone();
                let tx = timer_tx.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = cancel.cancelled() => {}
                        _ = tokio::time::sleep(Duration::from_millis(after_ms)) => {
                            let _ = tx.send(op).await;
                        }
                    }
                });
            }
            async_effect => {
                active_op_cancel.cancel();
                *active_op_cancel = CancellationToken::new();
                let cancel = active_op_cancel.clone();
                let ctx = Arc::clone(rt_ctx);
                let tx = op_tx.clone();
                tokio::spawn(async move {
                    if let Some((op, outcome)) = run_async_effect(async_effect, ctx, cancel).await {
                        let _ = tx.send((op, outcome)).await;
                    }
                });
            }
        }
    }
}

async fn run_async_effect(
    effect: Effect,
    ctx: Arc<RuntimeCtx>,
    cancel: CancellationToken,
) -> Option<(u64, Outcome)> {
    match effect {
        Effect::InstallBase {
            op,
            apply_system_changes,
        } => {
            let _guard = tokio::select! {
                _ = cancel.cancelled() => return None,
                g = ctx.effect_lock.lock() => g,
            };
            let ctx_bg = Arc::clone(&ctx);
            let cancel_bg = cancel.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                if cancel_bg.is_cancelled() {
                    return None;
                }
                let res = (|| -> Result<(), String> {
                    wfp::install_base()
                        .map_err(|e| format!("Не удалось установить фильтры WFP: {e}"))?;
                    ctx_bg.state.record_boot_policy().map_err(|e| {
                        format!("Не удалось сохранить состояние загрузочной защиты: {e}")
                    })?;
                    if cancel_bg.is_cancelled() || !apply_system_changes {
                        return Ok(());
                    }
                    happ::disable_happ_xray_if_up(&ctx_bg.state)?;
                    if !cancel_bg.is_cancelled() {
                        hyperv::install_vm_blocks(&ctx_bg.state)?;
                    }
                    Ok(())
                })();
                Some(res)
            })
            .await
            .unwrap_or_else(|e| Some(Err(format!("Сбой задачи WFP: {e}"))))?;
            if cancel.is_cancelled() {
                return None;
            }
            Some((op, Outcome::Installed(outcome)))
        }
        Effect::Teardown { op } => {
            // Wait for any cancelled mutating effect before granting direct traffic.
            let _guard = ctx.effect_lock.lock().await;
            if cancel.is_cancelled() {
                return None;
            }
            ctx.revoke_tun_permits();
            let engine_stopped = ctx.stop_engine().await.is_ok();
            ctx.close_dynamic_session();
            if cancel.is_cancelled() {
                return None;
            }
            let ctx_bg = Arc::clone(&ctx);
            let cancel_bg = cancel.clone();
            let res = tokio::task::spawn_blocking(move || {
                if cancel_bg.is_cancelled() {
                    return Ok(());
                }
                let mut errs: Vec<&'static str> = Vec::new();
                if !engine_stopped {
                    errs.push("остановить sing-box и дождаться исчезновения TUN");
                }
                if !ctx_bg.sleep_guard.pause(&cancel_bg).unwrap_or(false) {
                    errs.push("разрешить прямую сеть до следующей загрузки Windows");
                } else if ctx_bg.state.record_boot_policy().is_err() {
                    errs.push("сохранить состояние загрузочной защиты");
                }
                let st = ctx_bg.state.snapshot();
                errs.extend(happ::enable_disabled_adapters(&st.disabled_adapters));
                errs.extend(hyperv::remove_recorded_and_orphaned_vm_blocks(
                    &st.hyper_v_rules,
                ));
                errs.dedup();
                engine::flush_dns_cache();
                if errs.is_empty()
                    && st.needs_restore()
                    && ctx_bg
                        .state
                        .update(|current| {
                            current.disabled_adapters.clear();
                            current.hyper_v_rules.clear();
                        })
                        .is_err()
                {
                    errs.push("сохранить завершение восстановления");
                }
                if errs.is_empty() {
                    Ok(())
                } else {
                    Err(commands::partial_message(&errs))
                }
            })
            .await
            .unwrap_or_else(|e| Err(format!("Сбой отключения: {e}")));
            Some((op, Outcome::TornDown(res)))
        }
        Effect::Observe {
            op,
            engine,
            happ,
            failed_uplinks,
        } => {
            let engine_ready = match engine {
                Some(pid) => {
                    let mut guard = ctx.engine.lock().await;
                    guard.as_mut().is_some_and(|e| e.pid == pid && e.is_ready())
                }
                None => false,
            };
            let outcome = tokio::task::spawn_blocking(move || {
                if engine_ready && let Some(expected) = happ {
                    match ctx.check_happ() {
                        Ok(current) if current == expected => {}
                        Ok(_) => {
                            return Outcome::HappChanged(
                                "Изменился узел Happ. Проверяем режим оплаты.".into(),
                            );
                        }
                        Err(message) => return Outcome::HappChanged(message),
                    }
                }
                match netwatch::snapshot_network_lazy_dhcp(&failed_uplinks) {
                    Ok((uplink, dhcp)) => Outcome::Observed {
                        uplink,
                        engine_ready,
                        dhcp,
                    },
                    Err(_) => Outcome::Observed {
                        uplink: Err(uplink::UplinkError::NoAdapter),
                        engine_ready,
                        dhcp: Vec::new(),
                    },
                }
            })
            .await
            .unwrap_or(Outcome::Observed {
                uplink: Err(uplink::UplinkError::NoAdapter),
                engine_ready: false,
                dhcp: Vec::new(),
            });
            if cancel.is_cancelled() {
                return None;
            }
            Some((op, outcome))
        }
        Effect::CheckHapp { op } => {
            let res = tokio::task::spawn_blocking(move || ctx.check_happ())
                .await
                .unwrap_or_else(|e| Err(format!("Сбой проверки Happ: {e}")));
            if cancel.is_cancelled() {
                return None;
            }
            Some((op, Outcome::Happ(res)))
        }
        Effect::StopEngine { op } => {
            let _guard = tokio::select! {
                _ = cancel.cancelled() => return None,
                g = ctx.effect_lock.lock() => g,
            };
            if cancel.is_cancelled() {
                return None;
            }
            ctx.revoke_tun_permits();
            let res = ctx.stop_engine().await;
            ctx.close_dynamic_session();
            if cancel.is_cancelled() {
                return None;
            }
            Some((op, Outcome::Stopped(res)))
        }
        Effect::PermitTransport { op, uplink, happ } => {
            let _guard = tokio::select! {
                _ = cancel.cancelled() => return None,
                g = ctx.effect_lock.lock() => g,
            };
            let ctx_bg = Arc::clone(&ctx);
            let cancel_bg = cancel.clone();
            let res = tokio::task::spawn_blocking(move || {
                if cancel_bg.is_cancelled() {
                    return None;
                }
                let res = (|| -> Result<(), String> {
                    let (settings, has_bypass_domains) = {
                        let machine_guard = ctx_bg
                            .machine
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let settings = machine_guard
                            .settings
                            .clone()
                            .ok_or_else(|| proxyswitch_core::settings::ERR_HOST.to_owned())?;
                        (settings, !machine_guard.bypass_domains.is_empty())
                    };
                    let sing_box_exe =
                        paths::sing_box().map_err(|e| format!("Не найден sing-box: {e}"))?;
                    ctx_bg.ensure_verified_engine_binaries(&sing_box_exe)?;
                    let sing_box_path = sing_box_exe.display().to_string();
                    let engine_app = ctx_bg.cached_sing_box_app_id(&sing_box_path)?;
                    let mut specs = vec![wfp::endpoint_filter(
                        "ProxySwitch transport",
                        &engine_app,
                        if settings.proxy_type == proxyswitch_core::settings::ProxyType::Tsubasa {
                            wfp::UDP
                        } else {
                            wfp::TCP
                        },
                        settings.proxy_host,
                        settings.proxy_port,
                        uplink.luid,
                    )];
                    if has_bypass_domains {
                        specs.push(wfp::direct_bypass_filter(&engine_app, uplink.luid));
                    }
                    if let Some(node) = happ {
                        let happ_app = wfp::app_id(&settings.happ_path)
                            .map_err(|e| format!("Не удалось получить AppId Happ: {e}"))?;
                        specs.push(wfp::endpoint_filter(
                            "ProxySwitch Happ",
                            &happ_app,
                            wfp::TCP,
                            node.ip,
                            node.port,
                            uplink.luid,
                        ));
                    }
                    specs.extend(settings.lan_host.map(wfp::lan_host_filter));
                    if cancel_bg.is_cancelled() {
                        return Ok(());
                    }
                    let mut session_guard = ctx_bg
                        .session
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if session_guard.is_none() {
                        *session_guard = Some(DynamicSession::open().map_err(|e| {
                            format!("Не удалось открыть динамическую сессию WFP: {e}")
                        })?);
                    }
                    let session = session_guard.as_ref().expect("opened above");
                    let mut keys = ctx_bg
                        .permits
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    replace_permits(&mut keys.endpoints, |old| session.change(old, &specs))
                        .map_err(|e| {
                            ctx_bg.mask(format!("Не удалось обновить разрешения WFP: {e}"))
                        })?;
                    Ok(())
                })();
                Some(res)
            })
            .await
            .unwrap_or_else(|e| Some(Err(format!("Сбой разрешения транспорта: {e}"))))?;
            if cancel.is_cancelled() {
                return None;
            }
            Some((op, Outcome::Permitted(res)))
        }
        Effect::StartEngine { op, mode, uplink } => {
            let _guard = tokio::select! {
                _ = cancel.cancelled() => return None,
                g = ctx.effect_lock.lock() => g,
            };
            if cancel.is_cancelled() {
                return None;
            }
            if let Err(err) = ctx.stop_engine().await {
                return Some((op, Outcome::Started(Err(err))));
            }
            if cancel.is_cancelled() {
                return None;
            }
            let prep_ctx = Arc::clone(&ctx);
            let cancel_prep = cancel.clone();
            let prep = tokio::task::spawn_blocking(move || {
                if cancel_prep.is_cancelled() {
                    return Err("Операция отменена.".into());
                }
                let machine = prep_ctx
                    .machine
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                if machine.password_migration_pending {
                    return Err(proxyswitch_core::supervisor::ERR_PASSWORD_MIGRATION.to_owned());
                }
                let secret = profiles::active_password(&machine, &paths::secret_file())
                    .map_err(|_| proxyswitch_core::settings::ERR_PASSWORD.to_owned())?;
                let settings = machine
                    .settings
                    .ok_or_else(|| proxyswitch_core::settings::ERR_HOST.to_owned())?;
                let exe = paths::sing_box().map_err(|e| format!("Не найден sing-box: {e}"))?;
                prep_ctx.ensure_verified_engine_binaries(&exe)?;
                let log_path = paths::engine_log().display().to_string();
                let config = ZeroizingBytes::new(engine_config::build(
                    mode,
                    &settings,
                    &machine.bypass_domains,
                    secret.as_ref(),
                    &uplink,
                    &log_path,
                ));
                Ok::<_, String>((exe, config, paths::http_retry_file(&settings)))
            })
            .await
            .unwrap_or_else(|e| Err(format!("Сбой подготовки движка: {e}")));
            if cancel.is_cancelled() {
                return None;
            }
            let res = match prep {
                Ok((exe, config, retry_file)) => {
                    match RunningEngine::start(
                        &exe,
                        &config,
                        &paths::engine_log(),
                        &paths::engine_stderr_log(),
                        retry_file.as_deref(),
                        &cancel,
                    )
                    .await
                    {
                        Ok(started) => {
                            let info = SvEngine {
                                pid: started.pid,
                                tun_luid: started.tun_luid,
                            };
                            *ctx.engine.lock().await = Some(started);
                            Ok(info)
                        }
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(e),
            };
            if cancel.is_cancelled() {
                let _ = ctx.stop_engine().await;
                return None;
            }
            Some((op, Outcome::Started(res)))
        }
        Effect::PermitTun { op, tun_luid } => {
            let _guard = tokio::select! {
                _ = cancel.cancelled() => return None,
                g = ctx.effect_lock.lock() => g,
            };
            let ctx_bg = Arc::clone(&ctx);
            let cancel_bg = cancel.clone();
            let res = tokio::task::spawn_blocking(move || {
                if cancel_bg.is_cancelled() {
                    return None;
                }
                let res = (|| -> Result<(), String> {
                    let mut session_guard = ctx_bg
                        .session
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if session_guard.is_none() {
                        *session_guard = Some(DynamicSession::open().map_err(|e| {
                            format!("Не удалось открыть динамическую сессию WFP: {e}")
                        })?);
                    }
                    let session = session_guard.as_ref().expect("opened above");
                    let mut keys = ctx_bg
                        .permits
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    replace_permits(&mut keys.tun, |old| {
                        session.change(old, &wfp::tun_filters(tun_luid))
                    })
                    .map_err(|e| format!("Не удалось разрешить TUN в WFP: {e}"))?;
                    Ok(())
                })();
                Some(res)
            })
            .await
            .unwrap_or_else(|e| Some(Err(format!("Сбой разрешения TUN: {e}"))))?;
            if cancel.is_cancelled() {
                return None;
            }
            Some((op, Outcome::TunPermitted(res)))
        }
        Effect::Probe { op } => {
            let (expected, retry_file) = ctx
                .machine
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .settings
                .as_ref()
                .map(|s| (s.expected_exit_ip, paths::http_retry_file(s)))
                .unwrap_or_default();
            let started = now_ms();
            let initial_deadline = read_retry_deadline_async(retry_file.clone()).await;
            if let Some(delay) = proxy_probe_delay(initial_deadline, started, started) {
                return Some((op, Outcome::ProxyCooldown(delay)));
            }
            let res = tokio::select! {
                _ = cancel.cancelled() => return None,
                r = probe::probe_tunnel(&ctx.http_client, expected, |endpoint, reason, elapsed| {
                    ctx.enqueue_journal(JournalWrite::ProbeFailure {
                        endpoint: endpoint.to_owned(),
                        reason: reason.to_owned(),
                        seconds: elapsed.as_secs_f64(),
                        utc: now_ms(),
                    });
                }) => r,
            };
            if res.is_none() {
                let updated_deadline = read_retry_deadline_async(retry_file).await;
                if let Some(delay) = proxy_probe_delay(updated_deadline, started, now_ms()) {
                    return Some((op, Outcome::ProxyCooldown(delay)));
                }
            }
            Some((op, Outcome::Probed(res)))
        }
        Effect::RenewLease { op, luid } => {
            let tracker = ctx.dhcp.clone();
            let ctx_stop = Arc::clone(&ctx);
            let ctx_journal = Arc::clone(&ctx);
            let cancel_stop = cancel.clone();
            let lease = dhcp::renew_lease(
                &tracker,
                luid,
                move |event| {
                    ctx_journal.enqueue_journal(JournalWrite::Event {
                        event,
                        seconds: 0.0,
                        utc: now_ms(),
                    });
                },
                move || async move {
                    let _guard = tokio::select! {
                        _ = cancel_stop.cancelled() => return Err("Операция отменена.".into()),
                        g = ctx_stop.effect_lock.lock() => g,
                    };
                    if cancel_stop.is_cancelled() {
                        return Err("Операция отменена.".into());
                    }
                    ctx_stop.revoke_tun_permits();
                    let res = ctx_stop.stop_engine().await;
                    ctx_stop.close_dynamic_session();
                    res
                },
                &cancel,
            )
            .await;
            if cancel.is_cancelled() {
                return None;
            }
            Some((op, Outcome::Lease(lease)))
        }
        Effect::Reply { .. }
        | Effect::Journal { .. }
        | Effect::Timer { .. }
        | Effect::Publish(_) => unreachable!("handled synchronously"),
    }
}

fn settings_input(machine: &Machine) -> Input {
    Input::Settings {
        summary: make_summary(machine),
        max_retry_delay: machine.settings.as_ref().map_or(30, |s| s.max_retry_delay),
    }
}

fn make_summary(machine: &Machine) -> SettingsSummary {
    use proxyswitch_core::settings::ProxyType;
    let tsubasa = machine
        .settings
        .as_ref()
        .is_some_and(|s| s.proxy_type == ProxyType::Tsubasa);
    SettingsSummary {
        tsubasa,
        tsubasa_configured: machine.profiles.for_protocol(true).is_some(),
        normal_configured: (!tsubasa && machine.settings.is_some())
            || machine.profiles.for_protocol(false).is_some(),
        proxy_profiles: proxyswitch_core::ipc::ProxyProfiles {
            active: machine.profiles.active.clone(),
            names: if machine.profiles.entries.is_empty() && machine.settings.is_some() {
                vec![machine.profiles.active.clone()]
            } else {
                let mut names: Vec<_> = machine
                    .profiles
                    .entries
                    .iter()
                    .filter(|(_, p)| (p.endpoint.proxy_type == ProxyType::Tsubasa) == tsubasa)
                    .map(|(name, _)| name.clone())
                    .collect();
                names.sort_by_key(|name| name != proxyswitch_core::settings::MAIN_PROFILE);
                names
            },
        },
        configured: machine.settings.is_some(),
        password_stored: !machine.password_migration_pending
            && profiles::active_password(machine, &paths::secret_file())
                .is_ok_and(|value| value.is_some()),
        password_migration_pending: machine.password_migration_pending,
        version: machine.settings_version,
        health_interval: machine.settings.as_ref().map_or(15, |s| s.health_interval),
        proxy: machine.settings.as_ref().map(|s| {
            let kind = match s.proxy_type {
                proxyswitch_core::settings::ProxyType::Http => "HTTP",
                proxyswitch_core::settings::ProxyType::Socks => "SOCKS5",
                ProxyType::Tsubasa => "Tsubasa",
            };
            format!(
                "{} · {kind} {}:{}",
                machine.profiles.active, s.proxy_host, s.proxy_port
            )
        }),
        bypass_domains: machine.bypass_domains.clone(),
    }
}

fn load_or_bootstrap_machine() -> Result<Machine, String> {
    if let Ok(machine) = secret_store::load_machine(&paths::settings_file()) {
        return Ok(machine);
    }
    // If settings.json does not exist yet (or is partial), try reading ownerSid from migration.json.
    if let Ok(bytes) = std::fs::read(paths::migration_file())
        && let Ok(val) =
            serde_json::from_slice::<Value>(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes))
        && let Some(sid) = val.get("ownerSid").and_then(Value::as_str)
    {
        let probe = json!({"settingsVersion": 1, "ownerSid": sid}).to_string();
        if let Ok(m) = proxyswitch_core::settings::read_machine(probe.as_bytes()) {
            return Ok(Machine {
                profiles: Default::default(),
                settings_version: 0,
                owner_sid: m.owner_sid,
                password_migration_pending: false,
                bypass_domains: Vec::new(),
                settings: None,
            });
        }
    }
    Err(
        "Не найден settings.json или migration.json с ownerSid в %ProgramData%\\ProxySwitch."
            .into(),
    )
}

// A short upstream pause can end while the second HTTPS endpoint is timing out.
// It still explains this failed probe and must not trigger an engine restart.
fn proxy_probe_delay(deadline: Option<Millis>, started: Millis, now: Millis) -> Option<Millis> {
    let until = deadline?;
    if until > now {
        Some(until - now)
    } else if until > started {
        Some(proxyswitch_core::supervisor::HEALTH_RECHECK_MS)
    } else {
        None
    }
}

fn spawn_wake_cleanup(now: Millis) {
    tokio::task::spawn_blocking(move || {
        engine::flush_dns_cache();
        prune_expired_retry_files(&paths::data_dir(), now);
    });
}

fn prune_expired_retry_files(data_dir: &Path, now: Millis) {
    let Ok(entries) = std::fs::read_dir(data_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !file_name.starts_with("http-") || !file_name.ends_with(".retry") {
            continue;
        }
        let is_expired = std::fs::read_to_string(&path)
            .ok()
            .and_then(|content| content.trim().parse::<Millis>().ok())
            .is_none_or(|deadline| deadline <= now);
        if is_expired {
            let _ = std::fs::remove_file(&path);
        }
    }
}

fn now_ms() -> Millis {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as Millis
}

#[cfg(test)]
mod permit_tests {
    use super::*;

    #[test]
    fn unreadable_profile_credentials_are_not_reported_as_available() {
        let mut machine = proxyswitch_core::settings::read_machine(
            br#"{"settingsVersion":1,"ownerSid":"S-1-5-18","proxyHost":"192.0.2.1"}"#,
        )
        .unwrap();
        let settings = machine.settings.as_ref().unwrap();
        machine.profiles.entries.insert(
            machine.profiles.active.clone(),
            proxyswitch_core::settings::SavedProxy {
                endpoint: proxyswitch_core::settings::ProfileEndpoint::from_settings(
                    settings,
                    settings.proxy_host.to_string(),
                ),
                resolved_ip: Some(settings.proxy_host),
                resolved_ips: Vec::new(),
                protected: Some(vec![1, 2, 3]),
            },
        );
        assert!(!make_summary(&machine).password_stored);
    }

    #[tokio::test]
    async fn a_new_suspend_takes_priority_over_a_due_console_retry() {
        let (sender, mut events) = mpsc::unbounded_channel();
        sender.send(PowerSignal::Suspend).unwrap();
        let due = tokio::time::Instant::now();
        assert_eq!(
            next_power_signal(&mut events, Some(due)).await,
            Some(PowerSignal::Suspend)
        );
        sender.send(PowerSignal::ResumeSuspend).unwrap();
        assert_eq!(
            next_power_signal(&mut events, None).await,
            Some(PowerSignal::ResumeSuspend)
        );
        assert_eq!(
            next_power_signal(&mut events, Some(due)).await,
            Some(PowerSignal::ResumeAutomatic)
        );
    }

    #[test]
    fn only_a_current_or_new_rate_limit_explains_a_failed_probe() {
        assert_eq!(proxy_probe_delay(Some(3_000), 1_000, 2_000), Some(1_000));
        assert!(proxy_probe_delay(Some(3_000), 1_000, 9_000).is_some());
        assert_eq!(proxy_probe_delay(Some(3_000), 3_000, 9_000), None);
        assert_eq!(proxy_probe_delay(None, 1_000, 9_000), None);
    }

    #[test]
    fn failed_transaction_keeps_the_keys_for_the_next_replacement() {
        let old = vec![GUID::from_u128(1), GUID::from_u128(2)];
        let mut keys = old.clone();
        assert!(
            replace_permits(&mut keys, |_| Err(windows::core::Error::from_hresult(
                windows::Win32::Foundation::E_FAIL
            )))
            .is_err()
        );
        assert_eq!(keys, old);
        let new = vec![GUID::from_u128(3)];
        replace_permits(&mut keys, |remove| {
            assert_eq!(remove, old);
            Ok(new.clone())
        })
        .unwrap();
        assert_eq!(keys, new);
    }

    #[test]
    fn revoking_tun_permits_keeps_transport_endpoint_keys() {
        let mut keys = PermitKeys {
            endpoints: vec![GUID::from_u128(10)],
            tun: vec![GUID::from_u128(20), GUID::from_u128(21)],
        };
        replace_permits(&mut keys.tun, |old| {
            assert_eq!(old.len(), 2);
            Ok(Vec::new())
        })
        .unwrap();
        assert!(keys.tun.is_empty());
        assert_eq!(keys.endpoints, [GUID::from_u128(10)]);
    }
}
