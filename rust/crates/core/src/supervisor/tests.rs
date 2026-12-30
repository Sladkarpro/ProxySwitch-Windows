use super::*;

const T0: Millis = 1_795_000_000_000;
const NODE: HappNode = HappNode {
    ip: Ipv4Addr::new(203, 0, 113, 10),
    port: 443,
};
const EXIT: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

fn summary(configured: bool) -> SettingsSummary {
    SettingsSummary {
        tsubasa: false,
        tsubasa_configured: false,
        normal_configured: true,
        proxy_profiles: Default::default(),
        configured,
        password_stored: true,
        password_migration_pending: false,
        version: 1,
        health_interval: 15,
        proxy: None,
        bypass_domains: Vec::new(),
    }
}

fn uplink(name: &str, luid: u64, signature: &str) -> Uplink {
    Uplink {
        luid,
        index: luid as u32,
        name: name.into(),
        metric: 25,
        signature: signature.into(),
    }
}

fn wifi() -> Uplink {
    uplink("Wi-Fi", 3, "3|192.0.2.254|192.0.2.10")
}

fn ethernet() -> Uplink {
    uplink("Ethernet", 9, "9|198.51.100.1|198.51.100.20")
}

fn adapter(name: &str, luid: u64, up: bool, dhcp_enabled: bool) -> DhcpAdapter {
    DhcpAdapter {
        luid,
        index: luid as u32,
        name: name.into(),
        up,
        wifi_or_ethernet: true,
        dhcp_enabled,
    }
}

fn saved(desired: Desired, lease_repairs: Vec<LeaseRepair>) -> Option<Persisted> {
    Some(Persisted {
        desired,
        routing_mode: desired.routing_mode_or(ConnectMode::Normal),
        generation: 5,
        lease_repairs,
    })
}

/// Test harness: `fx` holds the effects of the last input, `log` everything since `mark`.
struct H {
    sv: Supervisor,
    now: Millis,
    fx: Vec<Effect>,
    log: Vec<Effect>,
    dhcp: Vec<DhcpAdapter>,
    next_id: u64,
    next_pid: u32,
    saved: Option<Persisted>,
    fail_save: bool,
}

impl H {
    fn new() -> Self {
        Self::with(summary(true))
    }

    fn with(settings: SettingsSummary) -> Self {
        Self {
            sv: Supervisor::new(settings, 30),
            now: T0,
            fx: Vec::new(),
            log: Vec::new(),
            dhcp: Vec::new(),
            next_id: 1,
            next_pid: 100,
            saved: None,
            fail_save: false,
        }
    }

    fn send(&mut self, input: Input) {
        self.fx = self.sv.handle(input, self.now, |next| {
            if self.fail_save {
                return Err("Диск недоступен".into());
            }
            self.saved = Some(next.clone());
            Ok(())
        });
        self.log.extend(self.fx.iter().cloned());
    }

    fn cmd(&mut self, command: Command) -> Result<(), String> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(Input::Command { id, command });
        self.fx
            .iter()
            .find_map(|e| match e {
                Effect::Reply {
                    id: replied,
                    result,
                } if *replied == id => Some(result.clone()),
                _ => None,
            })
            .expect("every command gets a reply")
    }

    fn ok(&mut self, command: Command) {
        assert_eq!(self.cmd(command), Ok(()));
    }

    fn done(&mut self, outcome: Outcome) {
        let op = self.sv.op;
        self.send(Input::Done { op, outcome });
    }

    fn fire(&mut self) {
        let op = self.sv.op;
        self.send(Input::Timer { op });
    }

    fn observed(&mut self, uplink: Result<Uplink, UplinkError>, engine_ready: bool) {
        let dhcp = self.dhcp.clone();
        self.done(Outcome::Observed {
            uplink,
            engine_ready,
            dhcp,
        });
    }

    fn step(&self) -> Step {
        self.sv.step
    }

    fn has(&self, f: impl Fn(&Effect) -> bool) -> bool {
        self.fx.iter().any(f)
    }

    fn pos(&self, f: impl Fn(&Effect) -> bool) -> usize {
        self.fx.iter().position(f).expect("effect present")
    }

    fn count(&self, f: impl Fn(&Effect) -> bool) -> usize {
        self.log.iter().filter(|e| f(e)).count()
    }

    fn journaled(&self, event: Event) -> usize {
        self.count(|e| matches!(e, Effect::Journal { event: logged, .. } if *logged == event))
    }

    fn timer(&self) -> Option<Millis> {
        self.fx.iter().find_map(|e| match e {
            Effect::Timer { after_ms, .. } => Some(*after_ms),
            _ => None,
        })
    }

    fn renewed(&self) -> Vec<u64> {
        self.log
            .iter()
            .filter_map(|e| match e {
                Effect::RenewLease { luid, .. } => Some(*luid),
                _ => None,
            })
            .collect()
    }

    fn last_saved(&self) -> Persisted {
        self.saved.clone().expect("a save")
    }

    fn mark(&mut self) {
        self.log.clear();
    }

    /// Answers the restart chain from the current step up to the first probe.
    fn finish_restart(&mut self) {
        if self.step() == Step::Stopping {
            self.done(Outcome::Stopped(Ok(())));
        }
        if self.step() == Step::CheckingHapp {
            self.done(Outcome::Happ(Ok(NODE)));
        }
        assert_eq!(self.step(), Step::Permitting);
        self.done(Outcome::Permitted(Ok(())));
        let pid = self.next_pid;
        self.next_pid += 1;
        self.done(Outcome::Started(Ok(Engine { pid, tun_luid: 77 })));
        self.done(Outcome::TunPermitted(Ok(())));
        assert_eq!(self.step(), Step::Probing(1));
    }

    /// Connects and runs to a verified tunnel on `up`.
    fn healthy(&mut self, mode: ConnectMode, up: Uplink) {
        self.ok(Command::Connect(mode));
        self.done(Outcome::Installed(Ok(())));
        self.observed(Ok(up), false);
        self.finish_restart();
        self.done(Outcome::Probed(Some((40, EXIT))));
        assert!(matches!(self.sv.tunnel, Tunnel::Verified { .. }));
        self.mark();
    }

    /// The route disappears and stays away for 10 s while these adapters are present.
    fn route_lost(&mut self, dhcp: Vec<DhcpAdapter>) {
        self.dhcp = dhcp;
        self.send(Input::NetworkChanged);
        self.observed(Err(UplinkError::NoDefaultRoute), true);
        self.now += DHCP_AFTER_MS;
        self.fire();
        self.observed(Err(UplinkError::NoDefaultRoute), true);
    }
}

fn is_stop(e: &Effect) -> bool {
    matches!(e, Effect::StopEngine { .. })
}

fn is_start(e: &Effect) -> bool {
    matches!(e, Effect::StartEngine { .. })
}

fn is_policy_change(e: &Effect) -> bool {
    matches!(e, Effect::InstallBase { .. } | Effect::Teardown { .. })
}

// --- tests/ProxySwitch.Tests.ps1:321-450, automatic recovery ---

// ps: recovers the current mode once and stops when Off is saved
#[test]
fn recovers_the_current_mode_once_and_stops_after_off() {
    let mut h = H::new();
    h.healthy(ConnectMode::Payment, wifi());
    h.fire();
    h.observed(Ok(wifi()), false);
    h.finish_restart();
    let payment = |e: &Effect| matches!(e, Effect::StartEngine { mode: EngineMode::Payment { happ_node }, .. } if *happ_node == NODE.ip);
    assert_eq!(h.count(payment), 1);
    let stale = h.sv.op;
    h.ok(Command::Disconnect);
    h.send(Input::Done {
        op: stale,
        outcome: Outcome::Probed(None),
    });
    assert!(h.fx.is_empty());
    h.done(Outcome::TornDown(Ok(())));
    assert_eq!(h.count(is_start), 1);
}

// ps: backs off on failed attempts and ignores a new session
#[test]
fn backs_off_on_failed_attempts_and_ignores_a_new_session() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.fire();
    h.observed(Ok(wifi()), false);
    h.done(Outcome::Stopped(Ok(())));
    let mut delays = Vec::new();
    for _ in 0..3 {
        assert_eq!(h.step(), Step::Permitting);
        h.done(Outcome::Permitted(Ok(())));
        h.done(Outcome::Started(Err("simulated startup failure".into())));
        delays.push(h.timer().unwrap());
        h.fire();
        h.observed(Ok(wifi()), false);
    }
    assert_eq!(delays, [4000, 8000, 16000]);
    assert_eq!(h.journaled(Event::RestartFailed), 3);
    let stale = h.sv.op;
    h.ok(Command::Disconnect);
    h.ok(Command::Connect(ConnectMode::Normal));
    h.send(Input::Timer { op: stale });
    assert!(h.fx.is_empty());
    h.send(Input::Done {
        op: stale,
        outcome: Outcome::Permitted(Ok(())),
    });
    assert!(h.fx.is_empty());
    assert_eq!(h.step(), Step::Installing);
}

#[test]
fn a_changed_address_on_the_bound_adapter_is_verified_without_closing_connections() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    let pid = h.sv.engine.unwrap().pid;
    let updated = uplink("Wi-Fi", 3, "3|192.0.2.254|192.0.2.11");
    h.send(Input::NetworkChanged);
    h.observed(Ok(updated.clone()), true);
    assert!(h.has(|e| matches!(e, Effect::Probe { .. })));
    h.done(Outcome::Probed(Some((40, EXIT))));
    h.send(Input::NetworkChanged);
    h.observed(Ok(updated.clone()), true);
    assert_eq!(h.sv.applied.as_ref(), Some(&updated));
    assert_eq!(h.sv.engine.unwrap().pid, pid);
    assert_eq!(h.count(is_stop), 0);
    assert_eq!(h.count(|e| matches!(e, Effect::Probe { .. })), 1);
    assert!(h.timer().is_some());
}

#[test]
fn unchanged_route_notifications_do_not_trigger_extra_https_probes() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    for n in 1..60 {
        h.now = T0 + n * 250;
        h.send(Input::NetworkChanged);
        h.observed(Ok(wifi()), true);
        assert_eq!(h.timer(), Some(15_000 - n * 250));
    }
    assert_eq!(h.count(|e| matches!(e, Effect::Probe { .. })), 0);
    h.now = T0 + 15_000;
    h.fire();
    h.observed(Ok(wifi()), true);
    assert_eq!(h.step(), Step::HealthProbing);
    h.send(Input::NetworkChanged);
    h.done(Outcome::Probed(Some((42, EXIT))));
    h.observed(Ok(wifi()), true);
    assert_eq!(h.timer(), Some(15_000));
    assert_eq!(h.count(|e| matches!(e, Effect::Probe { .. })), 1);
}

#[test]
fn upstream_cooldown_keeps_the_engine_and_rechecks_the_route_until_recovery() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.fire();
    h.observed(Ok(wifi()), true);
    for delay in [90_000, 75_000, 60_000, 4_000] {
        h.done(Outcome::ProxyCooldown(delay));
        assert_eq!(h.timer(), Some(delay.min(15_000)));
        assert!(matches!(h.sv.tunnel, Tunnel::Verified { .. }));
        h.fire();
        h.observed(Ok(wifi()), true);
        assert_eq!(h.step(), Step::HealthProbing);
    }
    h.done(Outcome::Probed(Some((42, EXIT))));
    assert!(matches!(h.sv.tunnel, Tunnel::Verified { .. }));
    assert_eq!(h.count(|e| matches!(e, Effect::StartEngine { .. })), 0);
}

// ps: marks a missing route as recovery and retries after two seconds
#[test]
fn a_missing_route_waits_and_retries_after_two_seconds() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.send(Input::NetworkChanged);
    h.observed(Err(UplinkError::NoDefaultRoute), true);
    assert_eq!(h.sv.tunnel, Tunnel::Waiting { since: T0 });
    assert_eq!(h.timer(), Some(NO_ROUTE_RETRY_MS));
    h.now += 2000;
    h.fire();
    h.observed(Err(UplinkError::NoDefaultRoute), true);
    assert_eq!(h.sv.tunnel, Tunnel::Waiting { since: T0 });
    assert_eq!(h.timer(), Some(NO_ROUTE_RETRY_MS));
    assert_eq!(h.journaled(Event::UplinkUnavailable), 1);
    assert_eq!(h.count(|e| is_stop(e) || is_start(e)), 0);
    assert_eq!(
        h.sv.last_error.as_deref(),
        Some(UplinkError::NoDefaultRoute.to_string().as_str())
    );

    h.now += 1500;
    h.fire();
    h.observed(Ok(wifi()), true);
    assert!(h.has(|e| matches!(e, Effect::Journal { event: Event::UplinkRestored, seconds, .. } if *seconds == 3.5)));
    assert!(h.has(|e| matches!(e, Effect::Probe { .. })));
}

#[test]
fn a_blink_keeps_the_engine_but_a_long_loss_restarts_it_at_once() {
    // Blink: the running engine is probed; one failed probe restarts it without the 4 s recheck.
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.send(Input::NetworkChanged);
    h.observed(Err(UplinkError::NoAdapter), true);
    h.now += RESTART_AFTER_LOSS_MS - 1;
    h.send(Input::NetworkChanged);
    h.observed(Ok(wifi()), true);
    assert!(h.has(|e| matches!(e, Effect::Probe { .. })));
    h.done(Outcome::Probed(None));
    h.observed(Ok(wifi()), true);
    assert!(h.has(is_stop));

    // Long loss: the same path comes back, the stale engine is restarted without a probe.
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.send(Input::NetworkChanged);
    h.observed(Err(UplinkError::NoAdapter), true);
    h.now += RESTART_AFTER_LOSS_MS;
    h.send(Input::NetworkChanged);
    h.observed(Ok(wifi()), true);
    assert!(h.has(is_stop));
    assert!(!h.has(|e| matches!(e, Effect::Probe { .. })));
}

#[test]
fn sustained_loss_stops_once_and_the_returned_route_starts_once() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.send(Input::NetworkChanged);
    h.observed(Err(UplinkError::NoAdapter), true);
    h.now += RESTART_AFTER_LOSS_MS;
    h.fire();
    h.observed(Err(UplinkError::NoAdapter), true);
    assert!(h.has(is_stop));
    h.done(Outcome::Stopped(Ok(())));
    for _ in 0..8 {
        h.observed(Err(UplinkError::NoAdapter), false);
        assert!(matches!(h.sv.tunnel, Tunnel::Waiting { .. }));
        assert_eq!(h.sv.protection, Protection::Active);
        assert!(h.sv.engine.is_none());
        h.now += NO_ROUTE_RETRY_MS;
        h.fire();
    }
    assert_eq!(h.count(is_stop), 1);
    assert_eq!(h.count(is_start), 0);
    assert_eq!(h.count(|e| matches!(e, Effect::Probe { .. })), 0);
    h.observed(Ok(ethernet()), false);
    assert_eq!(h.timer(), Some(RESTORED_ROUTE_SETTLE_MS));
    h.send(Input::NetworkChanged);
    assert!(!h.has(is_start));
    h.now += RESTORED_ROUTE_SETTLE_MS;
    h.fire();
    h.observed(Ok(wifi()), false);
    h.finish_restart();
    h.done(Outcome::Probed(Some((40, EXIT))));
    assert_eq!(h.count(is_start), 1);
    assert_eq!(h.journaled(Event::StopWithoutUplink), 1);
    assert!(matches!(h.sv.tunnel, Tunnel::Verified { .. }));
}

// ps: rechecks a newly started tunnel before tearing it down after one failed probe
#[test]
fn a_new_tunnel_gets_a_second_probe_before_another_restart() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.send(Input::NetworkChanged);
    h.observed(Ok(ethernet()), true);
    h.finish_restart();
    h.done(Outcome::Probed(None));
    assert_eq!(h.timer(), Some(PROBE_PAUSE_MS));
    h.fire();
    h.done(Outcome::Probed(Some((55, EXIT))));
    assert!(matches!(
        h.sv.tunnel,
        Tunnel::Verified { latency_ms: 55, .. }
    ));
    assert_eq!(h.count(is_start), 1);
}

// ps: still restarts a ready-looking tunnel after repeated connectivity failures
#[test]
fn restarts_a_ready_looking_tunnel_after_two_failed_probes() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.fire();
    h.observed(Ok(wifi()), true);
    h.done(Outcome::Probed(None));
    assert_eq!(h.timer(), Some(HEALTH_RECHECK_MS));
    assert!(matches!(h.sv.tunnel, Tunnel::Verified { .. }));
    assert_eq!(h.journaled(Event::ProbeChecking), 0);
    h.fire();
    h.observed(Ok(wifi()), true);
    h.done(Outcome::Probed(None));
    assert!(h.has(
        |e| matches!(e, Effect::Observe { failed_uplinks, .. } if !failed_uplinks.is_empty())
    ));
    h.observed(Ok(wifi()), true);
    assert!(h.has(is_stop));
}

#[test]
fn payment_failover_rebinds_transport_without_releasing_the_block_or_changing_routes() {
    for (first, next) in [(wifi(), ethernet()), (ethernet(), wifi())] {
        let mut h = H::new();
        h.healthy(ConnectMode::Payment, first.clone());
        for _ in 0..2 {
            h.fire();
            h.observed(Ok(first.clone()), true);
            h.done(Outcome::Probed(None));
        }
        assert!(h.has(|e| matches!(e, Effect::Observe {failed_uplinks, ..} if failed_uplinks == std::slice::from_ref(&first.signature))));
        h.observed(Ok(next.clone()), true);
        h.finish_restart();
        h.done(Outcome::Probed(Some((32, EXIT))));
        assert!(h.log.iter().any(
            |e| matches!(e, Effect::PermitTransport {uplink, happ: Some(n), ..}
            if uplink.luid == next.luid && *n == NODE)
        ));
        assert!(h.log.iter().any(|e| matches!(e, Effect::StartEngine {mode: EngineMode::Payment {..}, uplink, ..} if uplink == &next.name)));
        assert!(!h.log.iter().any(is_policy_change));
        assert_eq!(h.sv.snapshot().protection, Protection::Active);
        assert_eq!(h.sv.snapshot().routing_mode, ConnectMode::Payment);
        h.fire();
        assert!(h.has(|e| matches!(e, Effect::Observe {failed_uplinks, ..} if failed_uplinks.contains(&first.signature))));
    }
}

#[test]
fn a_brief_success_does_not_allow_another_automatic_restart() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    for _ in 0..2 {
        h.fire();
        h.observed(Ok(wifi()), true);
        h.done(Outcome::Probed(None));
    }
    h.observed(Ok(wifi()), true);
    h.finish_restart();
    h.done(Outcome::Probed(Some((40, EXIT))));
    h.mark();
    for _ in 0..2 {
        h.now += 15_000;
        h.fire();
        h.observed(Ok(wifi()), true);
        h.done(Outcome::Probed(None));
    }
    assert!(matches!(h.sv.tunnel, Tunnel::Retrying { .. }));
    assert_eq!(h.count(is_stop), 0);
    h.ok(Command::Reconnect);
    h.observed(Ok(wifi()), true);
    assert!(h.has(is_stop));
}

#[test]
fn a_new_path_interrupts_backoff_but_noise_on_the_failed_path_does_not() {
    let mut h = H::new();
    h.ok(Command::Connect(ConnectMode::Normal));
    h.done(Outcome::Installed(Ok(())));
    h.observed(Ok(wifi()), false);
    h.finish_restart();
    for probe in 1..=PROBES_AFTER_START {
        h.done(Outcome::Probed(None));
        if probe != PROBES_AFTER_START {
            h.fire();
        }
    }
    h.now += 500;
    h.send(Input::NetworkChanged);
    h.observed(Ok(wifi()), true);
    assert_eq!(h.timer(), Some(3500));
    h.send(Input::NetworkChanged);
    h.observed(Ok(ethernet()), true);
    assert!(h.has(is_stop));
    assert_eq!(h.sv.protection, Protection::Active);
}

#[test]
fn two_failed_routes_keep_the_running_engine_until_a_fresh_route_appears() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    for _ in 0..2 {
        h.fire();
        h.observed(Ok(wifi()), true);
        h.done(Outcome::Probed(None));
    }
    h.observed(Ok(ethernet()), true);
    h.finish_restart();
    for attempt in 1..=PROBES_AFTER_START {
        h.done(Outcome::Probed(None));
        if attempt < PROBES_AFTER_START {
            h.fire();
        }
    }
    h.fire();
    assert!(h.has(
        |effect| matches!(effect, Effect::Observe { failed_uplinks, .. }
        if failed_uplinks == &[ethernet().signature, wifi().signature])
    ));
    h.observed(Ok(ethernet()), true);
    assert!(h.has(|effect| matches!(effect, Effect::Probe { .. })));
    h.done(Outcome::Probed(None));
    h.send(Input::NetworkChanged);
    h.observed(Ok(uplink("Wi-Fi", 3, "new-gateway")), true);
    assert!(h.has(is_stop));
}

#[test]
fn uptime_and_exit_ip_follow_the_running_engine() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    let s = h.sv.snapshot();
    assert_eq!((s.connected_since, s.exit_ip), (Some(T0), Some(EXIT)));
    h.now += 15_000;
    h.fire();
    h.observed(Ok(wifi()), true);
    h.done(Outcome::Probed(Some((40, EXIT))));
    assert_eq!(h.sv.snapshot().connected_since, Some(T0));
    h.now += 1_000;
    h.send(Input::NetworkChanged);
    h.observed(Ok(ethernet()), true);
    h.done(Outcome::Stopped(Ok(())));
    let s = h.sv.snapshot();
    assert_eq!((s.connected_since, s.exit_ip), (None, None));
    h.finish_restart();
    h.done(Outcome::Probed(Some((40, EXIT))));
    assert_eq!(h.sv.snapshot().connected_since, Some(T0 + 16_000));
}

#[test]
fn a_clock_set_back_during_backoff_waits_no_longer_than_the_longest_retry() {
    let mut h = H::new();
    h.ok(Command::Connect(ConnectMode::Normal));
    h.done(Outcome::Installed(Ok(())));
    h.observed(Ok(wifi()), false);
    h.finish_restart();
    for probe in 1..=PROBES_AFTER_START {
        h.done(Outcome::Probed(None));
        if probe != PROBES_AFTER_START {
            h.fire();
        }
    }
    h.now -= 3_600_000;
    h.send(Input::NetworkChanged);
    h.observed(Ok(wifi()), true);
    assert_eq!(h.timer(), Some(30_000));
}

#[test]
fn manual_off_keeps_the_selected_mode_and_new_boot_reconnects_before_any_ui_command() {
    let mut h = H::new();
    h.healthy(ConnectMode::Payment, wifi());
    h.ok(Command::Disconnect);
    h.done(Outcome::TornDown(Ok(())));
    let saved = h.last_saved().clone();
    assert_eq!(
        (saved.desired, saved.routing_mode),
        (Desired::Off, ConnectMode::Payment)
    );
    for input in [Input::Resumed, Input::NetworkChanged] {
        h.send(input);
        assert!(h.fx.is_empty());
    }
    let mut boot = H::new();
    boot.send(Input::Start {
        saved: Some(saved),
        policy: BasePolicy::Complete,
        restore_pending: false,
    });
    assert_eq!(boot.sv.desired(), Desired::Payment);
    boot.done(Outcome::Installed(Ok(())));
    boot.observed(Ok(ethernet()), false);
    assert!(boot.has(|e| matches!(e, Effect::CheckHapp { .. })));
}

// ps: gives a restarted tunnel several probes before declaring it unavailable
#[test]
fn a_started_tunnel_gets_three_probes() {
    let mut h = H::new();
    h.ok(Command::Connect(ConnectMode::Normal));
    h.done(Outcome::Installed(Ok(())));
    h.observed(Ok(wifi()), false);
    h.finish_restart();
    h.done(Outcome::Probed(None));
    h.fire();
    h.done(Outcome::Probed(None));
    h.fire();
    h.done(Outcome::Probed(Some((70, EXIT))));
    assert_eq!(h.count(|e| matches!(e, Effect::Probe { .. })), 3);
    assert!(matches!(h.sv.tunnel, Tunnel::Verified { .. }));
}

#[test]
fn three_failed_probes_report_and_count_one_failure() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.send(Input::NetworkChanged);
    h.observed(Ok(ethernet()), true);
    h.finish_restart();
    for _ in 0..2 {
        h.done(Outcome::Probed(None));
        h.fire();
    }
    h.done(Outcome::Probed(None));
    assert_eq!(h.sv.last_error.as_deref(), Some(ERR_PROBE));
    assert!(matches!(h.sv.tunnel, Tunnel::Retrying { .. }));
    assert_eq!(h.timer(), Some(4000));
    assert_eq!(h.journaled(Event::RestartFailed), 0);
    let pid = h.sv.engine.unwrap().pid;
    for pause in [4_000, 8_000, 16_000, 30_000] {
        assert_eq!(h.timer(), Some(pause));
        h.now += pause;
        h.fire();
        h.observed(Ok(ethernet()), true);
        h.done(Outcome::Probed(None));
        assert_eq!(h.sv.engine.unwrap().pid, pid);
        assert_eq!(h.sv.protection, Protection::Active);
        assert!(matches!(h.sv.tunnel, Tunnel::Retrying { .. }));
    }
    h.now = h.sv.restart_at + PROBE_RESTART_INTERVAL_MS;
    h.fire();
    h.observed(Ok(ethernet()), true);
    h.done(Outcome::Probed(None));
    h.observed(Ok(ethernet()), true);
    assert!(h.has(is_stop));
}

// ps: checks for new third-party Allow rules before the firewall assertion
// Suspend-ForeignAllowRules is not ported: a Windows Firewall Allow cannot lift the WFP block
// (plan, section 3). What remains is the periodic check of a ready tunnel without a restart.
#[test]
fn a_periodic_check_of_a_ready_tunnel_does_not_restart() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    assert_eq!(h.timer(), Some(15_000));
    h.fire();
    h.observed(Ok(wifi()), true);
    h.done(Outcome::Probed(Some((30, EXIT))));
    assert_eq!(
        h.count(|e| is_stop(e) || is_start(e) || is_policy_change(e)),
        0
    );
    assert_eq!(h.timer(), Some(15_000));
}

// --- tests/ProxySwitch.Tests.ps1:459-570, missing DHCP route ---

// ps: requests one bounded renewal for the original DHCP adapter and retains a cross-process cooldown
#[test]
fn one_renewal_per_adapter_and_the_cooldown_survives_a_restart() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.route_lost(vec![adapter("Wi-Fi", 3, true, true)]);
    assert_eq!(h.renewed(), [3]);
    let renewed_at = h.now;
    h.done(Outcome::Lease(Lease::Returned));
    assert_eq!(h.sv.engine, None);
    assert_eq!(h.timer(), Some(NO_ROUTE_RETRY_MS));
    h.now += 2000;
    h.fire();
    h.observed(Err(UplinkError::NoDefaultRoute), false);
    assert_eq!(h.renewed(), [3]);
    let persisted = h.last_saved();
    assert_eq!(
        persisted.lease_repairs,
        [LeaseRepair {
            luid: 3,
            utc: renewed_at
        }]
    );

    let mut again = H::new();
    again.now = h.now;
    again.dhcp = vec![adapter("Wi-Fi", 3, true, true)];
    again.send(Input::Start {
        saved: Some(persisted),
        policy: BasePolicy::Complete,
        restore_pending: false,
    });
    again.done(Outcome::Installed(Ok(())));
    again.observed(Err(UplinkError::NoDefaultRoute), false);
    again.now += DHCP_AFTER_MS;
    again.fire();
    again.observed(Err(UplinkError::NoDefaultRoute), false);
    assert!(again.renewed().is_empty());
    again.now = renewed_at + LEASE_COOLDOWN_MS;
    again.fire();
    again.observed(Err(UplinkError::NoDefaultRoute), false);
    assert_eq!(again.renewed(), [3]);
}

// ps: renews Ethernet when the old Wi-Fi disconnects and passes the new route to restart
#[test]
fn manual_reconnect_renews_ethernet_and_restarts_on_its_route() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.dhcp = vec![
        adapter("Wi-Fi", 3, false, true),
        adapter("Ethernet", 9, true, true),
    ];
    h.ok(Command::Reconnect);
    h.observed(Err(UplinkError::NoDefaultRoute), true);
    assert_eq!(h.renewed(), [9]);
    h.done(Outcome::Lease(Lease::Returned));
    assert_eq!(h.timer(), Some(RECONNECT_ROUTE_PAUSE_MS));
    h.fire();
    h.observed(Err(UplinkError::NoDefaultRoute), false);
    assert_eq!(h.timer(), Some(RECONNECT_ROUTE_PAUSE_MS));
    h.fire();
    h.observed(Ok(ethernet()), false);
    assert!(
        h.has(|e| matches!(e, Effect::PermitTransport { uplink, .. } if uplink.name == "Ethernet"))
    );
    h.done(Outcome::Permitted(Ok(())));
    assert!(h.has(
        |e| matches!(e, Effect::StartEngine { mode: EngineMode::Normal, uplink, .. } if uplink == "Ethernet")
    ));
    assert_eq!(h.renewed(), [9]);
}

// ps: renews the new Wi-Fi even while the previous Ethernet interface is cooling down
#[test]
fn renews_the_new_wifi_while_ethernet_cools_down() {
    let mut h = H::new();
    let cooling = vec![LeaseRepair { luid: 9, utc: T0 }];
    h.send(Input::Start {
        saved: saved(Desired::Normal, cooling),
        policy: BasePolicy::Complete,
        restore_pending: false,
    });
    h.done(Outcome::Installed(Ok(())));
    h.observed(Ok(ethernet()), false);
    h.finish_restart();
    h.done(Outcome::Probed(Some((40, EXIT))));
    h.mark();
    h.route_lost(vec![
        adapter("Ethernet", 9, true, true),
        adapter("Wi-Fi", 3, true, true),
    ]);
    assert_eq!(h.renewed(), [3]);
    assert_eq!(h.last_saved().lease_repairs.len(), 2);
}

// ps: prefers the new physical link, skips static addresses and never renews a virtual tunnel
#[test]
fn prefers_the_new_link_and_never_renews_a_virtual_adapter() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    let tunnel = DhcpAdapter {
        wifi_or_ethernet: false,
        ..adapter("virtual", 2, true, true)
    };
    h.route_lost(vec![
        adapter("Wi-Fi", 3, true, true),
        adapter("Ethernet", 9, true, true),
        tunnel,
    ]);
    assert_eq!(h.renewed(), [9]);
}

// ps: leaves a static adapter and a disconnected adapter alone
#[test]
fn leaves_static_and_disconnected_adapters_alone() {
    for dhcp in [
        vec![adapter("Wi-Fi", 3, true, false)],
        vec![adapter("Wi-Fi", 3, false, true)],
        vec![],
    ] {
        let mut h = H::new();
        h.healthy(ConnectMode::Normal, wifi());
        h.route_lost(dhcp);
        assert!(h.renewed().is_empty());
        assert_eq!(h.count(is_stop), 1);
        h.done(Outcome::Stopped(Ok(())));
        h.observed(Err(UplinkError::NoDefaultRoute), false);
        assert_eq!(h.timer(), Some(NO_ROUTE_RETRY_MS));
    }
}

// ps: leaves a recovered route and unclassified query failures alone
#[test]
fn leaves_a_recovered_route_and_a_missing_adapter_alone() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.dhcp = vec![adapter("Wi-Fi", 3, true, true)];
    h.send(Input::NetworkChanged);
    h.observed(Err(UplinkError::NoDefaultRoute), true);
    h.now += DHCP_AFTER_MS;
    h.fire();
    h.observed(Ok(wifi()), true);
    h.done(Outcome::Probed(Some((30, EXIT))));
    // Only a missing default route asks DHCP, not a missing adapter.
    h.send(Input::NetworkChanged);
    h.observed(Err(UplinkError::NoAdapter), true);
    h.now += DHCP_AFTER_MS;
    h.fire();
    h.observed(Err(UplinkError::NoAdapter), true);
    assert!(h.renewed().is_empty());
}

// ps: requires the firewall guard before stopping a running engine
#[test]
fn nothing_observes_or_renews_before_the_block_is_confirmed() {
    let mut h = H::new();
    h.ok(Command::Connect(ConnectMode::Normal));
    h.send(Input::NetworkChanged);
    assert!(h.fx.is_empty());
    h.ok(Command::Reconnect);
    h.done(Outcome::Installed(Err(
        "Не удалось подтвердить фильтры WFP.".into(),
    )));
    assert_eq!(h.sv.protection, Protection::Installing);
    assert_eq!(h.sv.snapshot().busy, None);
    assert_eq!(h.timer(), Some(4000));
    h.send(Input::NetworkChanged);
    assert!(h.fx.is_empty());
    h.fire();
    assert!(h.has(|e| matches!(e, Effect::InstallBase { .. })));
    let unsafe_effect = |e: &Effect| {
        matches!(e, Effect::Observe { .. } | Effect::RenewLease { .. }) || is_stop(e) || is_start(e)
    };
    assert_eq!(h.count(unsafe_effect), 0);
}

// ps: never stops an unrelated engine
#[test]
fn ignores_the_exit_of_an_unrelated_engine() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    let pid = h.sv.engine.unwrap().pid;
    h.send(Input::EngineExited { pid: pid + 1000 });
    assert!(h.fx.is_empty());
    h.send(Input::EngineExited { pid });
    assert!(h.has(|e| matches!(e, Effect::Observe { engine: None, .. })));
}

// ps: does not treat a provider timeout as successful recovery
#[test]
fn an_unconfirmed_renewal_is_not_recovery() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.route_lost(vec![adapter("Wi-Fi", 3, true, true)]);
    h.done(Outcome::Lease(Lease::Unconfirmed));
    assert!(matches!(h.sv.tunnel, Tunnel::Waiting { .. }));
    assert_eq!(h.timer(), Some(NO_ROUTE_RETRY_MS));
    assert_eq!(h.sv.engine, None);
    assert!(!h.has(|e| matches!(e, Effect::Probe { .. })));
}

// ps: restarts the original tunnel mode only after manual reconnect sees the physical route
#[test]
fn manual_reconnect_restarts_payment_only_after_the_route_returns() {
    let mut h = H::new();
    h.healthy(ConnectMode::Payment, wifi());
    h.dhcp = vec![adapter("Wi-Fi", 3, true, true)];
    h.ok(Command::Reconnect);
    h.observed(Err(UplinkError::NoDefaultRoute), true);
    h.done(Outcome::Lease(Lease::Returned));
    h.fire();
    h.observed(Err(UplinkError::NoDefaultRoute), false);
    assert_eq!(
        h.count(|e| matches!(e, Effect::CheckHapp { .. }) || is_start(e)),
        0
    );
    h.fire();
    h.observed(Ok(wifi()), false);
    h.done(Outcome::Happ(Ok(NODE)));
    assert!(
        h.has(|e| matches!(e, Effect::PermitTransport { happ: Some(node), .. } if *node == NODE))
    );
    h.done(Outcome::Permitted(Ok(())));
    assert!(h.has(|e| matches!(
        e,
        Effect::StartEngine { mode: EngineMode::Payment { happ_node }, uplink, .. }
            if *happ_node == NODE.ip && uplink == "Wi-Fi"
    )));
    assert_eq!(h.renewed(), [3]);
}

// --- tests/ProxySwitch.Tests.ps1:606-670, reconnect without rebuilding the policy ---

// ps: forces a reconnect on the same adapter and preserves the firewall policy
#[test]
fn reconnect_restarts_on_the_same_adapter_and_keeps_the_policy() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.ok(Command::Reconnect);
    h.observed(Ok(wifi()), true);
    assert!(h.has(is_stop));
    h.finish_restart();
    assert_eq!(h.count(is_policy_change), 0);
    assert_eq!(h.sv.protection, Protection::Active);
    assert_eq!(
        h.count(|e| matches!(e, Effect::PermitTransport { uplink, .. } if *uplink == wifi())),
        1
    );
}

// ps: rebuilds under the guard when rules or configuration are unsuitable
// With WFP the permits are always replaced in one transaction, under the base block.
#[test]
fn a_mode_change_replaces_the_permits_under_the_block() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.ok(Command::Connect(ConnectMode::Payment));
    assert_eq!(
        (h.last_saved().desired, h.last_saved().generation),
        (Desired::Payment, 2)
    );
    assert!(h.has(is_stop));
    h.done(Outcome::Stopped(Ok(())));
    h.observed(Ok(wifi()), false);
    h.done(Outcome::Happ(Ok(NODE)));
    assert!(h.has(|e| matches!(e, Effect::PermitTransport { happ: Some(_), .. })));
    assert_eq!(h.count(is_policy_change), 0);
    assert_eq!(h.sv.protection, Protection::Active);
    assert_eq!(
        (
            h.journaled(Event::ActionPayment),
            h.journaled(Event::SessionOn)
        ),
        (1, 0)
    );
}

// ps: installs the new engine binding when reusing rules on another adapter
#[test]
fn reconnect_on_another_adapter_binds_the_engine_there() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.ok(Command::Reconnect);
    h.observed(Ok(ethernet()), true);
    h.done(Outcome::Stopped(Ok(())));
    assert!(
        h.has(|e| matches!(e, Effect::PermitTransport { uplink, .. } if *uplink == ethernet()))
    );
    h.done(Outcome::Permitted(Ok(())));
    assert!(h.has(|e| matches!(e, Effect::StartEngine { uplink, .. } if uplink == "Ethernet")));
    h.done(Outcome::Started(Ok(Engine {
        pid: 300,
        tun_luid: 78,
    })));
    assert_eq!(h.sv.snapshot().uplink.as_deref(), Some("Ethernet"));
}

// ps: never reconnects after Off starts
#[test]
fn never_reconnects_after_off_starts() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.ok(Command::Disconnect);
    assert_eq!(h.cmd(Command::Reconnect), Err(ERR_RECONNECT_OFF.into()));
    assert_eq!(
        h.count(|e| is_stop(e) || matches!(e, Effect::Observe { .. })),
        0
    );
    assert_eq!(h.journaled(Event::ActionFailed), 1);
}

// ps: does not stop the engine if protection checks fail
#[test]
fn reconnect_waits_for_a_confirmed_policy() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.send(Input::Resumed);
    h.ok(Command::Reconnect);
    h.done(Outcome::Installed(Err(
        "Не удалось подтвердить фильтры WFP.".into(),
    )));
    assert_eq!(
        h.count(|e| is_stop(e) || matches!(e, Effect::Observe { .. })),
        0
    );
    h.fire();
    h.done(Outcome::Installed(Ok(())));
    h.observed(Ok(wifi()), true);
    // The forced restart runs once the block is confirmed.
    assert!(h.has(is_stop));
}

// ps: keeps recovery pending after a failed start without removing the guard
#[test]
fn a_failed_start_keeps_the_block_and_retries() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.ok(Command::Reconnect);
    h.observed(Ok(wifi()), true);
    h.done(Outcome::Stopped(Ok(())));
    h.done(Outcome::Permitted(Ok(())));
    h.done(Outcome::Started(Err("Ядро остановилось.".into())));
    assert!(matches!(h.sv.tunnel, Tunnel::Retrying { .. }));
    assert_eq!(h.timer(), Some(4000));
    assert_eq!(h.sv.protection, Protection::Active);
    assert_eq!(h.count(is_policy_change), 0);
    assert_eq!(h.journaled(Event::RestartFailed), 1);
    assert_eq!(h.sv.last_error.as_deref(), Some("Ядро остановилось."));
}

// --- Cases from the plan, task 1.5 ---

#[test]
fn late_dhcp_probe_and_engine_results_after_off_change_nothing() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.route_lost(vec![adapter("Wi-Fi", 3, true, true)]);
    let lease_op = h.sv.op;
    h.ok(Command::Disconnect);
    let before = h.sv.snapshot();
    let late = [
        Outcome::Lease(Lease::Returned),
        Outcome::Probed(Some((10, EXIT))),
        Outcome::Started(Ok(Engine {
            pid: 999,
            tun_luid: 1,
        })),
        Outcome::Observed {
            uplink: Ok(wifi()),
            engine_ready: true,
            dhcp: vec![],
        },
    ];
    for outcome in late {
        h.send(Input::Done {
            op: lease_op,
            outcome,
        });
        assert!(h.fx.is_empty());
    }
    h.send(Input::Timer { op: lease_op });
    assert!(h.fx.is_empty());
    assert_eq!(h.sv.snapshot(), before);

    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.fire();
    h.observed(Ok(wifi()), true);
    let probe_op = h.sv.op;
    h.ok(Command::Disconnect);
    h.send(Input::Done {
        op: probe_op,
        outcome: Outcome::Probed(Some((20, EXIT))),
    });
    assert!(h.fx.is_empty());

    let mut h = H::new();
    h.ok(Command::Connect(ConnectMode::Normal));
    h.done(Outcome::Installed(Ok(())));
    h.observed(Ok(wifi()), false);
    h.done(Outcome::Permitted(Ok(())));
    let start_op = h.sv.op;
    h.ok(Command::Disconnect);
    h.send(Input::Done {
        op: start_op,
        outcome: Outcome::Started(Ok(Engine {
            pid: 5,
            tun_luid: 6,
        })),
    });
    assert!(h.fx.is_empty());
    assert_eq!(h.sv.engine, None);
}

#[test]
fn off_during_a_dhcp_wait_writes_off_first_and_can_repeat() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.route_lost(vec![adapter("Wi-Fi", 3, true, true)]);
    assert_eq!(h.step(), Step::Renewing);
    h.ok(Command::Disconnect);
    assert_eq!(
        (h.last_saved().desired, h.last_saved().generation),
        (Desired::Off, 2)
    );
    assert!(h.has(|e| matches!(e, Effect::Teardown { .. })));
    let s = h.sv.snapshot();
    assert_eq!(
        (s.protection, s.tunnel, s.busy),
        (Protection::Removing, Tunnel::Down, Some(Action::Off))
    );
    h.done(Outcome::TornDown(Ok(())));
    let s = h.sv.snapshot();
    assert_eq!(
        (s.protection, s.session, s.busy, s.engine),
        (Protection::Absent, None, None, None)
    );
    h.ok(Command::Disconnect);
    assert!(h.has(|e| matches!(e, Effect::Teardown { .. })));
    h.done(Outcome::TornDown(Ok(())));
    assert_eq!(h.journaled(Event::SessionOff), 2);
}

#[test]
fn a_partial_teardown_keeps_its_message() {
    let message = "Восстановление выполнено частично. Не удалось: удалить фильтр ProxySwitch. Повторите Restore.vbs после устранения причины.";
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.ok(Command::Disconnect);
    h.done(Outcome::TornDown(Err(message.into())));
    assert_eq!(h.sv.protection, Protection::Removing);
    assert_eq!(h.sv.last_error.as_deref(), Some(message));
    assert_eq!(
        (
            h.journaled(Event::RestorePartial),
            h.journaled(Event::SessionOff)
        ),
        (1, 0)
    );
}

#[test]
fn a_repeated_connect_id_runs_once() {
    let mut h = H::new();
    let connect = Input::Command {
        id: 7,
        command: Command::Connect(ConnectMode::Normal),
    };
    h.send(connect.clone());
    assert!(h.has(|e| matches!(e, Effect::InstallBase { .. })));
    h.send(connect);
    assert_eq!(
        h.fx,
        [Effect::Reply {
            id: 7,
            result: Ok(())
        }]
    );
    // Another request for the selected mode is answered without a second session.
    h.ok(Command::Connect(ConnectMode::Normal));
    assert!(!h.has(|e| matches!(e, Effect::InstallBase { .. })));
    assert_eq!(h.journaled(Event::SessionOn), 1);
}

#[test]
fn reconnect_in_off_answers_with_the_powershell_text() {
    let mut h = H::new();
    assert_eq!(
        h.cmd(Command::Reconnect),
        Err("Для реконнекта сначала включите ProxySwitch. При ошибке восстановите сеть через «Отключить».".into())
    );
    assert_eq!(
        (
            h.journaled(Event::ActionReconnect),
            h.journaled(Event::ActionFailed)
        ),
        (1, 1)
    );
}

#[test]
fn connect_without_settings_is_refused() {
    let mut h = H::with(summary(false));
    assert_eq!(
        h.cmd(Command::Connect(ConnectMode::Normal)),
        Err(ERR_HOST.into())
    );
    assert_eq!(h.sv.desired(), Desired::Off);
    assert!(!h.has(|e| matches!(e, Effect::InstallBase { .. })));
}

#[test]
fn on_saves_the_intent_before_the_block_and_confirms_it() {
    let mut h = H::new();
    h.ok(Command::Connect(ConnectMode::Normal));
    let install = h.pos(|e| matches!(e, Effect::InstallBase { .. }));
    assert_eq!(
        (h.last_saved().desired, h.last_saved().generation),
        (Desired::Normal, 1)
    );
    assert!(
        h.pos(|e| matches!(
            e,
            Effect::Journal {
                event: Event::SessionOn,
                ..
            }
        )) < install
    );
    let s = h.sv.snapshot();
    assert_eq!(
        (s.protection, s.busy, s.session),
        (Protection::Installing, Some(Action::On), Some(1))
    );
    h.done(Outcome::Installed(Ok(())));
    assert_eq!(h.sv.protection, Protection::Active);
    assert_eq!(h.journaled(Event::ProtectionReady), 1);
    assert!(h.has(|e| matches!(e, Effect::Observe { engine: None, .. })));
}

#[test]
fn resume_reconfirms_the_policy_then_probes() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.send(Input::Resumed);
    assert!(h.has(|e| matches!(e, Effect::InstallBase { .. })));
    h.done(Outcome::Installed(Ok(())));
    assert!(h.has(|e| matches!(
        e,
        Effect::Observe {
            engine: Some(_),
            ..
        }
    )));
    assert_eq!(h.journaled(Event::ProtectionReady), 0);
    h.observed(Ok(wifi()), true);
    assert!(h.has(|e| matches!(e, Effect::Probe { .. })));
    assert_eq!(h.count(is_stop), 0);
}

#[test]
fn damaged_state_with_filters_keeps_the_block() {
    let mut h = H::new();
    h.send(Input::Start {
        saved: None,
        policy: BasePolicy::Complete,
        restore_pending: false,
    });
    let s = h.sv.snapshot();
    assert_eq!(
        (s.desired, s.protection),
        (Desired::Unknown, Protection::Active)
    );
    assert_eq!(s.last_error.as_deref(), Some(ERR_DAMAGED));
    assert!(h.saved.is_none());
    assert!(!h.has(is_policy_change));
    assert_eq!(h.cmd(Command::Reconnect), Err(ERR_RECONNECT_OFF.into()));
    h.ok(Command::Disconnect);
    assert!(h.has(|e| matches!(e, Effect::Teardown { .. })));
}

#[test]
fn startup_reconciliation_follows_the_table() {
    // At boot the temporary Off permits have expired while both base blocks remain.
    let mut h = H::new();
    h.send(Input::Start {
        saved: saved(Desired::Off, vec![]),
        policy: BasePolicy::Complete,
        restore_pending: false,
    });
    assert_eq!(h.last_saved().desired, Desired::Normal);
    assert_eq!(h.sv.protection, Protection::Active);
    assert!(h.has(|e| matches!(e, Effect::InstallBase { .. })));
    assert!(!h.has(|e| matches!(e, Effect::Teardown { .. })));

    // A service restart in the same boot honours a completed manual Off.
    let mut h = H::new();
    h.send(Input::Start {
        saved: saved(Desired::Off, vec![]),
        policy: BasePolicy::Paused,
        restore_pending: false,
    });
    assert!(h.fx.is_empty());
    // A first installation while Off must atomically arm next boot and keep today's direct path.
    h.send(Input::Start {
        saved: saved(Desired::Off, vec![]),
        policy: BasePolicy::Absent,
        restore_pending: false,
    });
    assert!(h.has(|e| matches!(e, Effect::Teardown { .. })));

    // Normal: install the block and connect in the same session.
    let mut h = H::new();
    h.send(Input::Start {
        saved: saved(Desired::Normal, vec![]),
        policy: BasePolicy::Absent,
        restore_pending: false,
    });
    assert!(h.has(|e| matches!(e, Effect::InstallBase { .. })));
    assert_eq!(h.sv.snapshot().session, Some(5));
    h.done(Outcome::Installed(Ok(())));
    assert!(h.has(|e| matches!(e, Effect::Observe { .. })));

    // Payment: install the block and wait for Happ under it.
    let mut h = H::new();
    h.send(Input::Start {
        saved: saved(Desired::Payment, vec![]),
        policy: BasePolicy::Complete,
        restore_pending: false,
    });
    h.done(Outcome::Installed(Ok(())));
    h.observed(Ok(wifi()), false);
    h.done(Outcome::Happ(Err(
        "Happ (xray.exe) не слушает SOCKS5 на 127.0.0.1:10808.".into(),
    )));
    assert!(matches!(h.sv.tunnel, Tunnel::Retrying { .. }));
    assert_eq!(h.timer(), Some(4000));
    assert_eq!(h.sv.protection, Protection::Active);
    assert_eq!(h.count(is_start), 0);

    // First installation with neither saved state nor filters: persist Off and arm the next boot.
    let mut h = H::new();
    h.send(Input::Start {
        saved: None,
        policy: BasePolicy::Absent,
        restore_pending: false,
    });
    assert_eq!(h.last_saved().desired, Desired::Off);
    assert_eq!(h.sv.desired(), Desired::Off);
}

#[test]
fn hybrid_wake_reapplies_payment_while_an_ordinary_wake_can_restore_explicit_off() {
    for same_logon in [true, false] {
        let mut h = H::new();
        let mut previous = saved(Desired::Off, vec![]).unwrap();
        previous.routing_mode = ConnectMode::Payment;
        h.send(Input::Start {
            saved: Some(previous),
            policy: BasePolicy::Paused,
            restore_pending: false,
        });
        h.send(Input::WakeFromSealedSleep {
            restore_manual_off: same_logon,
        });
        if same_logon {
            assert_eq!(h.sv.desired(), Desired::Off);
            assert!(h.has(|e| matches!(e, Effect::Teardown { .. })));
        } else {
            assert_eq!(h.sv.desired(), Desired::Payment);
            assert!(h.has(|e| matches!(e, Effect::InstallBase { .. })));
            assert!(!h.has(|e| matches!(e, Effect::Teardown { .. })));
        }
    }
}

#[test]
fn suspending_stops_engine_and_ignores_network_teardown_until_wake() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.send(Input::Suspending);
    assert!(h.has(is_stop));
    h.send(Input::NetworkChanged);
    assert!(h.fx.is_empty());
    h.done(Outcome::Stopped(Ok(())));
    assert!(h.sv.engine.is_none());
    h.send(Input::NetworkChanged);
    assert!(h.fx.is_empty());

    h.send(Input::WakeFromSealedSleep {
        restore_manual_off: false,
    });
    assert!(h.has(|e| matches!(e, Effect::InstallBase { .. })));
    h.done(Outcome::Installed(Ok(())));
    h.observed(Ok(wifi()), false);
    h.finish_restart();
    h.done(Outcome::Probed(Some((25, EXIT))));
    assert!(matches!(h.sv.tunnel, Tunnel::Verified { .. }));
}

#[test]
fn wake_from_sealed_sleep_clears_failures_and_forces_clean_engine_restart() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.sv.failed_uplinks.push(wifi().signature);
    h.sv.last_probe_restart = Some(h.now);
    h.sv.retry_delay = 30;
    h.send(Input::WakeFromSealedSleep {
        restore_manual_off: false,
    });
    assert!(h.sv.failed_uplinks.is_empty());
    assert_eq!(h.sv.retry_delay, FIRST_RETRY_S);
    assert_eq!(h.sv.last_probe_restart, None);
    h.done(Outcome::Installed(Ok(())));
    h.observed(Ok(wifi()), true);
    assert!(h.has(is_stop));
}

#[test]
fn only_a_confirmed_manual_pause_or_first_install_can_grant_direct_access_on_start() {
    for policy in [
        BasePolicy::Complete,
        BasePolicy::Partial,
        BasePolicy::Remnants,
        BasePolicy::MissingArmed,
    ] {
        let mut h = H::new();
        h.send(Input::Start {
            saved: saved(Desired::Off, vec![]),
            policy,
            restore_pending: false,
        });
        assert_eq!(h.last_saved().desired, Desired::Normal);
        assert!(h.has(|e| matches!(e, Effect::InstallBase { .. })));
        assert!(!h.has(|e| matches!(e, Effect::Teardown { .. })));
    }
    let mut h = H::new();
    h.fail_save = true;
    h.send(Input::Start {
        saved: None,
        policy: BasePolicy::Absent,
        restore_pending: false,
    });
    assert_eq!(h.sv.desired(), Desired::Unknown);
    assert!(h.has(|e| matches!(
        e,
        Effect::InstallBase {
            apply_system_changes: false,
            ..
        }
    )));
    assert!(!h.has(|e| matches!(e, Effect::Teardown { .. })));
    h.done(Outcome::Installed(Ok(())));
    assert_eq!(h.sv.last_error.as_deref(), Some("Диск недоступен"));
}

#[test]
fn snapshots_are_published_only_on_change() {
    let published = |h: &H| {
        h.fx.iter().find_map(|e| match e {
            Effect::Publish(s) => Some(s.seq),
            _ => None,
        })
    };
    let mut h = H::new();
    h.send(Input::NetworkChanged);
    assert!(h.fx.is_empty());
    h.ok(Command::Connect(ConnectMode::Normal));
    let first = published(&h).unwrap();
    h.send(Input::NetworkChanged);
    assert_eq!(published(&h), None);
    h.done(Outcome::Installed(Ok(())));
    assert_eq!(published(&h), Some(first + 1));
}

#[test]
fn payment_without_happ_waits_under_the_block_with_the_engine_stopped() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.ok(Command::Connect(ConnectMode::Payment));
    h.done(Outcome::Stopped(Ok(())));
    h.observed(Ok(wifi()), false);
    h.done(Outcome::Happ(Err(
        "Переключите Happ в режим прокси без TUN.".into(),
    )));
    assert_eq!(h.sv.engine, None);
    assert_eq!(h.sv.protection, Protection::Active);
    assert!(matches!(h.sv.tunnel, Tunnel::Retrying { .. }));
    assert_eq!(
        h.count(|e| is_start(e) || matches!(e, Effect::PermitTransport { .. })),
        0
    );
    // Once Happ is ready the retry starts Payment without another stop.
    h.fire();
    h.observed(Ok(wifi()), false);
    assert!(h.has(|e| matches!(e, Effect::CheckHapp { .. })));
    h.done(Outcome::Happ(Ok(NODE)));
    h.done(Outcome::Permitted(Ok(())));
    assert!(h.has(|e| matches!(
        e,
        Effect::StartEngine {
            mode: EngineMode::Payment { .. },
            ..
        }
    )));
}

// --- tests/Feedback.Tests.ps1: observation.json became the snapshot's `tunnel` ---

// ps: updates the timestamp and keeps the stage start through repeated successful probes
#[test]
fn repeated_probes_update_the_time_and_keep_the_stage_start() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.now += 15_000;
    h.fire();
    h.observed(Ok(wifi()), true);
    h.done(Outcome::Probed(Some((35, EXIT))));
    assert_eq!(
        h.sv.tunnel,
        Tunnel::Verified {
            at: T0 + 15_000,
            latency_ms: 35
        }
    );
    assert_eq!(h.journaled(Event::ProbeVerified), 0);
    h.send(Input::NetworkChanged);
    h.observed(Err(UplinkError::NoAdapter), true);
    let waiting_since = h.now;
    h.now += NO_ROUTE_RETRY_MS;
    h.fire();
    h.observed(Err(UplinkError::NoAdapter), true);
    assert_eq!(
        h.sv.tunnel,
        Tunnel::Waiting {
            since: waiting_since
        }
    );
    assert_eq!(h.journaled(Event::ProbeWaiting), 1);
}

// ps: ignores observations from another engine or session
#[test]
fn a_new_engine_or_session_starts_without_the_old_verification() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    h.send(Input::NetworkChanged);
    h.observed(Ok(ethernet()), true);
    assert_eq!(h.sv.tunnel, Tunnel::Starting);
    h.finish_restart();
    assert!(matches!(h.sv.tunnel, Tunnel::Checking { .. }));
    let first_session = h.sv.snapshot().session;
    h.ok(Command::Disconnect);
    h.done(Outcome::TornDown(Ok(())));
    h.ok(Command::Connect(ConnectMode::Normal));
    let s = h.sv.snapshot();
    assert_eq!((s.tunnel, s.engine), (Tunnel::Down, None));
    assert_ne!(s.session, first_session);
}

#[test]
fn connect_is_refused_while_password_migration_is_pending() {
    let mut settings = summary(true);
    settings.password_stored = false;
    settings.password_migration_pending = true;
    let mut h = H::with(settings);
    assert_eq!(
        h.cmd(Command::Connect(ConnectMode::Normal)),
        Err(ERR_PASSWORD_MIGRATION.into())
    );
    assert_eq!(h.sv.desired(), Desired::Off);
    assert!(!h.has(|e| matches!(e, Effect::InstallBase { .. })));
}

#[test]
fn boot_blocks_without_starting_an_engine_until_credentials_are_available() {
    for policy in [
        BasePolicy::Absent,
        BasePolicy::Remnants,
        BasePolicy::Partial,
        BasePolicy::Complete,
    ] {
        let mut settings = summary(true);
        settings.password_stored = false;
        settings.password_migration_pending = true;
        let mut h = H::with(settings);
        h.send(Input::Start {
            saved: saved(Desired::Payment, vec![]),
            policy,
            restore_pending: false,
        });
        assert_eq!(h.last_saved().desired, Desired::Off);
        assert_eq!(h.last_saved().routing_mode, ConnectMode::Payment);
        assert!(h.has(|e| matches!(
            e,
            Effect::InstallBase {
                apply_system_changes: false,
                ..
            }
        )));
        h.done(Outcome::Installed(Ok(())));
        assert_eq!(h.sv.protection, Protection::Active);
        assert_eq!(h.sv.last_error.as_deref(), Some(ERR_PASSWORD_MIGRATION));
        assert!(!h.has(|e| matches!(e, Effect::Observe { .. } | Effect::StartEngine { .. })));
        h.ok(Command::Disconnect);
        h.done(Outcome::TornDown(Ok(())));
        assert_eq!(h.sv.protection, Protection::Absent);
    }
}

#[test]
fn disconnect_with_same_id_as_prior_connect_still_runs_teardown() {
    let mut h = H::new();
    h.send(Input::Command {
        id: 2,
        command: Command::Connect(ConnectMode::Normal),
    });
    assert!(h.has(|e| matches!(e, Effect::InstallBase { .. })));
    h.send(Input::Command {
        id: 2,
        command: Command::Disconnect,
    });
    assert!(h.has(|e| matches!(e, Effect::Teardown { .. })));
    assert_eq!(h.sv.desired(), Desired::Off);
}

#[test]
fn engine_exit_before_the_tun_permit_ignores_its_late_reply() {
    let mut h = H::new();
    h.ok(Command::Connect(ConnectMode::Normal));
    h.done(Outcome::Installed(Ok(())));
    h.observed(Ok(wifi()), false);
    h.done(Outcome::Permitted(Ok(())));
    h.done(Outcome::Started(Ok(Engine {
        pid: 100,
        tun_luid: 77,
    })));
    let permit = h.sv.op;
    h.send(Input::EngineExited { pid: 100 });
    assert!(matches!(h.sv.tunnel, Tunnel::Retrying { .. }));
    assert!(h.sv.engine.is_none());
    h.send(Input::Done {
        op: permit,
        outcome: Outcome::TunPermitted(Ok(())),
    });
    assert!(h.fx.is_empty());
}

#[test]
fn engine_exit_during_initial_probe_backs_off_instead_of_looping() {
    let mut h = H::new();
    h.ok(Command::Connect(ConnectMode::Normal));
    h.done(Outcome::Installed(Ok(())));
    h.observed(Ok(wifi()), false);
    h.finish_restart();
    let pid = h.sv.engine.unwrap().pid;
    assert_eq!(h.step(), Step::Probing(1));
    h.send(Input::EngineExited { pid });
    assert_eq!(h.sv.engine, None);
    assert!(matches!(h.sv.tunnel, Tunnel::Retrying { .. }));
    assert_eq!(h.timer(), Some(4000));
    assert!(!h.has(|e| matches!(e, Effect::Observe { .. })));
}

#[test]
fn engine_exit_during_an_observation_restarts_at_once() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    let pid = h.sv.engine.unwrap().pid;
    h.fire();
    assert_eq!(h.step(), Step::Observing);
    h.send(Input::EngineExited { pid });
    // The observation looked at the engine before it exited.
    h.observed(Ok(wifi()), true);
    assert_eq!(h.count(|e| matches!(e, Effect::Probe { .. })), 0);
    assert_eq!(h.step(), Step::Permitting);
    h.finish_restart();
    h.done(Outcome::Probed(Some((40, EXIT))));
    assert!(matches!(h.sv.tunnel, Tunnel::Verified { .. }));
}

#[test]
fn an_unproven_engine_that_exits_after_a_network_change_backs_off() {
    for exit_at in [
        Step::Observing,
        Step::HealthProbing,
        Step::Wait(Then::Observe),
    ] {
        let mut h = H::new();
        h.ok(Command::Connect(ConnectMode::Normal));
        h.done(Outcome::Installed(Ok(())));
        h.observed(Ok(wifi()), false);
        h.finish_restart();
        let pid = h.sv.engine.unwrap().pid;
        h.send(Input::NetworkChanged);
        h.done(Outcome::Probed(None));
        if exit_at != Step::Observing {
            h.observed(Ok(wifi()), true);
        }
        if exit_at == Step::Wait(Then::Observe) {
            h.done(Outcome::Probed(None));
        }
        assert_eq!(h.step(), exit_at);
        h.send(Input::EngineExited { pid });
        assert!(matches!(h.sv.tunnel, Tunnel::Retrying { .. }));
        assert_eq!(h.timer(), Some(4000));
        assert_eq!(h.count(is_start), 1);
    }
}

#[test]
fn a_new_tunnel_keeps_the_fast_probe_pace_after_a_network_change() {
    let mut h = H::new();
    h.ok(Command::Connect(ConnectMode::Normal));
    h.done(Outcome::Installed(Ok(())));
    h.observed(Ok(wifi()), false);
    h.finish_restart();
    // The new TUN reports itself as a network change.
    h.send(Input::NetworkChanged);
    h.done(Outcome::Probed(None));
    h.observed(Ok(wifi()), true);
    h.done(Outcome::Probed(None));
    assert_eq!(h.timer(), Some(PROBE_PAUSE_MS));
    h.fire();
    h.observed(Ok(wifi()), true);
    h.done(Outcome::Probed(Some((40, EXIT))));
    assert!(matches!(h.sv.tunnel, Tunnel::Verified { .. }));
    assert_eq!(h.count(is_start), 1);
}

#[test]
fn failed_stop_engine_still_clears_engine_handle() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    assert!(h.sv.engine.is_some());
    h.ok(Command::Reconnect);
    h.observed(Ok(wifi()), true);
    assert_eq!(h.step(), Step::Stopping);
    h.done(Outcome::Stopped(Err(
        "Адаптер ProxySwitch не исчез после остановки sing-box.".into(),
    )));
    assert_eq!(h.sv.engine, None);
    assert!(matches!(h.sv.tunnel, Tunnel::Retrying { .. }));
}

#[test]
fn storage_failure_prevents_on_and_off_from_touching_the_network() {
    let mut h = H::new();
    h.fail_save = true;
    assert_eq!(
        h.cmd(Command::Connect(ConnectMode::Normal)),
        Err("Диск недоступен".into())
    );
    assert_eq!(h.sv.desired(), Desired::Off);
    assert!(!h.has(is_policy_change));
    assert_eq!(h.journaled(Event::SessionOn), 0);

    h.fail_save = false;
    h.healthy(ConnectMode::Normal, wifi());
    h.fail_save = true;
    assert_eq!(h.cmd(Command::Disconnect), Err("Диск недоступен".into()));
    assert_eq!(h.last_saved().desired, Desired::Normal);
    assert_eq!(h.sv.snapshot().protection, Protection::Active);
    assert!(h.sv.snapshot().engine.is_some());
    assert!(!h.has(is_policy_change));
    assert_eq!(h.journaled(Event::RestorePartial), 1);

    h.fail_save = false;
    h.ok(Command::Disconnect);
    assert_eq!(h.last_saved().desired, Desired::Off);
    assert!(h.has(|e| matches!(e, Effect::Teardown { .. })));
}

#[test]
fn startup_finishes_pause_cleanup_without_creating_an_exception_from_a_partial_policy() {
    for (policy, restore_pending) in [(BasePolicy::Absent, true), (BasePolicy::Paused, true)] {
        let mut h = H::new();
        h.send(Input::Start {
            saved: saved(Desired::Off, vec![]),
            policy,
            restore_pending,
        });
        assert_eq!(h.sv.protection, Protection::Removing);
        assert!(h.has(|e| matches!(e, Effect::Teardown { .. })));
    }
}

#[test]
fn partial_base_is_repaired_before_connect_and_unknown_never_starts_an_engine() {
    for desired in [None, Some(Desired::Normal)] {
        let mut h = H::new();
        h.send(Input::Start {
            saved: desired.and_then(|d| saved(d, vec![])),
            policy: BasePolicy::Partial,
            restore_pending: false,
        });
        assert_eq!(h.sv.protection, Protection::Installing);
        assert!(h.has(|e| matches!(e, Effect::InstallBase { apply_system_changes, .. } if *apply_system_changes == desired.is_some())));
        assert!(!h.has(is_start));
        h.done(Outcome::Installed(Ok(())));
        assert_eq!(h.sv.protection, Protection::Active);
        assert_eq!(
            h.has(|e| matches!(e, Effect::Observe { .. })),
            desired.is_some()
        );
        if desired.is_none() {
            assert_eq!(h.sv.desired(), Desired::Unknown);
            assert_eq!(h.sv.last_error.as_deref(), Some(ERR_DAMAGED));
            assert!(h.saved.is_none());
        }
    }
}

#[test]
fn changing_payment_or_losing_its_listener_retires_grants_before_waiting_for_a_route() {
    for change_mode in [true, false] {
        let mut h = H::new();
        h.healthy(ConnectMode::Payment, wifi());
        if change_mode {
            h.ok(Command::Connect(ConnectMode::Normal));
        } else {
            h.fire();
            assert!(
                h.has(|e| matches!(e, Effect::Observe { happ: Some(node), .. } if *node == NODE))
            );
            h.done(Outcome::HappChanged("Happ недоступен".into()));
        }
        assert!(h.has(is_stop));
        assert!(!matches!(h.sv.tunnel, Tunnel::Verified { .. }));
        h.done(Outcome::Stopped(Ok(())));
        h.observed(Err(UplinkError::NoDefaultRoute), false);
        assert!(h.sv.engine.is_none());
        assert!(h.sv.happ.is_none());
        assert_eq!(h.sv.protection, Protection::Active);
    }
}

#[test]
fn resolved_proxy_ip_change_under_active_protection_restarts_live_tunnel() {
    let mut initial = summary(true);
    initial.proxy = Some("мейн · HTTP 192.0.2.1:8080".into());
    let mut h = H::with(initial.clone());
    h.healthy(ConnectMode::Normal, wifi());
    assert!(h.sv.engine.is_some());

    h.send(Input::Settings {
        summary: initial.clone(),
        max_retry_delay: 30,
    });
    assert!(!h.has(is_stop));
    assert!(matches!(h.sv.tunnel, Tunnel::Verified { .. }));

    let mut rotated = initial;
    rotated.proxy = Some("мейн · HTTP 192.0.2.2:8080".into());
    h.send(Input::Settings {
        summary: rotated,
        max_retry_delay: 30,
    });
    assert!(h.has(is_stop));
    assert_eq!(h.sv.tunnel, Tunnel::Starting);
}

#[test]
fn resolved_proxy_ip_change_while_installing_does_not_cancel_install_base() {
    let mut initial = summary(true);
    initial.proxy = Some("мейн · HTTP 192.0.2.1:8080".into());
    let mut h = H::with(initial.clone());
    h.healthy(ConnectMode::Normal, wifi());

    h.send(Input::WakeFromSealedSleep {
        restore_manual_off: false,
    });
    assert!(h.has(|e| matches!(e, Effect::InstallBase { .. })));

    let mut rotated = initial;
    rotated.proxy = Some("мейн · HTTP 192.0.2.2:8080".into());
    h.send(Input::Settings {
        summary: rotated.clone(),
        max_retry_delay: 30,
    });
    assert!(!h.has(is_stop));
    assert_eq!(h.sv.snapshot().settings.proxy, rotated.proxy);

    h.done(Outcome::Installed(Ok(())));
    assert!(h.has(|e| matches!(e, Effect::Observe { .. })));
}

#[test]
fn unavailable_tsubasa_allows_return_to_proxy_without_disabling_protection() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    let original = h.sv.snapshot().settings;
    let mut beta = original.clone();
    beta.version += 1;
    beta.tsubasa = true;
    beta.tsubasa_configured = true;
    beta.proxy_profiles.active = "Tsubasa".into();
    h.send(Input::Settings {
        summary: beta,
        max_retry_delay: 30,
    });
    assert!(h.has(is_stop));
    h.done(Outcome::Stopped(Ok(())));
    h.observed(Ok(wifi()), false);
    h.done(Outcome::Permitted(Ok(())));
    h.done(Outcome::Started(Err("Tsubasa timeout".into())));
    let snapshot = h.sv.snapshot();
    assert!(snapshot.can_select_proxy_profile());
    assert!(matches!(snapshot.tunnel, Tunnel::Retrying { .. }));
    assert_eq!(snapshot.protection, Protection::Active);
    let mut previous = original;
    previous.version += 2;
    h.send(Input::Settings {
        summary: previous,
        max_retry_delay: 30,
    });
    assert_eq!(h.sv.snapshot().busy, Some(Action::Reconnect));
    if h.has(is_stop) {
        h.done(Outcome::Stopped(Ok(())));
    }
    h.observed(Ok(wifi()), false);
    h.done(Outcome::Permitted(Ok(())));
    assert!(h.has(is_start));
    assert!(!h.sv.snapshot().settings.tsubasa);
    assert_eq!(h.sv.protection, Protection::Active);
    assert_eq!(h.count(is_policy_change), 0);
}

#[test]
fn changing_bypass_domains_while_connected_restarts_engine_under_active_protection() {
    let mut h = H::new();
    h.healthy(ConnectMode::Normal, wifi());
    let mut next_settings = summary(true);
    next_settings.version = 2;
    next_settings.bypass_domains = vec!["portal.example.org".into()];
    h.send(Input::Settings {
        summary: next_settings,
        max_retry_delay: 30,
    });
    assert!(h.has(is_stop));
    assert_eq!(h.sv.snapshot().busy, Some(Action::Reconnect));
    assert_eq!(h.sv.protection, Protection::Active);
    h.done(Outcome::Stopped(Ok(())));
    h.observed(Ok(wifi()), false);
    assert!(h.has(|effect| matches!(effect, Effect::PermitTransport { .. })));
    h.done(Outcome::Permitted(Ok(())));
    assert!(h.has(is_start));
}
