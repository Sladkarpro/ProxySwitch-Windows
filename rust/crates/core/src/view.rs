//! The window's view model (task 1.9): the branches and texts of `Update-UI`
//! (`ProxySwitch.ps1:1499-1661`) and the colors of `Set-ViewStatus`, computed from a snapshot.

use crate::Millis;
use crate::ipc::{Action, Desired, Protection, Snapshot, Tunnel};
use crate::journal::civil;

/// What the window knows about the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link<'a> {
    /// No answer yet since the window started.
    Checking,
    /// The pipe is gone or the server is not ProxySwitchSvc.
    Lost,
    Up(&'a Snapshot),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    On,
    Off,
    Payment,
    Reconnect,
    Settings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiLocal {
    pub operation: Option<Operation>,
    pub link_changed: Option<Millis>,
    pub now: Millis,
    pub offset_minutes: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Off,
    On,
    Payment,
    Busy,
    Attention,
}

impl Phase {
    /// `$discColors`, 0xRRGGBB.
    pub fn disc(self) -> u32 {
        match self {
            Self::On => 0x10B981,
            Self::Payment => 0x7C3AED,
            Self::Off => 0x334155,
            Self::Busy => 0x0284C7,
            Self::Attention => 0xD97706,
        }
    }

    /// `$glowColors`, three gradient stops, 0xAARRGGBB.
    pub fn glow(self) -> [u32; 3] {
        match self {
            Self::On => [0x6610B981, 0x2210B981, 0x0010B981],
            Self::Payment => [0x668B5CF6, 0x228B5CF6, 0x008B5CF6],
            Self::Off => [0x38334155, 0x14334155, 0x00334155],
            Self::Busy => [0x660EA5E9, 0x220EA5E9, 0x000EA5E9],
            Self::Attention => [0x66F59E0B, 0x22F59E0B, 0x00F59E0B],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dot {
    On,
    Warn,
    Off,
}

impl Dot {
    pub fn color(self) -> u32 {
        match self {
            Self::On => 0x10B981,
            Self::Warn => 0xF59E0B,
            Self::Off => 0x64748B,
        }
    }
}

pub const ACTIVE_TEXT: u32 = 0xF8FAFC;
pub const MUTED_TEXT: u32 = 0x64748B;

/// What the power button and its tray item do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Power {
    Connect,
    Disconnect,
    /// `proxyswitch-svc.exe off --notify` through UAC (task 4.3).
    Repair,
    Wait,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Enabled {
    pub proxy_profiles: bool,
    pub exceptions: bool,
    pub power: bool,
    pub protocol: bool,
    pub quit: bool,
    pub journal: bool,
    pub autostart: bool,
    pub settings: bool,
    pub payment: bool,
    pub reconnect: bool,
    pub repair: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    pub proxy_profiles: crate::ipc::ProxyProfiles,
    pub bypass_domains_count: usize,
    pub phase: Phase,
    pub title: String,
    pub detail: String,
    pub power: Power,
    /// Tooltip, accessible name of the power button and text of its tray item.
    pub power_label: &'static str,
    pub kill_switch: (Dot, &'static str),
    pub uplink: String,
    /// Uptime, mode, exit address and proxy of a verified tunnel, one per line; empty otherwise.
    pub info: String,
    pub quit_label: &'static str,
    pub payment_checked: bool,
    pub protocol_switch: Option<bool>,
    pub enabled: Enabled,
    /// How soon the window redraws without an event.
    pub refresh_ms: u32,
}

impl View {
    pub fn tray_text(&self) -> String {
        format!("ProxySwitch · {}", self.title)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupAction {
    OpenSettings,
    Nothing,
    /// Off is saved but its teardown has not finished: decide on a later snapshot.
    AwaitOff,
    /// Legacy password has not been migrated to the service yet: wait before connecting.
    AwaitMigration,
}

/// The first decision of the window (task 4.3), manual or with `--startup`. Saved Normal and
/// Payment the service has restored already.
pub fn startup_action(snapshot: &Snapshot, startup: bool) -> StartupAction {
    match (snapshot.desired, snapshot.protection) {
        (Desired::Off, Protection::Absent) if snapshot.settings.password_migration_pending => {
            StartupAction::AwaitMigration
        }
        (Desired::Off, Protection::Absent) if snapshot.settings.configured => {
            StartupAction::Nothing
        }
        (Desired::Off, Protection::Absent) if startup => StartupAction::Nothing,
        (Desired::Off, Protection::Absent) => StartupAction::OpenSettings,
        (Desired::Off, _) => StartupAction::AwaitOff,
        _ => StartupAction::Nothing,
    }
}

pub fn render(link: Link, local: &UiLocal) -> View {
    let mut view = View {
        proxy_profiles: match link {
            Link::Up(snapshot) => snapshot.settings.proxy_profiles.clone(),
            _ => Default::default(),
        },
        bypass_domains_count: match link {
            Link::Up(snapshot) => snapshot.settings.bypass_domains.len(),
            _ => 0,
        },
        phase: Phase::Off,
        title: String::new(),
        detail: String::new(),
        power: Power::Wait,
        power_label: "Подождите",
        kill_switch: (Dot::Off, ""),
        uplink: String::new(),
        info: String::new(),
        quit_label: "Выйти",
        payment_checked: false,
        protocol_switch: match link {
            Link::Up(snapshot) => Some(snapshot.settings.tsubasa),
            _ => None,
        },
        enabled: Enabled::default(),
        refresh_ms: 650,
    };
    let snapshot = match link {
        Link::Up(snapshot) => Some(snapshot),
        _ => None,
    };
    let busy = local.operation.or_else(|| {
        snapshot.and_then(|s| s.busy).map(|action| match action {
            Action::On => Operation::On,
            Action::Off => Operation::Off,
            Action::Payment => Operation::Payment,
            Action::Reconnect => Operation::Reconnect,
        })
    });
    if let Some(operation) = busy {
        busy_view(
            &mut view,
            operation,
            snapshot.is_some_and(|s| s.protection == Protection::Installing),
        );
        return view;
    }
    view.enabled = Enabled {
        proxy_profiles: snapshot.is_some_and(Snapshot::can_select_proxy_profile),
        exceptions: snapshot.is_some_and(Snapshot::can_edit_bypass_domains),
        protocol: snapshot.is_some_and(Snapshot::can_select_proxy_profile),
        quit: true,
        journal: true,
        ..Enabled::default()
    };
    match link {
        Link::Checking => {
            view.phase = Phase::Busy;
            view.title = "Проверяем состояние".into();
            view.kill_switch = (Dot::Off, "Проверка…");
            view.uplink = "Диагностика".into();
        }
        Link::Lost => {
            view.phase = Phase::Attention;
            view.title = "Состояние неизвестно".into();
            view.detail =
                "Служба ProxySwitch не отвечает. Нажмите, чтобы восстановить сеть.".into();
            view.power = Power::Repair;
            view.power_label = "Восстановить сеть";
            view.kill_switch = (Dot::Off, "Нет данных");
            view.uplink = "Служба недоступна".into();
            view.enabled.power = true;
            view.enabled.repair = true;
        }
        Link::Up(snapshot) => {
            up_view(&mut view, snapshot, local);
        }
    }
    view.refresh_ms = match (link, view.phase) {
        (Link::Checking, _) => 650,
        (_, Phase::Busy | Phase::Attention) => 800,
        _ => 2000,
    };
    view
}

fn busy_view(view: &mut View, operation: Operation, installing: bool) {
    view.phase = Phase::Busy;
    view.kill_switch = (Dot::Warn, "Выполняется…");
    view.uplink = match operation {
        Operation::On => "On",
        Operation::Off => "Off",
        Operation::Payment => "Payment",
        Operation::Reconnect => "Reconnect",
        Operation::Settings => "Операция",
    }
    .into();
    // Until the block is confirmed the window says so (plan, section 1).
    view.title = if installing {
        "Включаем защиту"
    } else {
        match operation {
            Operation::On => "Подключение…",
            Operation::Off => "Восстановление сети…",
            Operation::Reconnect => "Переподключение…",
            Operation::Payment => "Смена режима…",
            Operation::Settings => "Применение настроек…",
        }
    }
    .into();
}

fn up_view(view: &mut View, s: &Snapshot, local: &UiLocal) {
    let session = matches!(s.desired, Desired::Normal | Desired::Payment);
    let present = s.desired != Desired::Off || s.protection != Protection::Absent;
    // A block without a working session: damaged state or an Off that stopped half way.
    let stranded = s.desired == Desired::Unknown || (!session && present);
    view.enabled.settings = !present;
    view.enabled.repair = true;
    view.enabled.power = true;
    view.enabled.autostart = s.settings.configured;
    view.enabled.payment = !present || session;
    view.enabled.reconnect = session;
    view.payment_checked =
        s.desired.routing_mode_or(s.routing_mode) == crate::ipc::ConnectMode::Payment;
    view.quit_label = if present {
        "Отключить и выйти"
    } else {
        "Выйти"
    };
    (view.power, view.power_label) = match (s.desired, present) {
        (Desired::Unknown, _) => (Power::Repair, "Восстановить сеть"),
        (_, true) => (Power::Disconnect, "Отключить"),
        (_, false) => (Power::Connect, "Включить"),
    };
    if stranded {
        view.phase = Phase::Attention;
        view.title = "Требуется восстановление".into();
        view.detail = "Нажмите кнопку питания, чтобы восстановить сеть".into();
        if s.desired == Desired::Off
            && s.protection == Protection::Active
            && (!s.settings.configured || s.settings.password_migration_pending)
        {
            view.title = "Нужны настройки прокси".into();
            view.power_label = "Вернуть интернет";
            view.detail = "Прямой трафик заблокирован. Чтобы изменить настройки, верните интернет до перезагрузки.".into();
        }
        view.kill_switch = match s.protection {
            Protection::Active => (Dot::Warn, "Блок активен"),
            Protection::Absent => (Dot::Off, "Kill Switch выкл"),
            Protection::Removing | Protection::Installing => (Dot::Warn, "Блок не подтверждён"),
        };
        view.uplink = "Требуется сброс".into();
        return;
    }
    if !session {
        view.phase = Phase::Off;
        view.title = "Отключено".into();
        view.detail = if s.settings.password_migration_pending {
            "Введите пароль прокси в «Настройки»".into()
        } else {
            "Прямые соединения разрешены до перезагрузки.".into()
        };
        view.kill_switch = (Dot::Off, "Kill Switch выкл");
        view.uplink = "Прямая сеть".into();
        return;
    }
    let fresh = match s.tunnel {
        Tunnel::Verified { at, .. } => {
            let max_age = (u64::from(s.settings.health_interval) + 20) * 1000;
            s.protection == Protection::Active
                && local.now >= at
                && local.now - at <= max_age
                && local.link_changed.is_none_or(|changed| at > changed)
        }
        _ => false,
    };
    if let (true, Tunnel::Verified { at, latency_ms }) = (fresh, s.tunnel) {
        let payment = s.desired == Desired::Payment;
        view.phase = if payment { Phase::Payment } else { Phase::On };
        view.title = if payment {
            "Подключено · Оплата"
        } else {
            "Подключено"
        }
        .into();
        view.detail = format!("Проверено в {}", clock_time(at, local.offset_minutes));
        view.kill_switch = (Dot::On, "Kill Switch");
        let label = match (&s.uplink, payment) {
            (_, true) => "Оплата",
            (Some(uplink), false) => uplink.as_str(),
            (None, false) => "Туннель",
        };
        view.uplink = if latency_ms > 0 {
            format!("{label} · {latency_ms} мс")
        } else {
            label.to_owned()
        };
        view.info = connection_info(s, payment, local.now);
        return;
    }
    view.phase = Phase::Attention;
    view.kill_switch = (Dot::Warn, "Kill Switch");
    view.uplink = s.uplink.clone().unwrap_or_else(|| "Поиск сети".into());
    let since = match s.tunnel {
        Tunnel::Waiting { since } | Tunnel::Checking { since } | Tunnel::Retrying { since } => {
            Some(since)
        }
        _ => None,
    };
    view.title = match (s.protection, s.tunnel) {
        (Protection::Installing, _) => "Включаем защиту",
        (_, Tunnel::Waiting { .. }) => "Ожидание сети",
        (_, Tunnel::Retrying { .. }) => "Восстановление туннеля",
        _ => "Проверяем туннель",
    }
    .into();
    view.detail = match (since, s.tunnel) {
        (Some(since), _) => {
            let elapsed = local.now.saturating_sub(since) / 1000;
            let duration = format!("{} мин {} с", elapsed / 60, elapsed % 60);
            if matches!(s.tunnel, Tunnel::Retrying { .. })
                && s.settings.tsubasa
                && s.settings.normal_configured
                && view.enabled.protocol
            {
                format!("{duration} · Можно выбрать «Обычный»")
            } else {
                format!("Прошло {duration}")
            }
        }
        (None, Tunnel::Verified { at, .. }) => {
            format!(
                "Последнее подтверждение в {}",
                clock_time(at, local.offset_minutes)
            )
        }
        _ => "Ожидаем подтверждение HTTPS".into(),
    };
}

/// `В сети 1 ч 23 мин · обычный режим` and `Выход 198.51.100.7 · HTTP 203.0.113.5:8080`.
fn connection_info(s: &Snapshot, payment: bool, now: Millis) -> String {
    let (mode, after_uptime) = if payment {
        ("Оплата через Happ", "оплата через Happ")
    } else {
        ("Обычный режим", "обычный режим")
    };
    let first = match s.connected_since {
        Some(since) => format!(
            "В сети {} · {after_uptime}",
            uptime(now.saturating_sub(since))
        ),
        None => mode.into(),
    };
    let route: Vec<String> = s
        .exit_ip
        .map(|ip| format!("Выход {ip}"))
        .into_iter()
        .chain(s.settings.proxy.clone())
        .collect();
    if route.is_empty() {
        first
    } else {
        format!("{first}\n{}", route.join(" · "))
    }
}

/// Minutes only: the window redraws once a minute, not every second.
fn uptime(ms: Millis) -> String {
    let minutes = ms / 60_000;
    let (days, hours, mins) = (minutes / 1440, minutes / 60 % 24, minutes % 60);
    match (days, hours) {
        (0, 0) if mins == 0 => "меньше минуты".into(),
        (0, 0) => format!("{mins} мин"),
        (0, _) => format!("{hours} ч {mins} мин"),
        _ => format!("{days} д {hours} ч"),
    }
}

/// `ToLocalTime().ToString('HH:mm:ss')`.
fn clock_time(ms: Millis, offset_minutes: i32) -> String {
    let (_, _, _, h, m, s, _) = civil(ms as i64 + i64::from(offset_minutes) * 60_000);
    format!("{h:02}:{m:02}:{s:02}")
}

#[cfg(test)]
pub(crate) mod tests;
