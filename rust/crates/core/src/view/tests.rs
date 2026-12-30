use super::*;
use crate::ipc::SettingsSummary;

// 2026-11-20T12:00:00Z, 15:00:00 in Moscow.
const NOW: Millis = 1_795_176_000_000;

pub(crate) fn snap(desired: Desired, protection: Protection, tunnel: Tunnel) -> Snapshot {
    Snapshot {
        seq: 1,
        desired,
        routing_mode: desired.routing_mode_or(crate::ipc::ConnectMode::Normal),
        protection,
        tunnel,
        uplink: Some("Wi-Fi".into()),
        session: Some(1),
        engine: Some(100),
        busy: None,
        settings: SettingsSummary {
            tsubasa: false,
            tsubasa_configured: false,
            normal_configured: true,
            proxy_profiles: Default::default(),
            configured: true,
            password_stored: true,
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

fn local() -> UiLocal {
    UiLocal {
        operation: None,
        link_changed: None,
        now: NOW,
        offset_minutes: 180,
    }
}

fn verified(ago_ms: u64, latency_ms: u32) -> Tunnel {
    Tunnel::Verified {
        at: NOW - ago_ms,
        latency_ms,
    }
}

type Row = (
    Phase,
    &'static str,
    &'static str,
    Power,
    &'static str,
    Dot,
    &'static str,
    &'static str,
);

fn row(v: &View) -> (Phase, &str, &str, Power, &str, Dot, &str, &str) {
    (
        v.phase,
        &v.title,
        &v.detail,
        v.power,
        v.power_label,
        v.kill_switch.0,
        v.kill_switch.1,
        &v.uplink,
    )
}

#[test]
fn busy_branch_for_every_operation() {
    let cases = [
        (Operation::On, "Подключение…", "On"),
        (Operation::Off, "Восстановление сети…", "Off"),
        (Operation::Reconnect, "Переподключение…", "Reconnect"),
        (Operation::Payment, "Смена режима…", "Payment"),
        (Operation::Settings, "Применение настроек…", "Операция"),
    ];
    let off = snap(Desired::Off, Protection::Absent, Tunnel::Down);
    for (operation, title, uplink) in cases {
        for link in [Link::Checking, Link::Lost, Link::Up(&off)] {
            let v = render(
                link,
                &UiLocal {
                    operation: Some(operation),
                    ..local()
                },
            );
            let expected: Row = (
                Phase::Busy,
                title,
                "",
                Power::Wait,
                "Подождите",
                Dot::Warn,
                "Выполняется…",
                uplink,
            );
            assert_eq!(row(&v), expected, "{operation:?}");
            assert_eq!((v.enabled, v.refresh_ms), (Enabled::default(), 650));
        }
    }
}

#[test]
fn service_busy_and_installing_protection() {
    let mut s = snap(Desired::Normal, Protection::Active, Tunnel::Starting);
    s.busy = Some(Action::Reconnect);
    assert_eq!(render(Link::Up(&s), &local()).title, "Переподключение…");
    s.busy = Some(Action::On);
    s.protection = Protection::Installing;
    let v = render(Link::Up(&s), &local());
    assert_eq!(
        (v.phase, v.title.as_str()),
        (Phase::Busy, "Включаем защиту")
    );
    // A local operation wins over the service's.
    let v = render(
        Link::Up(&s),
        &UiLocal {
            operation: Some(Operation::Settings),
            ..local()
        },
    );
    assert_eq!(v.title, "Включаем защиту");
}

#[test]
fn checking_and_lost_service() {
    let v = render(Link::Checking, &local());
    assert_eq!(
        row(&v),
        (
            Phase::Busy,
            "Проверяем состояние",
            "",
            Power::Wait,
            "Подождите",
            Dot::Off,
            "Проверка…",
            "Диагностика"
        )
    );
    assert_eq!(
        v.enabled,
        Enabled {
            quit: true,
            journal: true,
            ..Enabled::default()
        }
    );
    assert_eq!(v.refresh_ms, 650);

    let v = render(Link::Lost, &local());
    assert_eq!(
        row(&v),
        (
            Phase::Attention,
            "Состояние неизвестно",
            "Служба ProxySwitch не отвечает. Нажмите, чтобы восстановить сеть.",
            Power::Repair,
            "Восстановить сеть",
            Dot::Off,
            "Нет данных",
            "Служба недоступна"
        )
    );
    let expected = Enabled {
        power: true,
        quit: true,
        journal: true,
        repair: true,
        ..Enabled::default()
    };
    assert_eq!(
        (v.enabled, v.quit_label, v.refresh_ms),
        (expected, "Выйти", 800)
    );
}

#[test]
fn a_verified_tunnel_shows_uptime_mode_exit_and_proxy() {
    let mut s = snap(Desired::Normal, Protection::Active, verified(5_000, 84));
    assert_eq!(render(Link::Up(&s), &local()).info, "Обычный режим");
    s.connected_since = Some(NOW - (83 * 60 + 59) * 1000);
    s.exit_ip = Some("198.51.100.7".parse().unwrap());
    s.settings.proxy = Some("HTTP 203.0.113.5:8080".into());
    assert_eq!(
        render(Link::Up(&s), &local()).info,
        "В сети 1 ч 23 мин · обычный режим\nВыход 198.51.100.7 · HTTP 203.0.113.5:8080"
    );
    s.desired = Desired::Payment;
    for (ago_s, text) in [
        (20, "меньше минуты"),
        (5 * 60, "5 мин"),
        (26 * 3600 + 120, "1 д 2 ч"),
    ] {
        s.connected_since = Some(NOW - ago_s * 1000);
        let info = render(Link::Up(&s), &local()).info;
        assert!(
            info.starts_with(&format!("В сети {text} · оплата через Happ\n")),
            "{info}"
        );
    }
    let stale = snap(Desired::Normal, Protection::Active, verified(35_001, 84));
    assert_eq!(render(Link::Up(&stale), &local()).info, "");
}

#[test]
fn every_branch_of_the_main_view() {
    let checked_at = "Проверено в 14:59:55";
    let cases: Vec<(&str, Snapshot, UiLocal, Row)> = vec![
        (
            "off",
            snap(Desired::Off, Protection::Absent, Tunnel::Down),
            local(),
            (
                Phase::Off,
                "Отключено",
                "Прямые соединения разрешены до перезагрузки.",
                Power::Connect,
                "Включить",
                Dot::Off,
                "Kill Switch выкл",
                "Прямая сеть",
            ),
        ),
        (
            "fresh normal",
            snap(Desired::Normal, Protection::Active, verified(5_000, 84)),
            local(),
            (
                Phase::On,
                "Подключено",
                checked_at,
                Power::Disconnect,
                "Отключить",
                Dot::On,
                "Kill Switch",
                "Wi-Fi · 84 мс",
            ),
        ),
        (
            "fresh payment",
            snap(Desired::Payment, Protection::Active, verified(5_000, 84)),
            local(),
            (
                Phase::Payment,
                "Подключено · Оплата",
                checked_at,
                Power::Disconnect,
                "Отключить",
                Dot::On,
                "Kill Switch",
                "Оплата · 84 мс",
            ),
        ),
        (
            "fresh without latency or uplink",
            Snapshot {
                uplink: None,
                ..snap(Desired::Normal, Protection::Active, verified(5_000, 0))
            },
            local(),
            (
                Phase::On,
                "Подключено",
                checked_at,
                Power::Disconnect,
                "Отключить",
                Dot::On,
                "Kill Switch",
                "Туннель",
            ),
        ),
        (
            "fresh at the limit of healthInterval + 20 s",
            snap(Desired::Normal, Protection::Active, verified(35_000, 84)),
            local(),
            (
                Phase::On,
                "Подключено",
                "Проверено в 14:59:25",
                Power::Disconnect,
                "Отключить",
                Dot::On,
                "Kill Switch",
                "Wi-Fi · 84 мс",
            ),
        ),
        (
            "stale verification",
            snap(Desired::Normal, Protection::Active, verified(35_001, 84)),
            local(),
            (
                Phase::Attention,
                "Проверяем туннель",
                "Последнее подтверждение в 14:59:24",
                Power::Disconnect,
                "Отключить",
                Dot::Warn,
                "Kill Switch",
                "Wi-Fi",
            ),
        ),
        (
            "network changed after the probe",
            snap(Desired::Normal, Protection::Active, verified(5_000, 84)),
            UiLocal {
                link_changed: Some(NOW - 5_000),
                ..local()
            },
            (
                Phase::Attention,
                "Проверяем туннель",
                "Последнее подтверждение в 14:59:55",
                Power::Disconnect,
                "Отключить",
                Dot::Warn,
                "Kill Switch",
                "Wi-Fi",
            ),
        ),
        (
            "probe after the network change",
            snap(Desired::Normal, Protection::Active, verified(5_000, 84)),
            UiLocal {
                link_changed: Some(NOW - 5_001),
                ..local()
            },
            (
                Phase::On,
                "Подключено",
                checked_at,
                Power::Disconnect,
                "Отключить",
                Dot::On,
                "Kill Switch",
                "Wi-Fi · 84 мс",
            ),
        ),
        (
            "waiting for the network",
            Snapshot {
                uplink: None,
                ..snap(
                    Desired::Normal,
                    Protection::Active,
                    Tunnel::Waiting {
                        since: NOW - 125_000,
                    },
                )
            },
            local(),
            (
                Phase::Attention,
                "Ожидание сети",
                "Прошло 2 мин 5 с",
                Power::Disconnect,
                "Отключить",
                Dot::Warn,
                "Kill Switch",
                "Поиск сети",
            ),
        ),
        (
            "retrying",
            snap(
                Desired::Payment,
                Protection::Active,
                Tunnel::Retrying { since: NOW - 7_000 },
            ),
            local(),
            (
                Phase::Attention,
                "Восстановление туннеля",
                "Прошло 0 мин 7 с",
                Power::Disconnect,
                "Отключить",
                Dot::Warn,
                "Kill Switch",
                "Wi-Fi",
            ),
        ),
        (
            "checking, since in the future",
            snap(
                Desired::Normal,
                Protection::Active,
                Tunnel::Checking { since: NOW + 3_000 },
            ),
            local(),
            (
                Phase::Attention,
                "Проверяем туннель",
                "Прошло 0 мин 0 с",
                Power::Disconnect,
                "Отключить",
                Dot::Warn,
                "Kill Switch",
                "Wi-Fi",
            ),
        ),
        (
            "starting",
            snap(Desired::Normal, Protection::Active, Tunnel::Starting),
            local(),
            (
                Phase::Attention,
                "Проверяем туннель",
                "Ожидаем подтверждение HTTPS",
                Power::Disconnect,
                "Отключить",
                Dot::Warn,
                "Kill Switch",
                "Wi-Fi",
            ),
        ),
        (
            "installing without a command in flight",
            snap(Desired::Normal, Protection::Installing, Tunnel::Down),
            local(),
            (
                Phase::Attention,
                "Включаем защиту",
                "Ожидаем подтверждение HTTPS",
                Power::Disconnect,
                "Отключить",
                Dot::Warn,
                "Kill Switch",
                "Wi-Fi",
            ),
        ),
        (
            "damaged state with the block",
            snap(Desired::Unknown, Protection::Active, Tunnel::Down),
            local(),
            (
                Phase::Attention,
                "Требуется восстановление",
                "Нажмите кнопку питания, чтобы восстановить сеть",
                Power::Repair,
                "Восстановить сеть",
                Dot::Warn,
                "Блок активен",
                "Требуется сброс",
            ),
        ),
        (
            "partial Off",
            snap(Desired::Off, Protection::Removing, Tunnel::Down),
            local(),
            (
                Phase::Attention,
                "Требуется восстановление",
                "Нажмите кнопку питания, чтобы восстановить сеть",
                Power::Disconnect,
                "Отключить",
                Dot::Warn,
                "Блок не подтверждён",
                "Требуется сброс",
            ),
        ),
    ];
    for (name, snapshot, ui, expected) in cases {
        let v = render(Link::Up(&snapshot), &ui);
        assert_eq!(row(&v), expected, "{name}");
        let refresh = if matches!(v.phase, Phase::Attention | Phase::Busy) {
            800
        } else {
            2000
        };
        assert_eq!(v.refresh_ms, refresh, "{name}");
        assert_eq!(
            v.tray_text(),
            format!("ProxySwitch · {}", expected.1),
            "{name}"
        );
    }
}

#[test]
fn retry_hint_requires_an_available_normal_profile_and_an_enabled_switch() {
    let mut snapshot = snap(
        Desired::Payment,
        Protection::Active,
        Tunnel::Retrying {
            since: NOW - 67_000,
        },
    );
    snapshot.settings.tsubasa = true;
    snapshot.settings.tsubasa_configured = true;
    snapshot.last_error = Some("Сервер недоступен".into());
    let view = render(Link::Up(&snapshot), &local());
    assert_eq!(view.phase, Phase::Attention);
    assert_eq!(view.title, "Восстановление туннеля");
    assert_eq!(view.detail, "1 мин 7 с · Можно выбрать «Обычный»");
    assert_eq!(view.protocol_switch, Some(true));
    assert!(view.enabled.protocol);

    snapshot.settings.normal_configured = false;
    assert_eq!(
        render(Link::Up(&snapshot), &local()).detail,
        "Прошло 1 мин 7 с"
    );
    snapshot.settings.normal_configured = true;
    snapshot.settings.password_migration_pending = true;
    assert_eq!(
        render(Link::Up(&snapshot), &local()).detail,
        "Прошло 1 мин 7 с"
    );
    snapshot.settings.password_migration_pending = false;
    snapshot.tunnel = Tunnel::Checking {
        since: NOW - 67_000,
    };
    assert_eq!(
        render(Link::Up(&snapshot), &local()).detail,
        "Прошло 1 мин 7 с"
    );
}

#[test]
fn protocol_switch_follows_service_confirmation() {
    let mut snapshot = snap(Desired::Off, Protection::Absent, Tunnel::Down);
    for link in [Link::Checking, Link::Lost] {
        let view = render(link, &local());
        assert_eq!(view.protocol_switch, None);
        assert!(!view.enabled.protocol);
    }
    for enabled in [false, true] {
        snapshot.settings.tsubasa = enabled;
        let view = render(Link::Up(&snapshot), &local());
        assert_eq!(view.protocol_switch, Some(enabled));
        assert!(view.enabled.protocol);
        let pending = render(
            Link::Up(&snapshot),
            &UiLocal {
                operation: Some(Operation::Settings),
                ..local()
            },
        );
        assert_eq!(pending.protocol_switch, Some(enabled));
        assert!(!pending.enabled.protocol);
    }
    snapshot.settings.password_migration_pending = true;
    assert!(!render(Link::Up(&snapshot), &local()).enabled.protocol);
}

#[test]
fn menu_items_follow_the_session() {
    let off = render(
        Link::Up(&snap(Desired::Off, Protection::Absent, Tunnel::Down)),
        &local(),
    );
    let expected = Enabled {
        power: true,
        protocol: true,
        quit: true,
        journal: true,
        autostart: true,
        settings: true,
        payment: true,
        reconnect: false,
        repair: true,
        proxy_profiles: true,
        exceptions: true,
    };
    assert_eq!(
        (off.enabled, off.quit_label, off.payment_checked),
        (expected, "Выйти", false)
    );

    let on = render(
        Link::Up(&snap(Desired::Payment, Protection::Active, verified(1, 1))),
        &local(),
    );
    let expected = Enabled {
        settings: false,
        reconnect: true,
        ..expected
    };
    assert_eq!(
        (on.enabled, on.quit_label, on.payment_checked),
        (expected, "Отключить и выйти", true)
    );

    let stranded = render(
        Link::Up(&snap(Desired::Unknown, Protection::Active, Tunnel::Down)),
        &local(),
    );
    let expected = Enabled {
        payment: false,
        reconnect: false,
        protocol: false,
        proxy_profiles: false,
        exceptions: false,
        ..expected
    };
    assert_eq!(
        (stranded.enabled, stranded.quit_label),
        (expected, "Отключить и выйти")
    );

    let mut unconfigured = snap(Desired::Off, Protection::Absent, Tunnel::Down);
    unconfigured.settings.configured = false;
    assert!(!render(Link::Up(&unconfigured), &local()).enabled.autostart);
}

#[test]
fn each_phase_keeps_its_status_colors() {
    for (phase, disc, glow) in [
        (Phase::On, 0x10B981, [0x6610B981, 0x2210B981, 0x0010B981]),
        (
            Phase::Payment,
            0x7C3AED,
            [0x668B5CF6, 0x228B5CF6, 0x008B5CF6],
        ),
        (Phase::Off, 0x334155, [0x38334155, 0x14334155, 0x00334155]),
        (Phase::Busy, 0x0284C7, [0x660EA5E9, 0x220EA5E9, 0x000EA5E9]),
        (
            Phase::Attention,
            0xD97706,
            [0x66F59E0B, 0x22F59E0B, 0x00F59E0B],
        ),
    ] {
        assert_eq!(phase.disc(), disc);
        assert_eq!(phase.glow(), glow);
    }
    assert_eq!(
        (Dot::On.color(), Dot::Warn.color(), Dot::Off.color()),
        (0x10B981, 0xF59E0B, 0x64748B)
    );
    assert_eq!((ACTIVE_TEXT, MUTED_TEXT), (0xF8FAFC, 0x64748B));
}

#[test]
fn startup_action_table() {
    let cases = [
        (
            Desired::Off,
            Protection::Absent,
            true,
            false,
            StartupAction::Nothing,
        ),
        (
            Desired::Off,
            Protection::Absent,
            true,
            true,
            StartupAction::Nothing,
        ),
        (
            Desired::Off,
            Protection::Absent,
            false,
            false,
            StartupAction::OpenSettings,
        ),
        (
            Desired::Off,
            Protection::Absent,
            false,
            true,
            StartupAction::Nothing,
        ),
        (
            Desired::Off,
            Protection::Removing,
            true,
            false,
            StartupAction::AwaitOff,
        ),
        (
            Desired::Off,
            Protection::Removing,
            true,
            true,
            StartupAction::AwaitOff,
        ),
        (
            Desired::Normal,
            Protection::Active,
            true,
            true,
            StartupAction::Nothing,
        ),
        (
            Desired::Payment,
            Protection::Installing,
            true,
            false,
            StartupAction::Nothing,
        ),
        (
            Desired::Unknown,
            Protection::Active,
            true,
            true,
            StartupAction::Nothing,
        ),
    ];
    for (desired, protection, configured, startup, expected) in cases {
        let mut s = snap(desired, protection, Tunnel::Down);
        s.settings.configured = configured;
        assert_eq!(
            startup_action(&s, startup),
            expected,
            "{desired:?} {protection:?} {configured} {startup}"
        );
    }

    for startup in [false, true] {
        let mut s = snap(Desired::Off, Protection::Absent, Tunnel::Down);
        s.settings.password_migration_pending = true;
        assert_eq!(startup_action(&s, startup), StartupAction::AwaitMigration);
    }
    let mut s = snap(Desired::Off, Protection::Absent, Tunnel::Down);
    s.settings.password_migration_pending = true;
    assert_eq!(
        render(Link::Up(&s), &local()).detail,
        "Введите пароль прокси в «Настройки»"
    );
}
