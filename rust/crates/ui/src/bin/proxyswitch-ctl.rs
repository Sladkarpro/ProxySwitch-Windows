//! Console client for acceptance tests, same protocol as the window (task 3.10).

use proxyswitch_core::ipc::PasswordChange;
use proxyswitch_core::ipc::{Command, ConnectMode, Desired, Protection, Reply, Snapshot, Tunnel};
use proxyswitch_core::secret::Secret;
use proxyswitch_core::settings::parse_bypass_domain_entries;
use proxyswitch_ui::pipe::{PipeClient, SERVICE_NAME};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command as ProcessCommand, ExitCode};
use std::time::{Duration, Instant};

const USAGE: &str = "\
Использование: proxyswitch-ctl КОМАНДА

  status [--json]             состояние туннеля и защиты
  watch [--json]              то же при каждом изменении
  connect normal|payment      включить туннель
  disconnect                  отключить и вернуть прямой доступ
  reconnect                   переподключить

  profiles                    сохранённые профили в JSON, без паролей
  profile-select ИМЯ          выбрать профиль
  profile-import ИМЯ          сохранить профиль из JSON в стандартном вводе
  profile-delete ИМЯ          удалить профиль вместе с паролем

  bypass                      исключения в JSON
  bypass-add САЙТ             добавить сайты
  bypass-remove САЙТ          удалить сайты

  mark                        отметить сбой в журнале
  selftest                    проверка на стенде";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["status"] => cmd_status(print_snapshot),
        ["status", "--json"] => cmd_status(print_snapshot_json),
        ["profiles"] => proxy_profiles(None),
        ["profile-import", name] => proxy_profiles(Some(name)),
        ["profile-select", name] => cmd_change_profile(name, |name, version| {
            Command::SelectProfile { name, version }
        }),
        ["profile-delete", name] => cmd_change_profile(name, |name, version| {
            Command::DeleteProfile { name, version }
        }),
        ["bypass"] => cmd_bypass_list(),
        ["bypass-add", raw] => cmd_bypass_mutate(raw, true),
        ["bypass-remove", raw] => cmd_bypass_mutate(raw, false),
        ["watch"] => cmd_watch(print_snapshot),
        ["watch", "--json"] => cmd_watch(print_snapshot_json),
        ["connect", "normal"] => cmd_command(Command::Connect {
            mode: ConnectMode::Normal,
        }),
        ["connect", "payment"] => cmd_command(Command::Connect {
            mode: ConnectMode::Payment,
        }),
        ["disconnect"] => cmd_command(Command::Disconnect),
        ["reconnect"] => cmd_command(Command::Reconnect),
        ["mark"] => cmd_command(Command::Journal {
            event: proxyswitch_core::ipc::ClientEvent::FeedbackMark,
        }),
        ["selftest"] => cmd_selftest(),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImportProfile {
    proxy_host: String,
    proxy_port: u16,
    proxy_user: String,
    proxy_type: String,
    expected_exit_ip: Option<std::net::Ipv4Addr>,
    password: Secret,
}

fn proxy_profiles(import_name: Option<&str>) -> Result<(), String> {
    let mut client = PipeClient::connect_command_only()?;
    client.verify_service_pid(SERVICE_NAME)?;
    let Reply::Settings { settings } = client.request(Command::GetSettings)? else {
        return Err("Не удалось получить профили.".into());
    };
    let profiles = settings["proxyProfiles"]
        .as_object()
        .ok_or("Обновите службу ProxySwitch для работы с профилями.")?;
    let Some(name) = import_name else {
        println!(
            "{}",
            json!({"active":settings["activeProfile"],"profiles":profiles})
        );
        return Ok(());
    };
    let profile: ImportProfile = serde_json::from_reader(std::io::stdin().lock())
        .map_err(|_| "Передайте данные профиля в формате JSON через стандартный ввод.")?;
    let fields = json!({"proxyHost":profile.proxy_host,"proxyPort":profile.proxy_port,"proxyUser":profile.proxy_user,
        "proxyType":profile.proxy_type,"expectedExitIp":profile.expected_exit_ip});
    let version = settings
        .get("settingsVersion")
        .and_then(Value::as_u64)
        .ok_or("Служба не вернула версию настроек.")?;
    client.request(Command::SaveProfile {
        name: name.to_owned(),
        settings: fields,
        password: Some(PasswordChange::Replace(profile.password)),
        activate: false,
        version,
    })?;
    println!("OK");
    Ok(())
}

fn cmd_change_profile(
    name: &str,
    command: impl FnOnce(String, u64) -> Command,
) -> Result<(), String> {
    let mut client = PipeClient::connect_command_only()?;
    client.verify_service_pid(SERVICE_NAME)?;
    let Reply::Settings { settings } = client.request(Command::GetSettings)? else {
        return Err("Не удалось получить профили.".into());
    };
    let version = settings
        .get("settingsVersion")
        .and_then(Value::as_u64)
        .ok_or("Служба не вернула версию настроек.")?;
    match client.request(command(name.to_owned(), version))? {
        Reply::Done | Reply::Settings { .. } => {
            println!("OK");
            Ok(())
        }
        _ => Err("Неожиданный ответ службы.".into()),
    }
}

fn cmd_bypass_list() -> Result<(), String> {
    let mut client = PipeClient::connect_command_only()?;
    client.verify_service_pid(SERVICE_NAME)?;
    let Reply::Settings { settings } = client.request(Command::GetSettings)? else {
        return Err("Не удалось получить список исключений.".into());
    };
    let domains = settings
        .get("bypassDomains")
        .cloned()
        .unwrap_or_else(|| json!([]));
    println!("{domains}");
    Ok(())
}

fn cmd_bypass_mutate(raw_input: &str, should_add: bool) -> Result<(), String> {
    let parsed_entries = parse_bypass_domain_entries(raw_input)?;
    let mut client = PipeClient::connect_command_only()?;
    client.verify_service_pid(SERVICE_NAME)?;
    let Reply::Settings { settings } = client.request(Command::GetSettings)? else {
        return Err("Не удалось получить список исключений.".into());
    };
    let version = settings
        .get("settingsVersion")
        .and_then(Value::as_u64)
        .ok_or("Служба не вернула версию настроек.")?;
    let mut domains: Vec<String> = settings
        .get("bypassDomains")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if should_add {
        for entry in parsed_entries {
            if !domains.contains(&entry) {
                domains.push(entry);
            }
        }
    } else {
        domains.retain(|existing| !parsed_entries.contains(existing));
    }
    client.request(Command::SaveBypassDomains { domains, version })?;
    println!("OK");
    Ok(())
}

fn cmd_status(print: fn(&Snapshot)) -> Result<(), String> {
    let mut client = PipeClient::connect_command_only()?;
    match client.request(Command::GetSnapshot)? {
        Reply::Snapshot { snapshot } => {
            print(&snapshot);
            Ok(())
        }
        _ => Err("Неожиданный ответ на GetSnapshot.".into()),
    }
}

fn cmd_watch(print: fn(&Snapshot)) -> Result<(), String> {
    PipeClient::connect_default()?.watch_snapshots(|snapshot| print(&snapshot))
}

fn cmd_command(cmd: Command) -> Result<(), String> {
    let mut client = PipeClient::connect_command_only()?;
    match client.request(cmd)? {
        Reply::Done => {
            println!("OK");
            Ok(())
        }
        _ => Err("Неожиданный ответ службы.".into()),
    }
}

fn cmd_selftest() -> Result<(), String> {
    if std::env::var("PROXYSWITCH_STAND").as_deref() != Ok("1") {
        return Err(
            "selftest изменяет сеть и запускается только на стенде (PROXYSWITCH_STAND=1).".into(),
        );
    }
    let mut client = PipeClient::connect_default()?;
    let pid = client.verify_service_pid(SERVICE_NAME)?;
    println!("PASS service pipe verified (PID {pid})");

    let Reply::Snapshot { snapshot } = client.request(Command::GetSnapshot)? else {
        return Err("Неожиданный ответ на GetSnapshot.".into());
    };
    if snapshot.desired != Desired::Off || snapshot.protection != Protection::Absent {
        return Err("Сначала отключите активный режим; проверка требует Off.".into());
    }
    if !direct_tcp_reachable() {
        return Err(
            "Исходное прямое соединение не работает; тест блокировки был бы недостоверным.".into(),
        );
    }
    println!("PASS baseline direct TCP connection works");

    let test = test_tunnel(&mut client);
    let restore = restore_after_test(&mut client);
    match (test, restore) {
        (Ok(()), Ok(())) => {
            println!("PASS network restored");
            Ok(())
        }
        (Err(e), Ok(())) | (Ok(()), Err(e)) => Err(e),
        (Err(test), Err(restore)) => Err(format!("{test}\n{restore}")),
    }
}

fn test_tunnel(c: &mut PipeClient) -> Result<(), String> {
    c.request(Command::Connect {
        mode: ConnectMode::Normal,
    })?;
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        if Instant::now() >= deadline {
            return Err("Туннель не подтвердился за 45 секунд.".into());
        }
        let Reply::Snapshot { snapshot } = c.request(Command::GetSnapshot)? else {
            return Err("Неожиданный ответ на GetSnapshot.".into());
        };
        if matches!(snapshot.tunnel, Tunnel::Verified { .. })
            && snapshot.protection == Protection::Active
        {
            println!("PASS tunnel verified via service");
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }

    let curl = ProcessCommand::new("curl.exe")
        .args([
            "--noproxy",
            "*",
            "-fsS",
            "--connect-timeout",
            "10",
            "--max-time",
            "20",
            "https://api.ipify.org",
        ])
        .output()
        .map_err(|e| format!("curl.exe: {e}"))?;
    if !curl.status.success() {
        return Err("Не подтверждён выход через curl.exe.".into());
    }
    println!(
        "PASS HTTPS exit IP: {}",
        String::from_utf8_lossy(&curl.stdout).trim()
    );

    if direct_tcp_reachable() {
        println!(
            "NOTE direct TCP check reached 1.1.1.1 (via TUN route); verify physical adapter bypass with WFP outage/stop test."
        );
    }
    Ok(())
}

fn restore_after_test(client: &mut PipeClient) -> Result<(), String> {
    if !matches!(client.request(Command::Disconnect)?, Reply::Done) {
        return Err("Служба не приняла Off.".into());
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        let Reply::Snapshot { snapshot } = client.request(Command::GetSnapshot)? else {
            return Err("Неожиданный ответ при проверке Off.".into());
        };
        if snapshot.desired == Desired::Off
            && snapshot.protection == Protection::Absent
            && snapshot.engine.is_none()
            && direct_tcp_reachable()
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err("После Off служба и контрольное TCP-соединение не подтвердили восстановление сети.".into())
}

fn direct_tcp_reachable() -> bool {
    let addr: SocketAddr = "1.1.1.1:443".parse().unwrap();
    TcpStream::connect_timeout(&addr, Duration::from_secs(3)).is_ok()
}

fn print_snapshot(s: &Snapshot) {
    println!(
        "seq={} desired={:?} protection={:?} tunnel={:?} uplink={:?} session={:?} engine={:?} busy={:?} error={:?} protocol={}",
        s.seq,
        s.desired,
        s.protection,
        s.tunnel,
        s.uplink,
        s.session,
        s.engine,
        s.busy,
        s.last_error,
        if s.settings.tsubasa {
            "Tsubasa"
        } else {
            "Normal"
        }
    );
}

/// One line per state, with the field names of the service protocol.
fn print_snapshot_json(s: &Snapshot) {
    println!("{}", json!(s));
}
