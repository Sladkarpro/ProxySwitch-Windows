use crate::{netwatch, secret_store, wfp};
use proxyswitch_core::ipc::PasswordChange;
use proxyswitch_core::secret::Secret;
use proxyswitch_core::settings::{self, Machine, ProfileEndpoint, SavedProxy};
use proxyswitch_core::uplink;
use proxyswitch_core::win::dpapi;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_RESOLVED_IPS: usize = 8;
const DOH_HEDGE_DELAY: Duration = Duration::from_millis(1_000);
const DOH_CONNECT_TIMEOUT: Duration = Duration::from_millis(2_500);
const DOH_REQUEST_TIMEOUT: Duration = Duration::from_millis(3_500);
pub const DOH_FAILOVER_SUCCESS_COOLDOWN: Duration = Duration::from_secs(45);
pub const DOH_FAILOVER_ERROR_COOLDOWN: Duration = Duration::from_secs(20);
const DOH_SERVERS: [(&str, Ipv4Addr); 2] = [
    ("https://1.1.1.1/dns-query", Ipv4Addr::new(1, 1, 1, 1)),
    ("https://1.0.0.1/dns-query", Ipv4Addr::new(1, 0, 0, 1)),
];

static SERVICE_APP_ID_CACHE: OnceLock<Vec<u8>> = OnceLock::new();
static DOH_CLIENT_CACHE: OnceLock<Mutex<Option<(Ipv4Addr, reqwest::Client)>>> = OnceLock::new();

pub fn public_settings(machine: &Machine) -> Value {
    let mut value = machine
        .settings
        .as_ref()
        .map_or_else(|| json!({}), |settings| json!(settings));
    let mut endpoints = serde_json::Map::new();
    for (name, entry) in &machine.profiles.entries {
        endpoints.insert(name.clone(), json!(entry.endpoint));
    }
    if let Some(profile) = machine.profiles.selected() {
        value["proxyHost"] = json!(profile.endpoint.proxy_host);
    } else if let Some(settings) = &machine.settings {
        endpoints.insert(
            machine.profiles.active.clone(),
            json!(ProfileEndpoint::from_settings(
                settings,
                settings.proxy_host.to_string()
            )),
        );
    }
    value["activeProfile"] = json!(machine.profiles.active);
    value["proxyProfiles"] = Value::Object(endpoints);
    value["bypassDomains"] = json!(machine.bypass_domains);
    value["settingsVersion"] = json!(machine.settings_version);
    value["ownerSid"] = json!(machine.owner_sid);
    value["passwordMigrationPending"] = json!(machine.password_migration_pending);
    value
}

fn is_public_unicast_ipv4(ip: Ipv4Addr) -> bool {
    matches!(ip.octets()[0], 1..=126 | 128..=223)
}

fn validate_proxy_domain(host: &str) -> Result<(), String> {
    if host.len() > 253
        || !host.contains('.')
        || !host.bytes().any(|c| c.is_ascii_alphabetic())
        || !host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err("Укажите IPv4 или доменное имя прокси.".into());
    }
    Ok(())
}

fn normalize_resolved_ips(candidates: impl IntoIterator<Item = Ipv4Addr>) -> Vec<Ipv4Addr> {
    let mut unique = Vec::new();
    for ip in candidates {
        if is_public_unicast_ipv4(ip) && !unique.contains(&ip) {
            unique.push(ip);
            if unique.len() >= MAX_RESOLVED_IPS {
                break;
            }
        }
    }
    unique
}

fn stored_resolved_list(ips: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    if ips.len() > 1 {
        ips.to_vec()
    } else {
        Vec::new()
    }
}

pub fn parse_doh_ipv4_answers(body: &[u8]) -> Vec<Ipv4Addr> {
    let Ok(parsed) = serde_json::from_slice::<Value>(body) else {
        return Vec::new();
    };
    if parsed.get("Status").and_then(Value::as_u64) != Some(0) {
        return Vec::new();
    }
    let Some(answers) = parsed.get("Answer").and_then(Value::as_array) else {
        return Vec::new();
    };
    normalize_resolved_ips(answers.iter().filter_map(|record| {
        if record.get("type").and_then(Value::as_u64) != Some(1) {
            return None;
        }
        record
            .get("data")?
            .as_str()?
            .trim()
            .parse::<Ipv4Addr>()
            .ok()
    }))
}

async fn query_doh_endpoint_ipv4(
    client: &reqwest::Client,
    base_url: &str,
    host: &str,
) -> Result<Vec<Ipv4Addr>, String> {
    let url = format!("{base_url}?name={host}&type=A");
    let response = client
        .get(&url)
        .header("Accept", "application/dns-json")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!("DoH HTTP {}", response.status().as_u16()));
    }
    let body = response.bytes().await.map_err(|e| e.to_string())?;
    let ips = parse_doh_ipv4_answers(&body);
    if ips.is_empty() {
        Err(format!("Не удалось найти IPv4 для {host}."))
    } else {
        Ok(ips)
    }
}

fn cached_service_app_id() -> Result<&'static [u8], String> {
    if let Some(cached) = SERVICE_APP_ID_CACHE.get() {
        return Ok(cached.as_slice());
    }
    let svc_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let resolved = wfp::app_id(&svc_exe.display().to_string()).map_err(|e| e.to_string())?;
    let _ = SERVICE_APP_ID_CACHE.set(resolved);
    SERVICE_APP_ID_CACHE
        .get()
        .map(Vec::as_slice)
        .ok_or_else(|| "Не удалось кэшировать AppId службы.".to_owned())
}

fn cached_doh_client(local_ipv4: Ipv4Addr) -> Result<reqwest::Client, String> {
    let cache = DOH_CLIENT_CACHE.get_or_init(|| Mutex::new(None));
    if let Some((cached_ip, client)) = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .as_ref()
        && *cached_ip == local_ipv4
    {
        return Ok(client.clone());
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .no_proxy()
        .http1_only()
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(DOH_CONNECT_TIMEOUT)
        .timeout(DOH_REQUEST_TIMEOUT)
        .local_address(IpAddr::V4(local_ipv4))
        .build()
        .map_err(|e| e.to_string())?;
    *cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((local_ipv4, client.clone()));
    Ok(client)
}

async fn query_doh_servers_hedged(
    client: &reqwest::Client,
    server_urls: [&str; 2],
    hedge_delay: Duration,
    host: &str,
) -> Result<Vec<Ipv4Addr>, String> {
    let mut primary = Box::pin(query_doh_endpoint_ipv4(client, server_urls[0], host));
    let early_primary = tokio::select! {
        result = &mut primary => Some(result),
        _ = tokio::time::sleep(hedge_delay) => None,
    };
    if let Some(primary_result) = early_primary {
        if primary_result.is_ok() {
            return primary_result;
        }
        return query_doh_endpoint_ipv4(client, server_urls[1], host).await;
    }
    let mut secondary = Box::pin(query_doh_endpoint_ipv4(client, server_urls[1], host));
    tokio::select! {
        primary_result = &mut primary => match primary_result {
            Ok(ips) => Ok(ips),
            Err(_) => secondary.await,
        },
        secondary_result = &mut secondary => match secondary_result {
            Ok(ips) => Ok(ips),
            Err(_) => primary.await,
        },
    }
}

pub async fn protected_doh_lookup_ipv4(host: &str) -> Result<Vec<Ipv4Addr>, String> {
    validate_proxy_domain(host)?;
    let (local_ipv4, doh_session) = tokio::task::spawn_blocking(move || {
        let snap = netwatch::snapshot_network().map_err(|e| e.to_string())?;
        let selected_uplink = uplink::select(&snap.adapters, &snap.routes, &snap.addresses)
            .map_err(|e| e.to_string())?;
        let local_ipv4 = snap
            .addresses
            .iter()
            .find(|addr| {
                addr.luid == selected_uplink.luid
                    && addr.preferred
                    && !addr.ip.is_loopback()
                    && !addr.ip.is_link_local()
            })
            .map(|addr| addr.ip)
            .ok_or_else(|| {
                "Нет IPv4-адреса на физическом адаптере для обновления DNS.".to_owned()
            })?;
        let svc_app_id = cached_service_app_id()?;
        let doh_session = wfp::DynamicSession::open().map_err(|e| e.to_string())?;
        let permit_specs: Vec<_> = DOH_SERVERS
            .iter()
            .map(|(_, server_ip)| {
                wfp::endpoint_filter(
                    "ProxySwitch DoH refresh",
                    svc_app_id,
                    wfp::TCP,
                    *server_ip,
                    443,
                    selected_uplink.luid,
                )
            })
            .collect();
        let _permit_keys = doh_session
            .change(&[], &permit_specs)
            .map_err(|e| e.to_string())?;
        Ok::<_, String>((local_ipv4, doh_session))
    })
    .await
    .map_err(|e| e.to_string())??;

    let client = cached_doh_client(local_ipv4)?;
    let lookup_result = query_doh_servers_hedged(
        &client,
        [DOH_SERVERS[0].0, DOH_SERVERS[1].0],
        DOH_HEDGE_DELAY,
        host,
    )
    .await;
    let _ = tokio::task::spawn_blocking(move || drop(doh_session)).await;
    lookup_result.map_err(|_| format!("Не удалось обновить IPv4 для {host} через DoH."))
}

pub async fn endpoint_ips(host: &str) -> Result<Vec<Ipv4Addr>, String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        if is_public_unicast_ipv4(ip) {
            return Ok(vec![ip]);
        }
        return Err("Укажите публичный IPv4 или доменное имя прокси.".into());
    }
    validate_proxy_domain(host)?;
    let addresses =
        tokio::time::timeout(Duration::from_secs(4), tokio::net::lookup_host((host, 0)))
            .await
            .ok()
            .and_then(Result::ok);
    let resolved = addresses
        .map(|iter| {
            normalize_resolved_ips(iter.filter_map(|socket_addr| match socket_addr.ip() {
                IpAddr::V4(ip) => Some(ip),
                IpAddr::V6(_) => None,
            }))
        })
        .unwrap_or_default();
    if resolved.is_empty() {
        Err(format!("Не удалось найти IPv4 для {host}."))
    } else {
        Ok(resolved)
    }
}

pub async fn endpoint_ip(host: &str) -> Result<Ipv4Addr, String> {
    endpoint_ips(host).await.map(|ips| ips[0])
}

pub fn active_domain_host(machine: &Machine) -> Option<String> {
    let profile = machine.profiles.selected()?;
    machine.settings.as_ref()?;
    if profile.endpoint.proxy_host.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    Some(profile.endpoint.proxy_host.clone())
}

pub async fn lookup_domain_ips(host: &str, is_protected: bool) -> Result<Vec<Ipv4Addr>, String> {
    if is_protected {
        protected_doh_lookup_ipv4(host).await
    } else {
        endpoint_ips(host).await
    }
}

pub fn can_retry_doh_failover(last_attempt: Option<(Instant, bool)>, now: Instant) -> bool {
    let Some((attempted_at, succeeded)) = last_attempt else {
        return true;
    };
    let cooldown = if succeeded {
        DOH_FAILOVER_SUCCESS_COOLDOWN
    } else {
        DOH_FAILOVER_ERROR_COOLDOWN
    };
    now.saturating_duration_since(attempted_at) >= cooldown
}

pub fn next_cached_failover_ip(
    machine: &Machine,
    visited_ips: &mut HashSet<Ipv4Addr>,
) -> Option<(Ipv4Addr, Vec<Ipv4Addr>)> {
    let profile = machine.profiles.selected()?;
    let active_settings = machine.settings.as_ref()?;
    if profile.endpoint.proxy_host.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    let current_ip = active_settings.proxy_host;
    let cached_candidates = profile.candidate_ips();
    visited_ips.insert(current_ip);
    let next_ip = select_next_unvisited_ip(&cached_candidates, current_ip, visited_ips)?;
    Some((next_ip, cached_candidates))
}

pub async fn refresh_active_address(
    machine: &mut Machine,
    settings_path: &Path,
) -> Result<bool, String> {
    let Some(domain_host) = active_domain_host(machine) else {
        return Ok(false);
    };
    let Ok(ips) = endpoint_ips(&domain_host).await else {
        return Ok(false);
    };
    persist_active_addresses_async(machine, settings_path, ips[0], &ips).await
}

pub async fn apply_wake_resolved_ips(
    machine: &mut Machine,
    settings_path: &Path,
    fresh_ips: &[Ipv4Addr],
) -> Result<bool, String> {
    let Some(current_ip) = machine.settings.as_ref().map(|s| s.proxy_host) else {
        return Ok(false);
    };
    let Some(&first_fresh) = fresh_ips.first() else {
        return Ok(false);
    };
    let primary_ip = if fresh_ips.contains(&current_ip) {
        current_ip
    } else {
        first_fresh
    };
    persist_active_addresses_async(machine, settings_path, primary_ip, fresh_ips).await
}

pub async fn apply_failover_resolved_ips(
    machine: &mut Machine,
    settings_path: &Path,
    fresh_ips: &[Ipv4Addr],
    visited_ips: &HashSet<Ipv4Addr>,
) -> Result<bool, String> {
    let Some(current_ip) = machine.settings.as_ref().map(|s| s.proxy_host) else {
        return Ok(false);
    };
    if let Some(next_fresh_ip) = select_next_unvisited_ip(fresh_ips, current_ip, visited_ips) {
        return persist_active_addresses_async(machine, settings_path, next_fresh_ip, fresh_ips)
            .await;
    }
    let _ = persist_active_addresses_async(machine, settings_path, current_ip, fresh_ips).await?;
    Ok(false)
}

pub fn select_next_unvisited_ip(
    candidates: &[Ipv4Addr],
    current_ip: Ipv4Addr,
    visited_ips: &HashSet<Ipv4Addr>,
) -> Option<Ipv4Addr> {
    if candidates.is_empty() {
        return None;
    }
    let start_offset = candidates
        .iter()
        .position(|&ip| ip == current_ip)
        .map_or(0, |index| (index + 1) % candidates.len());
    for step in 0..candidates.len() {
        let candidate = candidates[(start_offset + step) % candidates.len()];
        if !visited_ips.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
fn persist_active_address(
    machine: &mut Machine,
    settings_path: &Path,
    ip: Ipv4Addr,
) -> Result<bool, String> {
    persist_active_addresses(machine, settings_path, ip, &[ip])
}

fn prepare_machine_with_addresses(
    machine: &Machine,
    ip: Ipv4Addr,
    all_ips: &[Ipv4Addr],
) -> Result<Option<(Machine, bool)>, String> {
    let normalized_pool = stored_resolved_list(&normalize_resolved_ips(
        std::iter::once(ip).chain(all_ips.iter().copied()),
    ));
    let active_ip_unchanged = machine
        .settings
        .as_ref()
        .is_some_and(|settings| settings.proxy_host == ip);
    if active_ip_unchanged
        && machine.profiles.selected().is_some_and(|profile| {
            profile.resolved_ip == Some(ip) && profile.resolved_ips == normalized_pool
        })
    {
        return Ok(None);
    }
    let mut next = machine.clone();
    let settings = next.settings.as_mut().ok_or(settings::ERR_HOST)?;
    let profile = next
        .profiles
        .entries
        .get_mut(&next.profiles.active)
        .ok_or(settings::ERR_UNREADABLE)?;
    settings.proxy_host = ip;
    profile.resolved_ip = Some(ip);
    profile.resolved_ips = normalized_pool;
    Ok(Some((next, !active_ip_unchanged)))
}

#[cfg(test)]
fn persist_active_addresses(
    machine: &mut Machine,
    settings_path: &Path,
    ip: Ipv4Addr,
    all_ips: &[Ipv4Addr],
) -> Result<bool, String> {
    let Some((next, did_active_ip_change)) = prepare_machine_with_addresses(machine, ip, all_ips)?
    else {
        return Ok(false);
    };
    secret_store::save_machine(settings_path, &next).map_err(|error| error.to_string())?;
    *machine = next;
    Ok(did_active_ip_change)
}

pub async fn persist_active_addresses_async(
    machine: &mut Machine,
    settings_path: &Path,
    ip: Ipv4Addr,
    all_ips: &[Ipv4Addr],
) -> Result<bool, String> {
    let Some((next, did_active_ip_change)) = prepare_machine_with_addresses(machine, ip, all_ips)?
    else {
        return Ok(false);
    };
    let path_owned = settings_path.to_path_buf();
    let machine_to_save = next.clone();
    tokio::task::spawn_blocking(move || secret_store::save_machine(&path_owned, &machine_to_save))
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
    *machine = next;
    Ok(did_active_ip_change)
}

pub fn active_password(machine: &Machine, legacy_secret: &Path) -> Result<Option<Secret>, String> {
    let Some(profile) = machine.profiles.selected() else {
        return secret_store::read_secret(legacy_secret).map_err(|e| e.to_string());
    };
    profile
        .protected
        .as_deref()
        .map(|blob| {
            let bytes = dpapi::unprotect(blob).map_err(|_| settings::ERR_PASSWORD)?;
            match String::from_utf8(bytes) {
                Ok(text) => Ok(Secret::new(text)),
                Err(utf8_error) => {
                    let mut rejected_bytes = utf8_error.into_bytes();
                    proxyswitch_core::secret::zeroize_vec(&mut rejected_bytes);
                    Err(settings::ERR_PASSWORD.to_owned())
                }
            }
        })
        .transpose()
}

fn changed_password(
    current: Option<Vec<u8>>,
    change: Option<PasswordChange>,
) -> Result<Option<Vec<u8>>, String> {
    match change {
        Some(PasswordChange::Replace(secret)) => secret_store::protect_password(&secret)
            .map(Some)
            .map_err(|e| e.to_string()),
        Some(PasswordChange::Delete) => Ok(None),
        None => Ok(current),
    }
}

fn legacy_password_blob(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(path) {
        Ok(blob) => Ok(Some(blob)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

pub struct ProfileUpdate {
    pub name: String,
    pub fields: Value,
    pub password: Option<PasswordChange>,
    pub activate: bool,
    pub version: u64,
}

pub fn save_bypass_domains(
    machine: &Machine,
    domains: Vec<String>,
    version: u64,
) -> Result<Machine, String> {
    if version != machine.settings_version {
        return Err("Настройки изменились. Откройте исключения ещё раз.".into());
    }
    let normalized = settings::normalize_bypass_domains(&domains).map_err(|e| e.to_string())?;
    let mut next = machine.clone();
    next.bypass_domains = normalized;
    next.settings_version += 1;
    Ok(next)
}

/// Forgets a profile with its password. Only a profile the service does not use may go, so the
/// address and the password of the next connection stay as they are.
pub fn delete(machine: &Machine, name: &str, version: u64) -> Result<Machine, String> {
    if version != machine.settings_version {
        return Err("Список профилей изменился. Откройте настройки ещё раз.".into());
    }
    if name == machine.profiles.active {
        return Err(format!(
            "Профиль «{name}» сейчас выбран. Сначала выберите другой профиль."
        ));
    }
    let mut next = machine.clone();
    next.profiles
        .entries
        .remove(name)
        .ok_or("Профиль больше не существует.")?;
    if next.profiles.alternate.as_deref() == Some(name) {
        next.profiles.alternate = None;
    }
    next.settings_version += 1;
    Ok(next)
}

pub async fn select(
    machine: &Machine,
    name: String,
    version: u64,
    legacy_secret: &Path,
    refresh_address: bool,
) -> Result<Machine, String> {
    let saved = machine
        .profiles
        .entries
        .get(&name)
        .ok_or("Профиль больше не существует.")?;
    let addresses = match (refresh_address, saved.resolved_ip) {
        (false, Some(ip)) => {
            let mut cached = vec![ip];
            for &extra in &saved.resolved_ips {
                if !cached.contains(&extra) {
                    cached.push(extra);
                }
            }
            cached
        }
        (true, _) => match endpoint_ips(&saved.endpoint.proxy_host).await {
            Ok(ips) => ips,
            Err(error) => {
                let cached = saved.candidate_ips();
                if cached.is_empty() {
                    return Err(error);
                }
                cached
            }
        },
        (false, None) => match protected_doh_lookup_ipv4(&saved.endpoint.proxy_host).await {
            Ok(ips) => ips,
            Err(_) => endpoint_ips(&saved.endpoint.proxy_host).await?,
        },
    };
    let request = ProfileUpdate {
        name,
        fields: json!(saved.endpoint),
        password: None,
        activate: true,
        version,
    };
    update_with_addresses(machine, request, legacy_secret, Some(addresses)).await
}

pub async fn update(
    machine: &Machine,
    request: ProfileUpdate,
    legacy_secret: &Path,
) -> Result<Machine, String> {
    update_with_addresses(machine, request, legacy_secret, None).await
}

async fn update_with_addresses(
    machine: &Machine,
    request: ProfileUpdate,
    legacy_secret: &Path,
    resolved_addresses: Option<Vec<Ipv4Addr>>,
) -> Result<Machine, String> {
    let ProfileUpdate {
        name,
        fields,
        password,
        activate,
        version,
    } = request;
    if version != machine.settings_version {
        return Err("Настройки изменились. Откройте их ещё раз.".into());
    }
    if name.trim() != name
        || name.is_empty()
        || name.chars().count() > 60
        || name.chars().any(char::is_control)
    {
        return Err("Введите имя профиля длиной от 1 до 60 символов.".into());
    }
    if machine.password_migration_pending && (name != machine.profiles.active || password.is_none())
    {
        return Err("Сначала сохраните пароль основного профиля.".into());
    }
    let host = fields["proxyHost"].as_str().unwrap_or_default().to_owned();
    let mut merged = machine
        .settings
        .as_ref()
        .map_or_else(|| json!({}), |s| json!(s));
    for (key, value) in fields.as_object().ok_or(settings::ERR_UNREADABLE)? {
        merged[key] = value.clone();
    }
    let tsubasa = merged["proxyType"]
        .as_str()
        .is_some_and(|t| t.eq_ignore_ascii_case("tsubasa"));
    if tsubasa && host.parse::<Ipv4Addr>().is_err() {
        return Err("Для Tsubasa нужен IPv4-адрес сервера.".into());
    }
    let resolved_list = match resolved_addresses {
        Some(ips) if !ips.is_empty() => ips,
        _ => match endpoint_ips(&host).await {
            Ok(ips) => ips,
            Err(error) => {
                let cached = machine
                    .profiles
                    .entries
                    .get(&name)
                    .filter(|profile| profile.endpoint.proxy_host.eq_ignore_ascii_case(&host))
                    .map(SavedProxy::candidate_ips)
                    .unwrap_or_default();
                if cached.is_empty() {
                    return Err(error);
                }
                cached
            }
        },
    };
    merged["proxyHost"] = json!(resolved_list[0]);
    let parsed = settings::parse(&merged)
        .map_err(|e| e.to_string())?
        .ok_or(settings::ERR_HOST)?;
    if parsed.proxy_user.len() > 512 {
        return Err("Логин прокси слишком длинный.".into());
    }
    let mut next = machine.clone();
    if let Some(current) = next.profiles.entries.get_mut(&next.profiles.active)
        && let Some(settings) = &machine.settings
    {
        current.resolved_ip = Some(settings.proxy_host);
    }
    if next.profiles.entries.is_empty()
        && let Some(main) = &machine.settings
    {
        let protected = legacy_password_blob(legacy_secret)?;
        next.profiles.entries.insert(
            next.profiles.active.clone(),
            SavedProxy {
                resolved_ip: Some(main.proxy_host),
                resolved_ips: Vec::new(),
                endpoint: ProfileEndpoint::from_settings(main, main.proxy_host.to_string()),
                protected,
            },
        );
    }
    let existing = next.profiles.entries.get(&name);
    if existing.is_none() && next.profiles.entries.len() >= 32 {
        return Err("Можно сохранить до 32 профилей.".into());
    }
    if existing.is_some_and(|p| (p.endpoint.proxy_type == settings::ProxyType::Tsubasa) != tsubasa)
    {
        return Err("Укажите новое имя профиля, чтобы сохранить прежнее подключение.".into());
    }
    if tsubasa {
        match &password {
            Some(PasswordChange::Replace(value)) if !value.expose().trim().is_empty() => {}
            None if existing.is_some_and(|p| p.protected.is_some()) => {}
            _ => return Err("Введите пароль сервера Tsubasa.".into()),
        }
    }
    let current = if next.profiles.entries.is_empty() && password.is_none() {
        legacy_password_blob(legacy_secret)?
    } else {
        existing.and_then(|profile| profile.protected.clone())
    };
    let protected = changed_password(current, password)?;
    let stored_pool = stored_resolved_list(&normalize_resolved_ips(
        std::iter::once(parsed.proxy_host).chain(resolved_list),
    ));
    next.profiles.entries.insert(
        name.clone(),
        SavedProxy {
            resolved_ip: Some(parsed.proxy_host),
            resolved_ips: stored_pool,
            endpoint: ProfileEndpoint::from_settings(&parsed, host),
            protected,
        },
    );
    if activate || next.profiles.active == name || next.settings.is_none() {
        if next
            .settings
            .as_ref()
            .is_some_and(|s| (s.proxy_type == settings::ProxyType::Tsubasa) != tsubasa)
        {
            next.profiles.alternate = Some(next.profiles.active.clone());
        }
        next.profiles.active = name;
        next.settings = Some(parsed);
        next.password_migration_pending = false;
    }
    next.settings_version += 1;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tsubasa_preserves_the_selected_proxy_and_uses_a_separate_secret() {
        let original = settings::read_machine(
            br#"{"settingsVersion":4,"ownerSid":"S-1-5-18","proxyHost":"192.0.2.1"}"#,
        )
        .unwrap();
        let legacy =
            std::env::temp_dir().join(format!("proxyswitch-missing-{}", std::process::id()));
        assert_eq!(original.profiles.for_protocol(true), None);
        let request = |name: &str, kind: &str, version, password: Option<&str>| ProfileUpdate {
            name: name.into(),
            fields: json!({"proxyHost":"192.0.2.2","proxyType":kind,"proxyUser":"","proxyPort":15300}),
            password: password.map(|s| PasswordChange::Replace(Secret::new(s.into()))),
            activate: true,
            version,
        };
        let normal = update(
            &original,
            request("Work", "socks", 4, Some("old-proxy")),
            &legacy,
        )
        .await
        .unwrap();
        assert!(
            update(
                &normal,
                request("Work", "tsubasa", 5, Some("new-server")),
                &legacy
            )
            .await
            .is_err()
        );
        assert!(
            update(&normal, request("Beta", "tsubasa", 5, None), &legacy)
                .await
                .is_err()
        );
        let beta = update(
            &normal,
            request("Beta", "tsubasa", 5, Some("new-server")),
            &legacy,
        )
        .await
        .unwrap();
        let beta = settings::read_machine(&settings::write_machine(&beta)).unwrap();
        assert_eq!(beta.profiles.for_protocol(false), Some("Work"));
        assert_eq!(
            active_password(&beta, &legacy).unwrap().unwrap().expose(),
            "new-server"
        );
        assert!(!public_settings(&beta).to_string().contains("new-server"));
        assert!(
            select(&beta, "Work".into(), 5, &legacy, false)
                .await
                .is_err()
        );
        let main = delete(&beta, settings::MAIN_PROFILE, 6).unwrap();
        assert_eq!(main.settings_version, 7);
        assert_eq!(main.settings, beta.settings);
        assert_eq!(
            main.profiles.entries.keys().collect::<Vec<_>>(),
            ["Beta", "Work"]
        );
        assert_eq!(
            delete(&main, settings::MAIN_PROFILE, 7).unwrap_err(),
            "Профиль больше не существует."
        );
        assert!(delete(&main, "Beta", 7).unwrap_err().contains("выбран"));
        assert!(delete(&main, "Work", 6).unwrap_err().contains("изменился"));
        let alone = delete(&main, "Work", 7).unwrap();
        let alone = settings::read_machine(&settings::write_machine(&alone)).unwrap();
        assert_eq!(alone.profiles.alternate, None);
        assert_eq!(alone.profiles.for_protocol(false), None);
        assert_eq!(
            active_password(&alone, &legacy).unwrap().unwrap().expose(),
            "new-server"
        );
        assert!(
            delete(&original, settings::MAIN_PROFILE, 4)
                .unwrap_err()
                .contains("выбран")
        );
        let restored = select(&beta, "Work".into(), 6, &legacy, false)
            .await
            .unwrap();
        assert_eq!(restored.settings, normal.settings);
        assert_eq!(restored.profiles.for_protocol(true), Some("Beta"));
        assert_eq!(
            active_password(&restored, &legacy)
                .unwrap()
                .unwrap()
                .expose(),
            "old-proxy"
        );
    }

    #[test]
    fn resolved_address_is_saved_for_service_restart_and_profile_switching() {
        let directory =
            std::env::temp_dir().join(format!("proxyswitch-resolved-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("settings.json");
        let mut machine = settings::read_machine(
            br#"{"settingsVersion":4,"ownerSid":"S-1-5-18","proxyHost":"192.0.2.1"}"#,
        )
        .unwrap();
        let original = machine.settings.as_ref().unwrap();
        machine.profiles.entries.insert(
            machine.profiles.active.clone(),
            SavedProxy {
                endpoint: ProfileEndpoint::from_settings(original, "proxy.example".into()),
                resolved_ip: Some(original.proxy_host),
                resolved_ips: Vec::new(),
                protected: None,
            },
        );
        let new_address = Ipv4Addr::new(192, 0, 2, 2);
        let before = machine.clone();
        assert!(
            persist_active_address(
                &mut machine,
                &directory.join("missing/settings.json"),
                new_address
            )
            .is_err()
        );
        assert_eq!(machine, before);
        assert!(persist_active_address(&mut machine, &path, new_address).unwrap());
        let reloaded = secret_store::load_machine(&path).unwrap();
        assert_eq!(reloaded.settings.as_ref().unwrap().proxy_host, new_address);
        let active = reloaded.profiles.selected().unwrap();
        assert_eq!(active.resolved_ip, Some(new_address));
        assert_eq!(active.endpoint.proxy_host, "proxy.example");
        assert_eq!(reloaded.settings_version, before.settings_version);
        assert!(!persist_active_address(&mut machine, &path, new_address).unwrap());
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[tokio::test]
    async fn first_profile_keeps_a_password_saved_before_the_endpoint() {
        let directory =
            std::env::temp_dir().join(format!("proxyswitch-first-profile-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let legacy = directory.join("secret.bin");
        let settings_path = directory.join("settings.json");
        let machine =
            settings::read_machine(br#"{"settingsVersion":1,"ownerSid":"S-1-5-18"}"#).unwrap();
        let original = Secret::new("first-password".into());
        let machine =
            secret_store::update_password(&machine, &settings_path, &legacy, Some(&original))
                .unwrap();
        let machine = update(
            &machine,
            ProfileUpdate {
                name: "First".into(),
                fields: json!({"proxyHost": "192.0.2.2"}),
                password: None,
                activate: true,
                version: machine.settings_version,
            },
            &legacy,
        )
        .await
        .unwrap();
        assert_eq!(active_password(&machine, &legacy).unwrap(), Some(original));
        let replaced = Secret::new("current-password".into());
        let machine =
            secret_store::update_password(&machine, &settings_path, &legacy, Some(&replaced))
                .unwrap();
        let after_retry =
            secret_store::migrate_secret(&legacy, &settings_path, &Secret::new("obsolete".into()))
                .unwrap();
        assert_eq!(after_retry, machine);
        assert_eq!(
            active_password(&after_retry, &legacy).unwrap(),
            Some(replaced)
        );
        let cleared =
            secret_store::update_password(&machine, &settings_path, &legacy, None).unwrap();
        assert!(active_password(&cleared, &legacy).unwrap().is_none());
        secret_store::remove_cleared_legacy_password(&cleared, &legacy).unwrap();
        assert!(!legacy.exists());
        std::fs::remove_file(settings_path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[tokio::test]
    async fn switches_credentials_atomically_and_keeps_global_settings() {
        let mut machine = settings::read_machine(br#"{"settingsVersion":8,"ownerSid":"S-1-5-18","proxyHost":"192.0.2.1","proxyUser":"old","healthInterval":45}"#).unwrap();
        let temp_dir =
            std::env::temp_dir().join(format!("proxyswitch-profiles-{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let legacy = temp_dir.join("secret.bin");
        secret_store::save_secret(&legacy, &Secret::new("old-test-secret".into())).unwrap();
        let request =
            |machine: &Machine, name: &str, fields: Value, password, activate| ProfileUpdate {
                name: name.to_owned(),
                fields,
                password,
                activate,
                version: machine.settings_version,
            };
        let fields = json!({"proxyHost":"198.51.100.10","proxyUser":"new","proxyPort":8245,"expectedExitIp":null});
        let save_vm = request(
            &machine,
            "VM",
            fields.clone(),
            Some(PasswordChange::Replace(Secret::new(
                "new-test-secret".into(),
            ))),
            false,
        );
        machine = update(&machine, save_vm, &legacy).await.unwrap();
        assert_eq!(machine.profiles.active, settings::MAIN_PROFILE);
        assert_eq!(
            active_password(&machine, &legacy)
                .unwrap()
                .unwrap()
                .expose(),
            "old-test-secret"
        );
        let public = public_settings(&machine);
        assert!(public["proxyProfiles"]["VM"].get("protected").is_none());
        let stale = request(
            &machine,
            "VM",
            fields.clone(),
            Some(PasswordChange::Delete),
            true,
        );
        let activate = request(&machine, "VM", fields, None, true);
        machine = update(&machine, activate, &legacy).await.unwrap();
        assert!(update(&machine, stale, &legacy).await.is_err());
        let stored = settings::write_machine(&machine);
        assert!(!String::from_utf8_lossy(&stored).contains("test-secret"));
        machine = settings::read_machine(&stored).unwrap();
        assert_eq!(machine.settings.as_ref().unwrap().health_interval, 45);
        assert_eq!(
            active_password(&machine, &legacy)
                .unwrap()
                .unwrap()
                .expose(),
            "new-test-secret"
        );
        let main = public_settings(&machine)["proxyProfiles"][settings::MAIN_PROFILE].clone();
        let restore = request(&machine, settings::MAIN_PROFILE, main, None, true);
        machine = update(&machine, restore, &legacy).await.unwrap();
        assert_eq!(
            active_password(&machine, &legacy)
                .unwrap()
                .unwrap()
                .expose(),
            "old-test-secret"
        );
        let settings_path = temp_dir.join("settings.json");
        let cleared =
            secret_store::update_password(&machine, &settings_path, &legacy, None).unwrap();
        let reloaded = secret_store::load_machine(&settings_path).unwrap();
        assert!(legacy.is_file());
        assert!(active_password(&reloaded, &legacy).unwrap().is_none());
        secret_store::remove_cleared_legacy_password(&cleared, &legacy).unwrap();
        assert!(!legacy.exists());
        let vm = select(
            &reloaded,
            "VM".into(),
            reloaded.settings_version,
            &legacy,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            active_password(&vm, &legacy).unwrap().unwrap().expose(),
            "new-test-secret"
        );
        std::fs::remove_file(&settings_path).unwrap();
        std::fs::remove_dir(&temp_dir).unwrap();
    }

    #[tokio::test]
    async fn parses_doh_answers_and_rotates_multi_ip_candidates_without_repeating_visited() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let sample_doh = br#"{
            "Status": 0,
            "Answer": [
                {"name": "proxy.example.", "type": 5, "TTL": 60, "data": "edge.proxy.example."},
                {"name": "edge.proxy.example.", "type": 1, "TTL": 60, "data": "198.51.100.11"},
                {"name": "edge.proxy.example.", "type": 1, "TTL": 60, "data": "127.0.0.1"},
                {"name": "edge.proxy.example.", "type": 1, "TTL": 60, "data": "198.51.100.12"},
                {"name": "edge.proxy.example.", "type": 1, "TTL": 60, "data": "198.51.100.11"}
            ]
        }"#;
        let parsed_ips = parse_doh_ipv4_answers(sample_doh);
        assert_eq!(
            parsed_ips,
            vec![
                Ipv4Addr::new(198, 51, 100, 11),
                Ipv4Addr::new(198, 51, 100, 12)
            ]
        );
        assert!(parse_doh_ipv4_answers(br#"{"Status": 3}"#).is_empty());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}/dns-query", listener.local_addr().unwrap());
        let server_body = sample_doh.to_vec();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap_or(0) > 0 && line != "\r\n" {
                line.clear();
            }
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-json\r\nContent-Length: {}\r\n\r\n{}",
                server_body.len(),
                String::from_utf8_lossy(&server_body)
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let queried = query_doh_endpoint_ipv4(&client, &base_url, "proxy.example")
            .await
            .unwrap();
        assert_eq!(queried, parsed_ips);
        server.await.unwrap();

        let ip1 = Ipv4Addr::new(198, 51, 100, 11);
        let ip2 = Ipv4Addr::new(198, 51, 100, 12);
        let ip3 = Ipv4Addr::new(198, 51, 100, 13);
        let pool = vec![ip1, ip2, ip3];
        let mut visited = HashSet::new();
        visited.insert(ip1);
        assert_eq!(select_next_unvisited_ip(&pool, ip1, &visited), Some(ip2));
        visited.insert(ip2);
        assert_eq!(select_next_unvisited_ip(&pool, ip2, &visited), Some(ip3));
        visited.insert(ip3);
        assert_eq!(select_next_unvisited_ip(&pool, ip3, &visited), None);
    }

    #[tokio::test]
    async fn hedged_doh_lookup_switches_to_faster_secondary_and_cooldown_recovers_after_error() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fast_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_url = format!("http://{}/dns-query", slow_listener.local_addr().unwrap());
        let fast_url = format!("http://{}/dns-query", fast_listener.local_addr().unwrap());

        let slow_server = tokio::spawn(async move {
            if let Ok((mut socket, _)) = slow_listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let _ = socket.shutdown().await;
            }
        });
        let fast_server = tokio::spawn(async move {
            let (mut socket, _) = fast_listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap_or(0) > 0 && line != "\r\n" {
                line.clear();
            }
            let body = r#"{"Status":0,"Answer":[{"type":1,"data":"198.51.100.77"}]}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let started = Instant::now();
        let ips = query_doh_servers_hedged(
            &client,
            [slow_url.as_str(), fast_url.as_str()],
            Duration::from_millis(80),
            "proxy.example",
        )
        .await
        .unwrap();
        assert_eq!(ips, vec![Ipv4Addr::new(198, 51, 100, 77)]);
        assert!(started.elapsed() < Duration::from_secs(1));
        slow_server.abort();
        fast_server.await.unwrap();

        let base = Instant::now();
        assert!(can_retry_doh_failover(None, base));
        assert!(!can_retry_doh_failover(
            Some((base, false)),
            base + Duration::from_secs(10)
        ));
        assert!(can_retry_doh_failover(
            Some((base, false)),
            base + DOH_FAILOVER_ERROR_COOLDOWN
        ));
        assert!(!can_retry_doh_failover(
            Some((base, true)),
            base + DOH_FAILOVER_ERROR_COOLDOWN
        ));
        assert!(can_retry_doh_failover(
            Some((base, true)),
            base + DOH_FAILOVER_SUCCESS_COOLDOWN
        ));
    }

    #[test]
    fn save_bypass_domains_normalizes_urls_checks_version_and_preserves_profiles() {
        let machine = settings::read_machine(
            br#"{"settingsVersion":5,"ownerSid":"S-1-5-18","proxyHost":"192.0.2.1"}"#,
        )
        .unwrap();
        assert!(machine.bypass_domains.is_empty());
        assert!(save_bypass_domains(&machine, vec!["https://example.ru/".into()], 4).is_err());
        let updated = save_bypass_domains(
            &machine,
            vec![
                "https://portal.example.org/".into(),
                "https://EXAMPLE.NET/login".into(),
                "portal.example.org".into(),
            ],
            5,
        )
        .unwrap();
        assert_eq!(updated.settings_version, 6);
        assert_eq!(
            updated.bypass_domains,
            vec!["portal.example.org", "example.net"]
        );
        assert_eq!(updated.settings, machine.settings);
        let public = public_settings(&updated);
        assert_eq!(
            public["bypassDomains"],
            json!(["portal.example.org", "example.net"])
        );

        let cleared = save_bypass_domains(&updated, Vec::new(), 6).unwrap();
        assert!(cleared.bypass_domains.is_empty());
        assert_eq!(cleared.settings_version, 7);
    }
}
