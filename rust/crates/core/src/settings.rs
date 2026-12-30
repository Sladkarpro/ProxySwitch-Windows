//! Proxy settings: the old `private\settings.json` of the PowerShell version and the new machine
//! file. Checks and messages follow `Assert-Settings` and `Read-Settings` (`Settings.ps1:9-45`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;

pub const ERR_UNREADABLE: &str =
    "Не удалось прочитать настройки. Откройте «Настройки» и сохраните их заново.";
pub const ERR_HOST: &str = "Укажите IPv4-адрес удалённого прокси.";
pub const ERR_TYPE: &str = "Поддерживаются HTTP, SOCKS5 и Tsubasa.";
pub const ERR_PORT: &str = "Порт должен быть от 1 до 65535.";
pub const ERR_INTERVAL: &str = "Интервалы должны быть от 5 до 120 секунд.";
pub const ERR_EXIT_IP: &str = "Ожидаемый выходной IP должен быть IPv4 или пустым.";
pub const ERR_HAPP_PATH: &str = "Укажите полный путь к xray.exe в Happ.";
pub const ERR_LAN_HOST: &str =
    "IPv4 принтера должен быть локальным (10.x, 172.16–31.x, 192.168.x) или пустым.";
pub const ERR_BYPASS_DOMAIN: &str =
    "Укажите корректный адрес сайта или домен, например https://portal.example.org/.";
pub const ERR_BYPASS_LIMIT: &str = "Можно сохранить до 200 исключений.";
pub const MAX_BYPASS_DOMAINS: usize = 200;
/// Checked where the legacy password is decrypted (`core::win::dpapi`, task 1.7).
pub const ERR_PASSWORD: &str =
    "Пароль не расшифровывается в этой учётной записи. Введите его заново.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingsError(pub &'static str);

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for SettingsError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyType {
    Http,
    Socks,
    Tsubasa,
}

impl ProxyType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Socks => "socks",
            Self::Tsubasa => "tsubasa",
        }
    }
}

/// Validated settings without the password. `None` in place of `Settings` means "not configured":
/// an empty `proxyHost`, which `Read-Settings` accepts without further checks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub proxy_host: Ipv4Addr,
    pub proxy_port: u16,
    pub proxy_type: ProxyType,
    pub proxy_user: String,
    pub expected_exit_ip: Option<Ipv4Addr>,
    pub health_interval: u32,
    pub max_retry_delay: u32,
    pub happ_path: String,
    pub happ_port: u16,
    /// A LAN device (a printer) reached directly, past the TUN and the kill switch.
    pub lan_host: Option<Ipv4Addr>,
}

/// Old `settings.json`. `password_blob` is the hex DPAPI blob of `ConvertFrom-SecureString`.
#[derive(Debug, PartialEq, Eq)]
pub struct Legacy {
    pub settings: Option<Settings>,
    pub password_blob: String,
}

/// New `%ProgramData%\ProxySwitch\settings.json`: the same fields, no password.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Machine {
    #[serde(skip_serializing_if = "ProfileBook::is_empty")]
    pub profiles: ProfileBook,
    pub settings_version: u64,
    pub owner_sid: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub password_migration_pending: bool,
    pub bypass_domains: Vec<String>,
    #[serde(flatten)]
    pub settings: Option<Settings>,
}

pub const MAIN_PROFILE: &str = "мейн";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileEndpoint {
    pub proxy_host: String,
    pub proxy_type: ProxyType,
    pub proxy_port: u16,
    pub proxy_user: String,
    pub expected_exit_ip: Option<Ipv4Addr>,
}

impl ProfileEndpoint {
    pub fn from_settings(settings: &Settings, host: String) -> Self {
        Self {
            proxy_host: host,
            proxy_type: settings.proxy_type,
            proxy_port: settings.proxy_port,
            proxy_user: settings.proxy_user.clone(),
            expected_exit_ip: settings.expected_exit_ip,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedProxy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_ips: Vec<Ipv4Addr>,
    #[serde(flatten)]
    pub endpoint: ProfileEndpoint,
    pub protected: Option<Vec<u8>>,
}

impl SavedProxy {
    pub fn candidate_ips(&self) -> Vec<Ipv4Addr> {
        let mut out = Vec::new();
        if let Some(primary) = self.resolved_ip {
            out.push(primary);
        }
        for &candidate in &self.resolved_ips {
            if !out.contains(&candidate) {
                out.push(candidate);
            }
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileBook {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alternate: Option<String>,
    pub active: String,
    pub entries: BTreeMap<String, SavedProxy>,
}

impl Default for ProfileBook {
    fn default() -> Self {
        Self {
            alternate: None,
            active: MAIN_PROFILE.into(),
            entries: BTreeMap::new(),
        }
    }
}

impl ProfileBook {
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn for_protocol(&self, tsubasa: bool) -> Option<&str> {
        let matches = |name: &str| {
            self.entries
                .get(name)
                .is_some_and(|p| (p.endpoint.proxy_type == ProxyType::Tsubasa) == tsubasa)
        };
        [
            Some(self.active.as_str()),
            self.alternate.as_deref(),
            Some(MAIN_PROFILE),
        ]
        .into_iter()
        .flatten()
        .chain(self.entries.keys().map(String::as_str))
        .find(|name| matches(name))
    }

    pub fn selected(&self) -> Option<&SavedProxy> {
        self.entries.get(&self.active)
    }
}

pub fn read_legacy(bytes: &[u8]) -> Result<Legacy, SettingsError> {
    let value = json(bytes)?;
    Ok(Legacy {
        settings: parse(&value)?,
        password_blob: text(&value, "proxyPassword", ""),
    })
}

pub fn read_machine(bytes: &[u8]) -> Result<Machine, SettingsError> {
    let value = json(bytes)?;
    let settings_version = value
        .get("settingsVersion")
        .and_then(Value::as_u64)
        .ok_or(SettingsError(ERR_UNREADABLE))?;
    // The SID goes into the pipe's SDDL, so nothing but a plain SID may pass.
    let owner_sid = value
        .get("ownerSid")
        .and_then(Value::as_str)
        .filter(|sid| is_sid(sid))
        .ok_or(SettingsError(ERR_UNREADABLE))?
        .to_owned();
    let password_migration_pending = value
        .get("passwordMigrationPending")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let profiles: ProfileBook = match value.get("profiles") {
        Some(stored) => {
            serde_json::from_value(stored.clone()).map_err(|_| SettingsError(ERR_UNREADABLE))?
        }
        None => ProfileBook::default(),
    };
    if !profiles.is_empty() && profiles.selected().is_none() {
        return Err(SettingsError(ERR_UNREADABLE));
    }
    let bypass_domains = match value.get("bypassDomains") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(entries)) => {
            let mut raw_domains = Vec::with_capacity(entries.len());
            for entry in entries {
                let domain_text = entry.as_str().ok_or(SettingsError(ERR_UNREADABLE))?;
                raw_domains.push(domain_text.to_owned());
            }
            normalize_bypass_domains(&raw_domains)?
        }
        Some(_) => return Err(SettingsError(ERR_UNREADABLE)),
    };
    Ok(Machine {
        profiles,
        settings_version,
        owner_sid,
        password_migration_pending,
        bypass_domains,
        settings: parse(&value)?,
    })
}

pub fn write_machine(machine: &Machine) -> Vec<u8> {
    serde_json::to_vec_pretty(machine).expect("settings always serialize")
}

/// Settings from a JSON object, as from the dialog or a file: a missing field or `null` takes the
/// default, numbers may come as strings.
pub fn parse(value: &Value) -> Result<Option<Settings>, SettingsError> {
    if !value.is_object() {
        return Err(SettingsError(ERR_UNREADABLE));
    }
    let host = text(value, "proxyHost", "");
    if host.is_empty() {
        return Ok(None);
    }
    // Stricter than [Net.IPAddress]::TryParse, which also takes "10.1": only a dotted quad passes.
    let proxy_host = host
        .parse::<Ipv4Addr>()
        .ok()
        .filter(|ip| matches!(ip.octets()[0], 1..=126 | 128..=223))
        .ok_or(SettingsError(ERR_HOST))?;
    let proxy_type = match text(value, "proxyType", "http")
        .to_ascii_lowercase()
        .as_str()
    {
        "http" => ProxyType::Http,
        "socks" => ProxyType::Socks,
        "tsubasa" => ProxyType::Tsubasa,
        _ => return Err(SettingsError(ERR_TYPE)),
    };
    if proxy_type == ProxyType::Tsubasa && !text(value, "proxyUser", "").is_empty() {
        return Err(SettingsError("Для Tsubasa оставьте логин пустым."));
    }
    let proxy_port = port(&text(value, "proxyPort", "8080"))?;
    let happ_port = port(&text(value, "happPort", "10808"))?;
    let health_interval = interval(&text(value, "healthInterval", "15"))?;
    let max_retry_delay = interval(&text(value, "maxRetryDelay", "30"))?;
    let exit_ip = text(value, "expectedExitIp", "");
    let expected_exit_ip = if exit_ip.is_empty() {
        None
    } else {
        Some(exit_ip.parse().map_err(|_| SettingsError(ERR_EXIT_IP))?)
    };
    let happ_path = text(value, "happPath", &default_happ_path());
    if !is_full_xray_path(&happ_path) {
        return Err(SettingsError(ERR_HAPP_PATH));
    }
    let lan = text(value, "lanHost", "");
    // A public address here would bypass the proxy and reveal the real IP to that host.
    let lan_host = if lan.is_empty() {
        None
    } else {
        Some(
            lan.parse::<Ipv4Addr>()
                .ok()
                .filter(|ip| ip.is_private() || ip.is_link_local())
                .ok_or(SettingsError(ERR_LAN_HOST))?,
        )
    };
    Ok(Some(Settings {
        proxy_host,
        proxy_port,
        proxy_type,
        proxy_user: text(value, "proxyUser", ""),
        expected_exit_ip,
        health_interval,
        max_retry_delay,
        happ_path,
        happ_port,
        lan_host,
    }))
}

pub fn parse_bypass_domain(raw_input: &str) -> Result<String, SettingsError> {
    let trimmed = raw_input
        .trim()
        .trim_matches(|ch| matches!(ch, '"' | '\'' | '`'));
    if trimmed.is_empty() {
        return Err(SettingsError(ERR_BYPASS_DOMAIN));
    }
    let without_scheme = if let Some((_, remainder)) = trimmed.split_once("://") {
        remainder
    } else if let Some(remainder) = trimmed.strip_prefix("//") {
        remainder
    } else {
        trimmed
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host_and_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host_part)| host_part);
    if host_and_port.contains('[') || host_and_port.contains(']') {
        return Err(SettingsError(ERR_BYPASS_DOMAIN));
    }
    let host_only = if let Some((host_part, port_part)) = host_and_port.split_once(':') {
        if port_part.is_empty()
            || port_part.len() > 5
            || !port_part.bytes().all(|byte| byte.is_ascii_digit())
            || port_part
                .parse::<u16>()
                .ok()
                .filter(|port| *port >= 1)
                .is_none()
        {
            return Err(SettingsError(ERR_BYPASS_DOMAIN));
        }
        host_part
    } else {
        host_and_port
    };
    let stripped_host = host_only.trim().trim_start_matches("*.").trim_matches('.');
    if stripped_host.is_empty() {
        return Err(SettingsError(ERR_BYPASS_DOMAIN));
    }
    let lowercased_host = stripped_host.to_lowercase();
    let mut ascii_labels = Vec::new();
    for raw_label in lowercased_host.split('.') {
        if raw_label.is_empty() {
            return Err(SettingsError(ERR_BYPASS_DOMAIN));
        }
        let encoded_label = encode_domain_label(raw_label)?;
        if encoded_label.is_empty()
            || encoded_label.len() > 63
            || encoded_label.starts_with('-')
            || encoded_label.ends_with('-')
            || !encoded_label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(SettingsError(ERR_BYPASS_DOMAIN));
        }
        ascii_labels.push(encoded_label);
    }
    if ascii_labels.len() < 2 {
        return Err(SettingsError(ERR_BYPASS_DOMAIN));
    }
    let top_level_label = ascii_labels.last().expect("at least two labels");
    if top_level_label.len() < 2 || top_level_label.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(SettingsError(ERR_BYPASS_DOMAIN));
    }
    let normalized = ascii_labels.join(".");
    if normalized.len() > 253 || normalized.parse::<Ipv4Addr>().is_ok() {
        return Err(SettingsError(ERR_BYPASS_DOMAIN));
    }
    Ok(normalized)
}

/// Pasted text taken apart: what is a site and what is not, each without repeats and in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BypassEntries {
    pub domains: Vec<String>,
    pub rejected: Vec<String>,
}

pub fn split_bypass_domain_entries(raw_input: &str) -> BypassEntries {
    let mut entries = BypassEntries::default();
    for token in raw_input
        .split(|ch: char| ch.is_whitespace() || matches!(ch, ',' | ';'))
        .filter(|token| !token.is_empty())
    {
        let (list, entry) = match parse_bypass_domain(token) {
            Ok(domain) => (&mut entries.domains, domain),
            Err(_) => (&mut entries.rejected, token.to_owned()),
        };
        if !list.contains(&entry) {
            list.push(entry);
        }
    }
    entries
}

/// `Не распознано: a, b и ещё 3`, short enough for one line of a dialog.
pub fn describe_rejected_entries(rejected: &[String]) -> String {
    const SHOWN: usize = 2;
    const MAX_CHARS: usize = 28;
    let names: Vec<String> = rejected
        .iter()
        .take(SHOWN)
        .map(|entry| {
            if entry.chars().count() > MAX_CHARS {
                entry.chars().take(MAX_CHARS - 1).chain(['…']).collect()
            } else {
                entry.clone()
            }
        })
        .collect();
    let rest = match rejected.len().saturating_sub(SHOWN) {
        0 => String::new(),
        count => format!(" и ещё {count}"),
    };
    format!("Не распознано: {}{rest}", names.join(", "))
}

/// The listed domain whose rule already covers `candidate` as its subdomain.
pub fn covering_bypass_domain<'a>(domains: &'a [String], candidate: &str) -> Option<&'a str> {
    domains.iter().map(String::as_str).find(|domain| {
        candidate
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// All or nothing, for callers that have no place to show what was left out.
pub fn parse_bypass_domain_entries(raw_input: &str) -> Result<Vec<String>, String> {
    let entries = split_bypass_domain_entries(raw_input);
    if !entries.rejected.is_empty() {
        return Err(describe_rejected_entries(&entries.rejected));
    }
    if entries.domains.is_empty() {
        return Err(ERR_BYPASS_DOMAIN.into());
    }
    if entries.domains.len() > MAX_BYPASS_DOMAINS {
        return Err(ERR_BYPASS_LIMIT.into());
    }
    Ok(entries.domains)
}

pub fn normalize_bypass_domains(raw_domains: &[String]) -> Result<Vec<String>, SettingsError> {
    let mut normalized_domains = Vec::with_capacity(raw_domains.len());
    for raw_domain in raw_domains {
        let domain = parse_bypass_domain(raw_domain)?;
        if !normalized_domains.contains(&domain) {
            normalized_domains.push(domain);
        }
    }
    if normalized_domains.len() > MAX_BYPASS_DOMAINS {
        return Err(SettingsError(ERR_BYPASS_LIMIT));
    }
    Ok(normalized_domains)
}

fn encode_domain_label(label: &str) -> Result<String, SettingsError> {
    if label.is_ascii() {
        return Ok(label.to_owned());
    }
    if label.starts_with("xn--") {
        return Err(SettingsError(ERR_BYPASS_DOMAIN));
    }
    const PUNYCODE_BASE: u32 = 36;
    const PUNYCODE_TMIN: u32 = 1;
    const PUNYCODE_TMAX: u32 = 26;
    const PUNYCODE_INITIAL_BIAS: u32 = 72;
    const PUNYCODE_INITIAL_N: u32 = 128;

    let mut code_points = Vec::new();
    let mut encoded = String::new();
    for ch in label.chars() {
        if ch.is_ascii() {
            if !(ch.is_ascii_alphanumeric() || ch == '-') {
                return Err(SettingsError(ERR_BYPASS_DOMAIN));
            }
            encoded.push(ch);
        } else if ch.is_control() || ch.is_whitespace() {
            return Err(SettingsError(ERR_BYPASS_DOMAIN));
        }
        code_points.push(ch as u32);
    }
    let basic_count = encoded.len() as u32;
    let mut handled_count = basic_count;
    if basic_count > 0 {
        encoded.push('-');
    }
    let mut current_n = PUNYCODE_INITIAL_N;
    let mut delta = 0u32;
    let mut bias = PUNYCODE_INITIAL_BIAS;
    while (handled_count as usize) < code_points.len() {
        let next_min = code_points
            .iter()
            .copied()
            .filter(|&cp| cp >= current_n)
            .min()
            .ok_or(SettingsError(ERR_BYPASS_DOMAIN))?;
        let step = (next_min - current_n)
            .checked_mul(handled_count + 1)
            .ok_or(SettingsError(ERR_BYPASS_DOMAIN))?;
        delta = delta
            .checked_add(step)
            .ok_or(SettingsError(ERR_BYPASS_DOMAIN))?;
        current_n = next_min;
        for &cp in &code_points {
            if cp < current_n {
                delta = delta
                    .checked_add(1)
                    .ok_or(SettingsError(ERR_BYPASS_DOMAIN))?;
            } else if cp == current_n {
                let mut quotient = delta;
                let mut k = PUNYCODE_BASE;
                loop {
                    let threshold = if k <= bias {
                        PUNYCODE_TMIN
                    } else if k >= bias + PUNYCODE_TMAX {
                        PUNYCODE_TMAX
                    } else {
                        k - bias
                    };
                    if quotient < threshold {
                        break;
                    }
                    let digit = threshold + ((quotient - threshold) % (PUNYCODE_BASE - threshold));
                    encoded.push(encode_punycode_digit(digit)?);
                    quotient = (quotient - threshold) / (PUNYCODE_BASE - threshold);
                    k += PUNYCODE_BASE;
                }
                encoded.push(encode_punycode_digit(quotient)?);
                bias = adapt_punycode_bias(delta, handled_count + 1, handled_count == basic_count);
                delta = 0;
                handled_count += 1;
            }
        }
        delta = delta
            .checked_add(1)
            .ok_or(SettingsError(ERR_BYPASS_DOMAIN))?;
        current_n = current_n
            .checked_add(1)
            .ok_or(SettingsError(ERR_BYPASS_DOMAIN))?;
    }
    Ok(format!("xn--{encoded}"))
}

fn adapt_punycode_bias(delta: u32, point_count: u32, is_first_time: bool) -> u32 {
    const PUNYCODE_BASE: u32 = 36;
    const PUNYCODE_TMIN: u32 = 1;
    const PUNYCODE_TMAX: u32 = 26;
    const PUNYCODE_SKEW: u32 = 38;
    const PUNYCODE_DAMP: u32 = 700;

    let mut scaled = if is_first_time {
        delta / PUNYCODE_DAMP
    } else {
        delta / 2
    };
    scaled += scaled / point_count;
    let mut k = 0u32;
    while scaled > ((PUNYCODE_BASE - PUNYCODE_TMIN) * PUNYCODE_TMAX) / 2 {
        scaled /= PUNYCODE_BASE - PUNYCODE_TMIN;
        k += PUNYCODE_BASE;
    }
    k + (((PUNYCODE_BASE - PUNYCODE_TMIN + 1) * scaled) / (scaled + PUNYCODE_SKEW))
}

fn encode_punycode_digit(digit: u32) -> Result<char, SettingsError> {
    match digit {
        0..=25 => Ok((b'a' + digit as u8) as char),
        26..=35 => Ok((b'0' + (digit - 26) as u8) as char),
        _ => Err(SettingsError(ERR_BYPASS_DOMAIN)),
    }
}

pub fn default_happ_path() -> String {
    let base = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    format!(
        r"{}\FlyFrogLLC\Happ\core\xray.exe",
        base.trim_end_matches('\\')
    )
}

fn json(bytes: &[u8]) -> Result<Value, SettingsError> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    serde_json::from_slice(bytes).map_err(|_| SettingsError(ERR_UNREADABLE))
}

/// `[string]$saved.$key` after `Read-Settings`: only a missing field or `null` takes the default.
fn text(value: &Value, key: &str, default: &str) -> String {
    match value.get(key) {
        None | Some(Value::Null) => default.to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// `[int]::TryParse` followed by a range check.
fn int_in(text: &str, range: std::ops::RangeInclusive<i32>) -> Option<i32> {
    text.trim()
        .parse::<i32>()
        .ok()
        .filter(|n| range.contains(n))
}

fn port(text: &str) -> Result<u16, SettingsError> {
    int_in(text, 1..=65535)
        .map(|n| n as u16)
        .ok_or(SettingsError(ERR_PORT))
}

fn interval(text: &str) -> Result<u32, SettingsError> {
    int_in(text, 5..=120)
        .map(|n| n as u32)
        .ok_or(SettingsError(ERR_INTERVAL))
}

/// Stricter than `[IO.Path]::IsPathRooted`: `C:xray.exe` and `\xray.exe` are not full paths.
fn is_full_xray_path(path: &str) -> bool {
    std::path::Path::new(path).is_absolute()
        && path
            .rsplit(['\\', '/'])
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case("xray.exe"))
}

fn is_sid(sid: &str) -> bool {
    sid.strip_prefix("S-").is_some_and(|rest| {
        rest.split('-').count() >= 2
            && rest
                .split('-')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::fixture;
    use serde_json::json;

    fn valid() -> Value {
        json!({"proxyHost": "192.0.2.1"})
    }

    fn check(patch: Value) -> Result<Option<Settings>, SettingsError> {
        let mut value = valid();
        for (key, field) in patch.as_object().unwrap() {
            value[key] = field.clone();
        }
        parse(&value)
    }

    fn err(patch: Value) -> &'static str {
        check(patch).unwrap_err().0
    }

    // ps: rejects names and invalid ports before modifying network policy
    #[test]
    fn rejects_names_and_invalid_ports() {
        assert_eq!(err(json!({"proxyHost": "proxy.example.com"})), ERR_HOST);
        assert_eq!(err(json!({"proxyPort": 65536})), ERR_PORT);
    }

    // ps: accepts both supported transport types
    #[test]
    fn accepts_both_transport_types() {
        let http = check(json!({})).unwrap().unwrap();
        assert_eq!(http.proxy_type, ProxyType::Http);
        let socks = check(json!({"proxyType": "socks"})).unwrap().unwrap();
        assert_eq!(socks.proxy_type, ProxyType::Socks);
        // PowerShell -notin ignores case.
        assert!(check(json!({"proxyType": "SOCKS"})).is_ok());
        assert_eq!(err(json!({"proxyType": "socks5"})), ERR_TYPE);
    }

    #[test]
    fn port_boundaries() {
        for key in ["proxyPort", "happPort"] {
            for (port, ok) in [(0, false), (1, true), (65535, true), (65536, false)] {
                assert_eq!(check(json!({key: port})).is_ok(), ok, "{key}={port}");
                // The dialog saves numbers as text.
                assert_eq!(
                    check(json!({key: port.to_string()})).is_ok(),
                    ok,
                    "{key}=\"{port}\""
                );
            }
            assert_eq!(err(json!({key: "abc"})), ERR_PORT);
            assert_eq!(err(json!({key: ""})), ERR_PORT);
        }
    }

    #[test]
    fn interval_boundaries() {
        for key in ["healthInterval", "maxRetryDelay"] {
            for (seconds, ok) in [(4, false), (5, true), (120, true), (121, false)] {
                assert_eq!(check(json!({key: seconds})).is_ok(), ok, "{key}={seconds}");
            }
            assert_eq!(err(json!({key: 4})), ERR_INTERVAL);
        }
    }

    #[test]
    fn host_boundaries() {
        for host in [
            "0.1.2.3",
            "127.0.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "2001:db8::1",
            "10.1",
            " 192.0.2.1",
        ] {
            assert_eq!(err(json!({"proxyHost": host})), ERR_HOST, "{host}");
        }
        for host in ["1.0.0.1", "126.255.255.255", "128.0.0.1", "223.255.255.255"] {
            assert!(check(json!({"proxyHost": host})).is_ok(), "{host}");
        }
    }

    #[test]
    fn expected_exit_ip() {
        assert_eq!(
            check(json!({"expectedExitIp": ""}))
                .unwrap()
                .unwrap()
                .expected_exit_ip,
            None
        );
        let ip = check(json!({"expectedExitIp": "198.51.100.7"}))
            .unwrap()
            .unwrap();
        assert_eq!(ip.expected_exit_ip, Some(Ipv4Addr::new(198, 51, 100, 7)));
        assert_eq!(err(json!({"expectedExitIp": "2001:db8::1"})), ERR_EXIT_IP);
        assert_eq!(
            err(json!({"expectedExitIp": "exit.example.com"})),
            ERR_EXIT_IP
        );
    }

    #[test]
    fn lan_host() {
        let lan = |v: &str| check(json!({"lanHost": v})).map(|s| s.unwrap().lan_host);
        assert_eq!(lan(""), Ok(None));
        assert_eq!(
            lan("192.168.1.10"),
            Ok(Some(Ipv4Addr::new(192, 168, 1, 10)))
        );
        assert!(lan("10.0.0.5").is_ok() && lan("172.16.1.1").is_ok() && lan("169.254.1.1").is_ok());
        for bad in ["8.8.8.8", "192.0.2.1", "printer.local", "192.168.1", "::1"] {
            assert_eq!(lan(bad), Err(SettingsError(ERR_LAN_HOST)), "{bad}");
        }
    }

    #[test]
    fn happ_path() {
        assert!(check(json!({"happPath": r"D:\Apps\Happ\core\XRAY.EXE"})).is_ok());
        for path in [
            r"core\xray.exe",
            "xray.exe",
            r"C:xray.exe",
            r"\core\xray.exe",
            r"C:\Happ\core\v2ray.exe",
            r"C:\Happ\xray.exe\",
            "",
        ] {
            assert_eq!(err(json!({"happPath": path})), ERR_HAPP_PATH, "{path}");
        }
    }

    #[test]
    fn checks_run_in_assert_settings_order() {
        assert_eq!(
            err(json!({"proxyHost": "localhost", "proxyPort": 0})),
            ERR_HOST
        );
        assert_eq!(err(json!({"proxyType": "ftp", "proxyPort": 0})), ERR_TYPE);
        assert_eq!(err(json!({"happPort": 0, "healthInterval": 1})), ERR_PORT);
        assert_eq!(
            err(json!({"healthInterval": 1, "happPath": ""})),
            ERR_INTERVAL
        );
    }

    #[test]
    fn empty_host_is_not_configured_and_skips_checks() {
        assert_eq!(parse(&json!({"proxyHost": "", "proxyPort": 0})), Ok(None));
        assert_eq!(parse(&json!({})), Ok(None));
        assert_eq!(parse(&json!([1])), Err(SettingsError(ERR_UNREADABLE)));
    }

    #[test]
    fn null_takes_the_default() {
        let s = check(json!({"proxyPort": null, "happPath": null}))
            .unwrap()
            .unwrap();
        assert_eq!(s.proxy_port, 8080);
        assert_eq!(s.happ_path, default_happ_path());
    }

    #[test]
    fn reads_powershell_51_file_with_bom() {
        let legacy = read_legacy(&fixture("settings-ps51.json")).unwrap();
        assert_eq!(legacy.password_blob, "");
        let s = legacy.settings.unwrap();
        assert_eq!(
            s,
            Settings {
                proxy_host: Ipv4Addr::new(192, 0, 2, 10),
                proxy_port: 8080,
                proxy_type: ProxyType::Http,
                proxy_user: String::new(),
                expected_exit_ip: None,
                health_interval: 15,
                max_retry_delay: 30,
                happ_path: r"C:\Program Files\FlyFrogLLC\Happ\core\xray.exe".into(),
                happ_port: 10808,
                lan_host: None,
            }
        );
    }

    #[test]
    fn partial_file_takes_defaults() {
        let s = read_legacy(&fixture("settings-partial.json"))
            .unwrap()
            .settings
            .unwrap();
        assert_eq!(
            (
                s.proxy_port,
                s.happ_port,
                s.health_interval,
                s.max_retry_delay
            ),
            (3128, 10808, 15, 30)
        );
        assert_eq!(s.happ_path, default_happ_path());
    }

    #[test]
    fn unreadable_file() {
        assert_eq!(
            read_legacy(b"{\"proxyHost\":"),
            Err(SettingsError(ERR_UNREADABLE))
        );
    }

    #[test]
    fn machine_round_trip_has_no_password() {
        let mut legacy = valid();
        legacy["proxyPassword"] = "01000000d08c9ddf".into();
        let machine = Machine {
            profiles: ProfileBook::default(),
            settings_version: 3,
            owner_sid: "S-1-5-21-1000000000-2000000000-3000000000-1001".into(),
            password_migration_pending: false,
            bypass_domains: vec!["portal.example.org".into()],
            settings: parse(&legacy).unwrap(),
        };
        let bytes = write_machine(&machine);
        assert!(!String::from_utf8_lossy(&bytes).contains("assword"));
        assert_eq!(read_machine(&bytes).unwrap(), machine);

        let cleared_bypass = Machine {
            bypass_domains: Vec::new(),
            ..machine.clone()
        };
        assert_eq!(
            read_machine(&write_machine(&cleared_bypass)).unwrap(),
            cleared_bypass
        );

        let pending = Machine {
            password_migration_pending: true,
            ..machine.clone()
        };
        assert_eq!(read_machine(&write_machine(&pending)).unwrap(), pending);

        let unconfigured = Machine {
            settings: None,
            ..machine
        };
        assert_eq!(
            read_machine(&write_machine(&unconfigured)).unwrap(),
            unconfigured
        );
    }

    #[test]
    fn bypass_domain_parser_extracts_hosts_from_urls_wildcards_and_idn() {
        for (raw, expected) in [
            ("https://portal.example.org/", "portal.example.org"),
            (
                "https://PORTAL.EXAMPLE.ORG:443/dashboard?tab=1#top",
                "portal.example.org",
            ),
            (
                "http://user:pass@portal.example.org/login",
                "portal.example.org",
            ),
            ("  portal.example.org.  ", "portal.example.org"),
            ("*.example.org", "example.org"),
            ("//portal.example.org/api", "portal.example.org"),
            ("https://пример.рф/path", "xn--e1afmkfd.xn--p1ai"),
            ("https://münchen.de", "xn--mnchen-3ya.de"),
        ] {
            assert_eq!(parse_bypass_domain(raw), Ok(expected.to_owned()), "{raw}");
        }
    }

    #[test]
    fn bypass_domain_parser_rejects_invalid_inputs_and_ips() {
        for invalid in [
            "",
            "   ",
            "localhost",
            "https://192.168.1.1/",
            "203.0.113.42",
            "https://[::1]/",
            "https://portal.example.org:0/",
            "https://portal.example.org:99999/",
            "https://portal.example.org:abc/",
            "-bad.example.com",
            "bad-.example.com",
            "two..dots.ru",
            "site.123",
        ] {
            assert_eq!(
                parse_bypass_domain(invalid),
                Err(SettingsError(ERR_BYPASS_DOMAIN)),
                "{invalid}"
            );
        }
    }

    #[test]
    fn bypass_domain_entries_splits_and_deduplicates_preserving_order() {
        let parsed = parse_bypass_domain_entries(
            "https://portal.example.org/, https://example.net/login\nPORTAL.EXAMPLE.ORG; example.com",
        )
        .unwrap();
        assert_eq!(
            parsed,
            vec!["portal.example.org", "example.net", "example.com"]
        );
        assert_eq!(
            parse_bypass_domain_entries("example.org localhost, 203.0.113.42; localhost"),
            Err("Не распознано: localhost, 203.0.113.42".into())
        );
        assert_eq!(
            parse_bypass_domain_entries(" ,; "),
            Err(ERR_BYPASS_DOMAIN.into())
        );
        let over_limit: Vec<String> = (0..=MAX_BYPASS_DOMAINS)
            .map(|idx| format!("site{idx}.example.ru"))
            .collect();
        assert_eq!(
            normalize_bypass_domains(&over_limit),
            Err(SettingsError(ERR_BYPASS_LIMIT))
        );
    }

    #[test]
    fn a_bad_entry_does_not_hide_the_good_ones() {
        let entries =
            split_bypass_domain_entries("Сайты: example.org, 10.0.0.1\nexample.net example.org");
        assert_eq!(entries.domains, ["example.org", "example.net"]);
        assert_eq!(entries.rejected, ["Сайты:", "10.0.0.1"]);
        let many: Vec<String> = ["a", "b", "c", "d"].map(str::to_owned).into();
        assert_eq!(
            describe_rejected_entries(&many),
            "Не распознано: a, b и ещё 2"
        );
        let long = describe_rejected_entries(&["я".repeat(300)]);
        assert_eq!(long, format!("Не распознано: {}…", "я".repeat(27)));
    }

    #[test]
    fn a_parent_domain_covers_only_its_subdomains() {
        let listed = ["example.org".to_owned(), "a.example.net".to_owned()];
        let covering = |candidate| covering_bypass_domain(&listed, candidate);
        assert_eq!(covering("portal.example.org"), Some("example.org"));
        assert_eq!(covering("x.y.a.example.net"), Some("a.example.net"));
        assert_eq!(covering("example.org"), None);
        assert_eq!(covering("myexample.org"), None);
        assert_eq!(covering("example.net"), None);
    }

    #[test]
    fn read_machine_has_no_implicit_bypass_domains() {
        let legacy_machine_bytes =
            br#"{"settingsVersion":2,"ownerSid":"S-1-5-18","proxyHost":"192.0.2.1"}"#;
        assert!(
            read_machine(legacy_machine_bytes)
                .unwrap()
                .bypass_domains
                .is_empty()
        );

        let empty_machine_bytes =
            br#"{"settingsVersion":2,"ownerSid":"S-1-5-18","bypassDomains":[],"proxyHost":"192.0.2.1"}"#;
        let explicit_empty = read_machine(empty_machine_bytes).unwrap();
        assert!(explicit_empty.bypass_domains.is_empty());

        let invalid_type_bytes =
            br#"{"settingsVersion":2,"ownerSid":"S-1-5-18","bypassDomains":"portal.example.org"}"#;
        assert_eq!(
            read_machine(invalid_type_bytes),
            Err(SettingsError(ERR_UNREADABLE))
        );
    }

    #[test]
    fn machine_owner_sid_cannot_inject_sddl() {
        for sid in [
            "S-1-5-21-1)(A;;GA;;;WD",
            "S-1",
            "S-1-",
            "S-1-x",
            "",
            "s-1-5-18",
        ] {
            let bytes =
                serde_json::to_vec(&json!({"settingsVersion": 1, "ownerSid": sid})).unwrap();
            assert_eq!(
                read_machine(&bytes),
                Err(SettingsError(ERR_UNREADABLE)),
                "{sid}"
            );
        }
        let bytes =
            serde_json::to_vec(&json!({"settingsVersion": 1, "ownerSid": "S-1-5-18"})).unwrap();
        assert!(read_machine(&bytes).is_ok());
    }
}
