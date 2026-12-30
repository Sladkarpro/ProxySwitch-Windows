//! sing-box configuration, as built by `New-EngineConfig` (`ProxySwitch.ps1:326-363`).
//! The bytes go to `sing-box check -c stdin` and `run -c stdin` and are never written to disk.

use crate::secret::Secret;
use crate::settings::{ProxyType, Settings};
use serde_json::{Value, json};
use std::net::Ipv4Addr;

pub const TUN_NAME: &str = "ProxySwitch";
pub const STRIPE_DOMAINS: [&str; 3] = ["stripe.com", "stripe.network", "stripecdn.com"];
pub const FAKE_RANGE: &str = "198.18.0.0/15";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineMode {
    Normal,
    /// Only Stripe goes through the local Happ SOCKS5; its node bypasses the TUN.
    Payment {
        happ_node: Ipv4Addr,
    },
}

pub fn build(
    mode: EngineMode,
    settings: &Settings,
    bypass_domains: &[String],
    password: Option<&Secret>,
    uplink_name: &str,
    log_path: &str,
) -> Vec<u8> {
    let mut proxy = json!({
        "type": settings.proxy_type.as_str(),
        "tag": "proxy",
        "server": settings.proxy_host.to_string(),
        "server_port": settings.proxy_port,
        "connect_timeout": "10s",
    });
    let tsubasa = settings.proxy_type == ProxyType::Tsubasa;
    if !tsubasa {
        proxy["bind_interface"] = uplink_name.into();
    }
    if settings.proxy_type == ProxyType::Socks {
        proxy["version"] = "5".into();
    }
    if !settings.proxy_user.is_empty() {
        proxy["username"] = settings.proxy_user.as_str().into();
    }
    if let Some(password) = password {
        proxy["password"] = password.expose().into();
    }
    let mut tun = json!({
        "type": "tun",
        "tag": "tun",
        "interface_name": TUN_NAME,
        "address": ["172.28.244.1/30", "fdfe:dcba:9876::1/126"],
        "auto_route": true,
        "strict_route": true,
        "stack": "gvisor",
    });
    let mut outbounds = vec![proxy];
    let mut dns_servers = vec![json!({
        "type": "https",
        "tag": "dns",
        "server": "1.1.1.1",
        "server_port": 443,
        "path": "/dns-query",
        "tls": {"enabled": true, "server_name": "cloudflare-dns.com"},
        "detour": "proxy",
    })];
    let mut dns = json!({"final": "dns", "strategy": "ipv4_only"});
    // The proxy refuses LAN addresses (`client_connect_invalid_ip`) and each refusal costs an
    // upstream CONNECT under the provider's concurrency limit.
    let private = json!({"ip_is_private": true, "action": "reject"});
    let mut rules = json!([
        {"port": 53, "action": "hijack-dns"},
        {"network": "udp", "action": "reject"},
        {"ip_cidr": ["::/0"], "action": "reject"},
        private.clone(),
    ]);
    // The printer stays on the physical adapter; WFP permits it while the tunnel runs.
    let mut exclude: Vec<String> = settings
        .lan_host
        .map(|ip| format!("{ip}/32"))
        .into_iter()
        .collect();
    if tsubasa {
        exclude.push(format!("{}/32", settings.proxy_host));
    }
    let has_bypass = !bypass_domains.is_empty();
    let payment_node = match mode {
        EngineMode::Normal => None,
        EngineMode::Payment { happ_node } => Some(format!("{happ_node}/32")),
    };
    if let Some(ref node) = payment_node {
        exclude.push(node.clone());
        outbounds.push(json!({
            "type": "socks",
            "tag": "happ",
            "server": "127.0.0.1",
            "server_port": settings.happ_port,
            "version": "5",
            "connect_timeout": "5s",
        }));
    }
    if has_bypass {
        outbounds.push(json!({
            "type": "direct",
            "tag": "direct",
            "bind_interface": uplink_name,
            "connect_timeout": "10s",
            "domain_resolver": {
                "server": "dns",
                "strategy": "ipv4_only",
            },
        }));
    }
    if payment_node.is_some() || has_bypass {
        dns_servers.push(json!({"type": "fakeip", "tag": "fakeip", "inet4_range": FAKE_RANGE}));
        let mut fakeip_domains: Vec<String> = Vec::new();
        if payment_node.is_some() {
            for stripe_domain in STRIPE_DOMAINS {
                fakeip_domains.push(stripe_domain.to_owned());
            }
        }
        for bypass_domain in bypass_domains {
            if !fakeip_domains.contains(bypass_domain) {
                fakeip_domains.push(bypass_domain.clone());
            }
        }
        dns["rules"] = json!([
            {"domain_suffix": fakeip_domains, "query_type": ["AAAA", "HTTPS", "SVCB"], "action": "predefined", "rcode": "NOERROR"},
            {"domain_suffix": fakeip_domains, "query_type": ["A"], "action": "route", "server": "fakeip", "rewrite_ttl": 30},
        ]);
        let mut route_rules = vec![
            json!({"action": "sniff", "sniffer": ["tls", "http", "dns"]}),
            json!({"protocol": "dns", "action": "hijack-dns"}),
            json!({"port": 53, "action": "hijack-dns"}),
            json!({"network": "udp", "action": "reject"}),
            json!({"ip_cidr": ["::/0"], "action": "reject"}),
            private,
        ];
        if let Some(node) = payment_node {
            route_rules.push(json!({"ip_cidr": [node], "action": "reject"}));
        }
        if has_bypass {
            route_rules.push(
                json!({"domain_suffix": bypass_domains, "action": "route", "outbound": "direct"}),
            );
        }
        if matches!(mode, EngineMode::Payment { .. }) {
            route_rules.push(
                json!({"domain_suffix": STRIPE_DOMAINS, "action": "route", "outbound": "happ"}),
            );
        }
        route_rules.push(json!({"ip_cidr": [FAKE_RANGE], "action": "reject"}));
        rules = Value::Array(route_rules);
    }
    if !exclude.is_empty() {
        tun["route_exclude_address"] = json!(exclude);
    }
    dns["servers"] = Value::Array(dns_servers);
    let config = json!({
        "log": {"level": "warn", "timestamp": true, "output": log_path},
        "dns": dns,
        "inbounds": [tun],
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "proxy", "default_domain_resolver": "dns"},
    });
    serde_json::to_vec(&config).expect("a JSON value always serializes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::parse;
    use crate::test_util::{fixture, repo_root};
    use std::io::Write;
    use std::process::{Command, Stdio};

    const LOG: &str = r"C:\fixture\engine.log";
    const NODE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);

    fn settings(proxy_type: &str) -> Settings {
        let user = if proxy_type == "socks" {
            "fixture-user"
        } else {
            ""
        };
        parse(&json!({"proxyHost": "192.0.2.10", "proxyType": proxy_type, "proxyUser": user}))
            .unwrap()
            .unwrap()
    }

    fn mode(name: &str) -> EngineMode {
        match name {
            "normal" => EngineMode::Normal,
            _ => EngineMode::Payment { happ_node: NODE },
        }
    }

    fn value(bytes: &[u8]) -> Value {
        serde_json::from_slice(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)).unwrap()
    }

    #[test]
    fn tsubasa_uses_its_own_transport_and_keeps_dns_protected() {
        let secret = Secret::new("test-only-password".into());
        for mode in [EngineMode::Normal, EngineMode::Payment { happ_node: NODE }] {
            let config = value(&build(
                mode,
                &settings("tsubasa"),
                &[],
                Some(&secret),
                "Wi-Fi",
                LOG,
            ));
            assert_eq!(
                config["outbounds"][0],
                json!({
                    "type":"tsubasa", "tag":"proxy", "server":"192.0.2.10", "server_port":8080,
                    "password":"test-only-password", "connect_timeout":"10s"
                })
            );
            assert_eq!(
                config["inbounds"][0]["route_exclude_address"][0],
                "192.0.2.10/32"
            );
            assert_eq!(config["dns"]["servers"][0]["detour"], "proxy");
            assert_eq!(config["route"]["final"], "proxy");
            assert!(
                config["route"]["rules"]
                    .as_array()
                    .unwrap()
                    .contains(&json!({"network":"udp","action":"reject"}))
            );
        }
    }

    #[test]
    fn matches_powershell_golden_files() {
        for m in ["normal", "payment"] {
            for t in ["http", "socks"] {
                let built = build(mode(m), &settings(t), &[], None, "Wi-Fi", LOG);
                let golden = fixture(&format!("engine-{m}-{t}.json"));
                assert_eq!(value(&built), value(&golden), "engine-{m}-{t}");
            }
        }
    }

    #[test]
    fn password_appears_only_in_the_proxy_outbound() {
        let secret = Secret::new("fixture-secret-not-real".into());
        for m in ["normal", "payment"] {
            let mut config = value(&build(
                mode(m),
                &settings("socks"),
                &[],
                Some(&secret),
                "Wi-Fi",
                LOG,
            ));
            let proxy = &mut config["outbounds"][0];
            assert_eq!(proxy["tag"], "proxy");
            assert_eq!(proxy["password"], "fixture-secret-not-real");
            proxy.as_object_mut().unwrap().remove("password");
            assert!(
                !config.to_string().contains("fixture-secret-not-real"),
                "{m}"
            );
        }
    }

    #[test]
    fn lan_host_bypasses_the_tun_in_both_modes() {
        let mut s = settings("http");
        s.lan_host = Some(Ipv4Addr::new(192, 168, 1, 10));
        let normal = value(&build(EngineMode::Normal, &s, &[], None, "Wi-Fi", LOG));
        assert_eq!(
            normal["inbounds"][0]["route_exclude_address"],
            json!(["192.168.1.10/32"])
        );
        let payment = value(&build(mode("payment"), &s, &[], None, "Wi-Fi", LOG));
        assert_eq!(
            payment["inbounds"][0]["route_exclude_address"],
            json!(["192.168.1.10/32", "203.0.113.10/32"])
        );
    }

    #[test]
    fn bypass_domains_route_to_direct_outbound_in_both_modes() {
        let domains = vec!["portal.example.org".to_owned(), "example.com".to_owned()];
        let normal = value(&build(
            EngineMode::Normal,
            &settings("http"),
            &domains,
            None,
            "Wi-Fi",
            LOG,
        ));
        assert_eq!(normal["outbounds"].as_array().unwrap().len(), 2);
        assert_eq!(normal["outbounds"][1]["type"], "direct");
        assert_eq!(normal["outbounds"][1]["tag"], "direct");
        assert_eq!(normal["outbounds"][1]["bind_interface"], "Wi-Fi");
        assert_eq!(
            normal["outbounds"][1]["domain_resolver"],
            json!({"server": "dns", "strategy": "ipv4_only"})
        );
        assert_eq!(normal["dns"]["servers"].as_array().unwrap().len(), 2);
        assert_eq!(normal["dns"]["rules"][1]["domain_suffix"], json!(domains));
        assert!(
            normal["route"]["rules"].as_array().unwrap().contains(
                &json!({"domain_suffix": domains, "action": "route", "outbound": "direct"})
            )
        );
        assert_eq!(normal["route"]["final"], "proxy");

        let payment = value(&build(
            mode("payment"),
            &settings("socks"),
            &domains,
            None,
            "Wi-Fi",
            LOG,
        ));
        assert_eq!(payment["outbounds"].as_array().unwrap().len(), 3);
        assert_eq!(payment["outbounds"][1]["tag"], "happ");
        assert_eq!(payment["outbounds"][2]["tag"], "direct");
        assert_eq!(payment["dns"]["servers"].as_array().unwrap().len(), 2);
        let fakeip_list = payment["dns"]["rules"][1]["domain_suffix"]
            .as_array()
            .unwrap();
        assert!(fakeip_list.contains(&json!("stripe.com")));
        assert!(fakeip_list.contains(&json!("portal.example.org")));
        let route_rules = payment["route"]["rules"].as_array().unwrap();
        let direct_index = route_rules
            .iter()
            .position(|rule| rule.get("outbound") == Some(&json!("direct")))
            .unwrap();
        let happ_index = route_rules
            .iter()
            .position(|rule| rule.get("outbound") == Some(&json!("happ")))
            .unwrap();
        assert!(direct_index < happ_index);
    }

    fn sing_box_check(config: &[u8]) -> i32 {
        let exe = std::env::var_os("PROXYSWITCH_SING_BOX")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| repo_root().join(r"bin\sing-box-1.14.4-windows-amd64\sing-box.exe"));
        let mut child = Command::new(exe)
            .args(["check", "-c", "stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("sing-box.exe in bin");
        child.stdin.take().unwrap().write_all(config).unwrap();
        child.wait().unwrap().code().unwrap()
    }

    #[test]
    #[ignore = "хост: sing-box 1.14.4 в bin"]
    fn sing_box_accepts_both_modes_from_stdin() {
        let bypass = vec!["portal.example.org".to_owned()];
        let mut protocols = vec!["http", "socks"];
        if std::env::var_os("PROXYSWITCH_SING_BOX").is_some() {
            protocols.push("tsubasa");
        }
        for m in ["normal", "payment"] {
            for &t in &protocols {
                let secret = Secret::new("fixture-secret-not-real".into());
                assert_eq!(
                    sing_box_check(&build(
                        mode(m),
                        &settings(t),
                        &[],
                        Some(&secret),
                        "Wi-Fi",
                        LOG
                    )),
                    0,
                    "{m}-{t}"
                );
                assert_eq!(
                    sing_box_check(&build(
                        mode(m),
                        &settings(t),
                        &bypass,
                        Some(&secret),
                        "Wi-Fi",
                        LOG
                    )),
                    0,
                    "{m}-{t}-bypass"
                );
            }
        }
        let mut broken = value(&build(
            EngineMode::Normal,
            &settings("http"),
            &[],
            None,
            "Wi-Fi",
            LOG,
        ));
        broken["outbounds"][0]["type"] = "nope".into();
        assert_eq!(sing_box_check(broken.to_string().as_bytes()), 1);
    }
}
