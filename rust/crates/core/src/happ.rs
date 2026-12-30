//! The Happ node from `precheck.json`, as `Get-HappEndpoint` (`ProxySwitch.ps1:273-285`).

use crate::supervisor::HappNode;
use serde_json::Value;
use std::net::Ipv4Addr;

/// The PowerShell text with the file's new place: it is no longer in `private`.
pub const ERR_NODE: &str = "В precheck.json (N3) нет пригодного TCP/IPv4-узла Happ.";

/// Only `N3` is read: `node_ip`, `node_port`, `transport`. The node must differ from the main
/// proxy, which has its own permit.
pub fn endpoint(precheck: &[u8], main_proxy: Ipv4Addr) -> Result<HappNode, &'static str> {
    let bytes = precheck.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(precheck);
    let value: Value = serde_json::from_slice(bytes).map_err(|_| ERR_NODE)?;
    let n3 = value.get("N3").ok_or(ERR_NODE)?;
    let ip: Ipv4Addr = n3
        .get("node_ip")
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
        .ok_or(ERR_NODE)?;
    let port = match n3.get("node_port") {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    };
    let port = port.filter(|p| (1..=65535).contains(p)).ok_or(ERR_NODE)? as u16;
    // `-notmatch '^TCP'` ignores case.
    let tcp = n3
        .get("transport")
        .and_then(Value::as_str)
        .is_some_and(|t| t.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("tcp")));
    if !tcp || ip.is_loopback() || ip.is_unspecified() || ip.is_broadcast() || ip == main_proxy {
        return Err(ERR_NODE);
    }
    Ok(HappNode { ip, port })
}

/// Replaces the Happ node IP address in error messages so it does not leak (`Get-PublicError`,
/// `ProxySwitch.ps1:1186-1190`).
pub fn mask_node(message: &str, node: Option<Ipv4Addr>) -> String {
    match node {
        Some(ip) => message.replace(&ip.to_string(), "[узел Happ]"),
        None => message.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::fixture;

    const MAIN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

    fn n3(n3: Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({ "N3": n3 })).unwrap()
    }

    #[test]
    fn reads_the_fixtures() {
        assert_eq!(
            endpoint(&fixture("precheck-ok.json"), MAIN),
            Ok(HappNode {
                ip: Ipv4Addr::new(203, 0, 113, 10),
                port: 443
            })
        );
        assert_eq!(endpoint(&fixture("precheck-bad.json"), MAIN), Err(ERR_NODE));
    }

    #[test]
    fn rejects_what_get_happ_endpoint_rejects() {
        use serde_json::json;
        let good = json!({"node_ip": "203.0.113.10", "node_port": 443, "transport": "TCP"});
        assert!(endpoint(&n3(good.clone()), MAIN).is_ok());
        let mut cases = Vec::new();
        for (key, value) in [
            ("node_ip", json!("127.0.0.2")),
            ("node_ip", json!("0.0.0.0")),
            ("node_ip", json!("255.255.255.255")),
            ("node_ip", json!("192.0.2.10")),
            ("node_ip", json!("2001:db8::1")),
            ("node_ip", json!("node.example.com")),
            ("node_port", json!(0)),
            ("node_port", json!(65536)),
            ("node_port", json!("x")),
            ("transport", json!("UDP")),
            ("transport", json!("")),
        ] {
            let mut bad = good.clone();
            bad[key] = value;
            cases.push(n3(bad));
        }
        cases.push(b"{}".to_vec());
        cases.push(b"not json".to_vec());
        for bytes in cases {
            assert_eq!(
                endpoint(&bytes, MAIN),
                Err(ERR_NODE),
                "{}",
                String::from_utf8_lossy(&bytes)
            );
        }
    }

    #[test]
    fn accepts_text_port_and_lowercase_transport() {
        let bytes = n3(
            serde_json::json!({"node_ip": "203.0.113.10", "node_port": "8443", "transport": "tcp/tls"}),
        );
        assert_eq!(endpoint(&bytes, MAIN).unwrap().port, 8443);
    }

    #[test]
    fn masks_happ_node_ip_in_errors() {
        let ip = Ipv4Addr::new(203, 0, 113, 10);
        assert_eq!(
            mask_node("Сбой подключения к 203.0.113.10:443", Some(ip)),
            "Сбой подключения к [узел Happ]:443"
        );
        assert_eq!(mask_node("Обычная ошибка", None), "Обычная ошибка");
    }
}
