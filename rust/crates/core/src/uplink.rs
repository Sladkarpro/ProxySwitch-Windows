//! Choice of the physical uplink, as in `Get-Uplink` (`ProxySwitch.ps1:206-234`).
//! `svc::netwatch` collects the rows through IP Helper; here they are plain data.

use std::fmt;
use std::net::Ipv4Addr;

/// A physical adapter (`HardwareInterface` and `ConnectorPresent`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adapter {
    pub luid: u64,
    pub index: u32,
    pub name: String,
    pub up: bool,
    /// IPv4 `InterfaceMetric`; 0 when the IP interface row is missing, as `[int]$null` in PowerShell.
    pub interface_metric: u32,
}

/// An IPv4 `0.0.0.0/0` route of the active store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub luid: u64,
    pub metric: u32,
    pub next_hop: Ipv4Addr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub luid: u64,
    pub ip: Ipv4Addr,
    /// `DadState == IpDadStatePreferred`.
    pub preferred: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uplink {
    pub luid: u64,
    pub index: u32,
    pub name: String,
    pub metric: u64,
    /// LUID, gateway and sorted addresses. The NLA network name is not part of it, so a rename
    /// during identification does not restart the tunnel.
    pub signature: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UplinkError {
    NoAdapter,
    NoDefaultRoute,
}

impl fmt::Display for UplinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoAdapter => {
                "Нет активного физического сетевого адаптера. Ожидаю подключения Wi-Fi или Ethernet."
            }
            Self::NoDefaultRoute => "У активных физических адаптеров нет маршрута IPv4 по умолчанию.",
        })
    }
}

impl std::error::Error for UplinkError {}

pub fn select(
    adapters: &[Adapter],
    routes: &[Route],
    addresses: &[Address],
) -> Result<Uplink, UplinkError> {
    select_for_retry(adapters, routes, addresses, &[])
}

/// Prefer a usable path that has not already failed a protected probe. If all failed,
/// retry the least recently failed one. A new gateway or address makes it a new path.
pub fn select_for_retry(
    adapters: &[Adapter],
    routes: &[Route],
    addresses: &[Address],
    failed: &[String],
) -> Result<Uplink, UplinkError> {
    if !adapters.iter().any(|a| a.up) {
        return Err(UplinkError::NoAdapter);
    }
    adapters
        .iter()
        .filter(|a| a.up)
        .filter_map(|adapter| {
            let route = routes
                .iter()
                .filter(|r| r.luid == adapter.luid)
                .min_by_key(|r| (r.metric, r.next_hop))?;
            let mut ips: Vec<Ipv4Addr> = addresses
                .iter()
                .filter(|a| {
                    a.luid == adapter.luid
                        && a.preferred
                        && !a.ip.is_link_local()
                        && !a.ip.is_loopback()
                        && !a.ip.is_unspecified()
                })
                .map(|a| a.ip)
                .collect();
            if ips.is_empty() {
                return None;
            }
            ips.sort_unstable();
            ips.dedup();
            let ips: Vec<_> = ips.iter().map(Ipv4Addr::to_string).collect();
            Some(Uplink {
                luid: adapter.luid,
                index: adapter.index,
                name: adapter.name.clone(),
                metric: u64::from(route.metric) + u64::from(adapter.interface_metric),
                signature: format!("{}|{}|{}", adapter.luid, route.next_hop, ips.join(",")),
            })
        })
        .min_by_key(|u| {
            let last_failure = failed.iter().position(|sig| sig == &u.signature);
            (last_failure, u.metric, u.index)
        })
        .ok_or(UplinkError::NoDefaultRoute)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GW: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 254);

    fn adapter(name: &str, index: u32, up: bool, interface_metric: u32) -> Adapter {
        Adapter {
            luid: 1000 + u64::from(index),
            index,
            name: name.into(),
            up,
            interface_metric,
        }
    }

    fn route(index: u32, metric: u32) -> Route {
        Route {
            luid: 1000 + u64::from(index),
            metric,
            next_hop: GW,
        }
    }

    fn address(index: u32, ip: [u8; 4], preferred: bool) -> Address {
        Address {
            luid: 1000 + u64::from(index),
            ip: ip.into(),
            preferred,
        }
    }

    // ps: distinguishes a disconnected physical adapter from a missing route
    #[test]
    fn disconnected_adapter_is_not_a_missing_route() {
        let err = select(&[adapter("Wi-Fi", 9, false, 25)], &[route(9, 0)], &[]).unwrap_err();
        assert_eq!(err, UplinkError::NoAdapter);
        assert!(
            err.to_string()
                .starts_with("Нет активного физического сетевого адаптера")
        );
        assert_eq!(select(&[], &[], &[]), Err(UplinkError::NoAdapter));
    }

    // ps: reports a missing default route only when a physical adapter is up
    #[test]
    fn missing_default_route() {
        let err = select(&[adapter("Wi-Fi", 9, true, 25)], &[], &[]).unwrap_err();
        assert_eq!(err, UplinkError::NoDefaultRoute);
        assert!(err.to_string().contains("нет маршрута IPv4 по умолчанию"));
    }

    // ps: requires a physical default route and sorts by combined metric
    #[test]
    fn sorts_by_combined_metric() {
        let adapters = [
            adapter("No default", 3, true, 0),
            adapter("Expensive", 6, true, 45),
            adapter("Best", 9, true, 5),
        ];
        // Index 10 is not physical: its route with metric 0 must not win.
        let routes = [route(6, 1), route(9, 10), route(10, 0)];
        let ips = [
            address(6, [192, 0, 2, 6], true),
            address(9, [192, 0, 2, 9], true),
        ];
        let uplink = select(&adapters, &routes, &ips).unwrap();
        assert_eq!((uplink.name.as_str(), uplink.metric), ("Best", 15));
    }

    #[test]
    fn equal_metric_takes_the_lower_index() {
        let adapters = [
            adapter("Second", 12, true, 10),
            adapter("First", 4, true, 10),
        ];
        let ips = [
            address(12, [192, 0, 2, 12], true),
            address(4, [192, 0, 2, 4], true),
        ];
        let uplink = select(&adapters, &[route(12, 5), route(4, 5)], &ips).unwrap();
        assert_eq!(uplink.name, "First");
    }

    #[test]
    fn failover_uses_each_usable_adapter_and_a_new_gateway_gets_a_fresh_attempt() {
        let adapters = [
            adapter("Ethernet", 2, true, 5),
            adapter("Wi-Fi", 9, true, 25),
        ];
        let mut routes = [route(2, 1), route(9, 1)];
        let mut ips = [
            address(2, [192, 0, 2, 2], true),
            address(9, [198, 51, 100, 9], true),
        ];
        let preferred = select(&adapters, &routes, &ips).unwrap();
        assert_eq!(preferred.name, "Ethernet");
        let mut tried = vec![preferred.signature.clone()];
        let fallback = select_for_retry(&adapters, &routes, &ips, &tried).unwrap();
        assert_eq!(fallback.name, "Wi-Fi");
        tried.push(fallback.signature.clone());
        assert_eq!(
            select_for_retry(&adapters, &routes, &ips, &tried).unwrap(),
            preferred
        );
        routes[0].next_hop = Ipv4Addr::new(203, 0, 113, 1);
        assert_eq!(
            select_for_retry(&adapters, &routes, &ips, &tried)
                .unwrap()
                .name,
            "Ethernet"
        );
        ips[0].preferred = false;
        assert_eq!(select(&adapters, &routes, &ips).unwrap().name, "Wi-Fi");
        ips[1].ip = Ipv4Addr::new(169, 254, 1, 1);
        assert_eq!(
            select(&adapters, &routes, &ips),
            Err(UplinkError::NoDefaultRoute)
        );
    }

    // ps: keeps the same signature while Windows renames the network during identification
    #[test]
    fn signature_follows_addresses_not_network_name() {
        let adapters = [adapter("Wi-Fi", 9, true, 25)];
        let first = select(
            &adapters,
            &[route(9, 0)],
            &[address(9, [192, 0, 2, 10], true)],
        )
        .unwrap();
        let again = select(
            &adapters,
            &[route(9, 0)],
            &[address(9, [192, 0, 2, 10], true)],
        )
        .unwrap();
        assert_eq!(first.signature, again.signature);
        let moved = select(
            &adapters,
            &[route(9, 0)],
            &[address(9, [192, 0, 2, 11], true)],
        )
        .unwrap();
        assert_ne!(first.signature, moved.signature);
    }

    // ps: ignores tentative and APIPA addresses in the uplink signature
    #[test]
    fn ignores_tentative_apipa_and_loopback_addresses() {
        let addresses = [
            address(9, [192, 0, 2, 10], true),
            address(9, [169, 254, 155, 11], true),
            address(9, [192, 0, 2, 99], false),
            address(9, [127, 0, 0, 1], true),
            address(5, [198, 51, 100, 1], true),
        ];
        let uplink = select(&[adapter("Wi-Fi", 9, true, 25)], &[route(9, 0)], &addresses).unwrap();
        assert_eq!(uplink.signature, "1009|192.0.2.254|192.0.2.10");
    }

    #[test]
    fn addresses_are_sorted_numerically() {
        let addresses = [
            address(9, [192, 0, 2, 10], true),
            address(9, [192, 0, 2, 9], true),
        ];
        let uplink = select(&[adapter("Wi-Fi", 9, true, 0)], &[route(9, 0)], &addresses).unwrap();
        assert_eq!(uplink.signature, "1009|192.0.2.254|192.0.2.9,192.0.2.10");
    }
}
