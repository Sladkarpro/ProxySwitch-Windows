//! IP Helper network snapshots and debounced change notifications (task 3.3).

use proxyswitch_core::supervisor::DhcpAdapter;
use proxyswitch_core::uplink::{Adapter, Address, Route};
use std::ffi::c_void;
use std::io;
use std::net::Ipv4Addr;
use std::ptr::null_mut;
use std::time::Duration;
use tokio::sync::mpsc;
use windows::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_INVALID_NAME, ERROR_INVALID_PARAMETER,
    ERROR_NOT_FOUND, HANDLE, NO_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, ConvertInterfaceAliasToLuid, FreeMibTable, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetIfEntry2,
    GetIfTable2, GetIpForwardTable2, GetIpInterfaceEntry, GetUnicastIpAddressTable,
    IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DHCP_ENABLED, MIB_IF_ROW2, MIB_IF_TABLE2,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE, NotifyIpInterfaceChange,
    NotifyRouteChange2, NotifyUnicastIpAddressChange,
};
use windows::Win32::NetworkManagement::Ndis::{
    IfOperStatusNotPresent, IfOperStatusUp, NET_LUID_LH,
};
use windows::Win32::Networking::WinSock::{AF_INET, IpDadStatePreferred};
use windows::core::PCWSTR;

pub const DEBOUNCE_QUIET: Duration = Duration::from_millis(250);

#[derive(Clone, Debug, Default)]
pub struct NetworkSnapshot {
    pub adapters: Vec<Adapter>,
    pub routes: Vec<Route>,
    pub addresses: Vec<Address>,
    pub dhcp: Vec<DhcpAdapter>,
}

struct MibTable<T>(*mut T);

impl<T> Drop for MibTable<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was returned by an IP Helper table getter and is freed once.
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
}

pub fn snapshot_network() -> io::Result<NetworkSnapshot> {
    snapshot_network_with_dhcp(true)
}

pub fn snapshot_network_lazy_dhcp(
    failed_uplinks: &[String],
) -> io::Result<(
    Result<proxyswitch_core::uplink::Uplink, proxyswitch_core::uplink::UplinkError>,
    Vec<DhcpAdapter>,
)> {
    let mut snap = snapshot_network_with_dhcp(false)?;
    let uplink = proxyswitch_core::uplink::select_for_retry(
        &snap.adapters,
        &snap.routes,
        &snap.addresses,
        failed_uplinks,
    );
    if matches!(
        uplink,
        Err(proxyswitch_core::uplink::UplinkError::NoDefaultRoute)
    ) && !snap.dhcp.is_empty()
    {
        let dhcp_by_luid = read_dhcp_flags_by_luid()?;
        for entry in &mut snap.dhcp {
            entry.dhcp_enabled = dhcp_by_luid
                .iter()
                .find_map(|&(adapter_luid, dhcp_enabled)| {
                    (adapter_luid == entry.luid).then_some(dhcp_enabled)
                })
                .unwrap_or(false);
        }
        return Ok((uplink, snap.dhcp));
    }
    Ok((uplink, Vec::new()))
}

fn snapshot_network_with_dhcp(include_dhcp: bool) -> io::Result<NetworkSnapshot> {
    let mut if_table = MibTable::<MIB_IF_TABLE2>(null_mut());
    let err = unsafe { GetIfTable2(&mut if_table.0) };
    if err.0 != 0 {
        return Err(io::Error::from_raw_os_error(err.0 as i32));
    }
    let if_rows = unsafe {
        let table = &*if_table.0;
        std::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize)
    };

    let physical_rows: Vec<&MIB_IF_ROW2> = if_rows.iter().filter(|row| is_physical(row)).collect();
    let dhcp_by_luid = if !include_dhcp || physical_rows.is_empty() {
        Vec::new()
    } else {
        read_dhcp_flags_by_luid()?
    };

    let mut adapters = Vec::with_capacity(physical_rows.len());
    let mut dhcp = Vec::with_capacity(physical_rows.len());
    for row in physical_rows {
        let luid = unsafe { row.InterfaceLuid.Value };
        let name = utf16_z(&row.Alias);
        let up = row.OperStatus == IfOperStatusUp;
        let interface_metric = ipv4_interface_metric(row.InterfaceLuid);
        let is_dhcp_enabled = if include_dhcp {
            dhcp_by_luid
                .iter()
                .find_map(|&(adapter_luid, dhcp_enabled)| {
                    (adapter_luid == luid).then_some(dhcp_enabled)
                })
                .unwrap_or(false)
        } else {
            false
        };
        adapters.push(Adapter {
            luid,
            index: row.InterfaceIndex,
            name: name.clone(),
            up,
            interface_metric,
        });
        dhcp.push(DhcpAdapter {
            luid,
            index: row.InterfaceIndex,
            name,
            up,
            wifi_or_ethernet: matches!(row.Type, 6 | 71),
            dhcp_enabled: is_dhcp_enabled,
        });
    }

    let routes = default_v4_routes()?;
    let addresses = v4_addresses()?;

    Ok(NetworkSnapshot {
        adapters,
        routes,
        addresses,
        dhcp,
    })
}

pub fn adapter_state(alias: &str) -> io::Result<Option<bool>> {
    let wide_alias: Vec<u16> = alias.encode_utf16().chain([0]).collect();
    let mut interface_luid = NET_LUID_LH::default();
    let alias_error =
        unsafe { ConvertInterfaceAliasToLuid(PCWSTR(wide_alias.as_ptr()), &mut interface_luid) };
    if alias_error.0 != 0 {
        if matches!(
            alias_error,
            ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND | ERROR_INVALID_NAME | ERROR_INVALID_PARAMETER
        ) {
            return Ok(None);
        }
        return Err(io::Error::from_raw_os_error(alias_error.0 as i32));
    }
    let mut interface_row = MIB_IF_ROW2 {
        InterfaceLuid: interface_luid,
        ..Default::default()
    };
    let entry_error = unsafe { GetIfEntry2(&mut interface_row) };
    if entry_error.0 != 0 {
        if matches!(entry_error, ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND) {
            return Ok(None);
        }
        return Err(io::Error::from_raw_os_error(entry_error.0 as i32));
    }
    if interface_row.OperStatus == IfOperStatusNotPresent {
        return Ok(None);
    }
    Ok(Some(interface_row.OperStatus == IfOperStatusUp))
}

fn is_physical(row: &MIB_IF_ROW2) -> bool {
    // Bit 0: HardwareInterface, Bit 2: ConnectorPresent.
    let flags = row.InterfaceAndOperStatusFlags._bitfield;
    (flags & 0x01) != 0 && (flags & 0x04) != 0
}

fn ipv4_interface_metric(luid: windows::Win32::NetworkManagement::Ndis::NET_LUID_LH) -> u32 {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: AF_INET,
        InterfaceLuid: luid,
        ..Default::default()
    };
    // SAFETY: `Family` and `InterfaceLuid` are set; `GetIpInterfaceEntry` fills `row`.
    let err = unsafe { GetIpInterfaceEntry(&mut row) };
    if err.0 == 0 { row.Metric } else { 0 }
}

fn read_dhcp_flags_by_luid() -> io::Result<Vec<(u64, bool)>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 16 * 1024u32;
    let mut buf = vec![0u8; size as usize];
    loop {
        let ptr = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let err =
            unsafe { GetAdaptersAddresses(AF_INET.0 as u32, flags, None, Some(ptr), &mut size) };
        if err == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(size as usize, 0);
            continue;
        }
        if err != NO_ERROR.0 {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        break;
    }
    let mut entries = Vec::new();
    let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !cur.is_null() {
        let adapter_item = unsafe { &*cur };
        let luid = unsafe { adapter_item.Luid.Value };
        let is_dhcp_enabled =
            unsafe { adapter_item.Anonymous2.Flags } & IP_ADAPTER_DHCP_ENABLED != 0;
        entries.push((luid, is_dhcp_enabled));
        cur = adapter_item.Next;
    }
    Ok(entries)
}

fn default_v4_routes() -> io::Result<Vec<Route>> {
    let mut table = MibTable::<MIB_IPFORWARD_TABLE2>(null_mut());
    // SAFETY: `table` receives a `MIB_IPFORWARD_TABLE2` freed by `MibTable::drop`.
    let err = unsafe { GetIpForwardTable2(AF_INET, &mut table.0) };
    if err.0 != 0 {
        return Err(io::Error::from_raw_os_error(err.0 as i32));
    }
    // SAFETY: `NumEntries` elements are valid in `Table`.
    let rows = unsafe {
        let t = &*table.0;
        std::slice::from_raw_parts(t.Table.as_ptr(), t.NumEntries as usize)
    };
    let mut out = Vec::new();
    for row in rows {
        // SAFETY: `AF_INET` table rows use the `Ipv4` union variant.
        unsafe {
            if row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            if row.DestinationPrefix.Prefix.si_family != AF_INET {
                continue;
            }
            let dest = Ipv4Addr::from(
                row.DestinationPrefix
                    .Prefix
                    .Ipv4
                    .sin_addr
                    .S_un
                    .S_addr
                    .to_ne_bytes(),
            );
            if !dest.is_unspecified() {
                continue;
            }
            let next_hop = Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            out.push(Route {
                luid: row.InterfaceLuid.Value,
                metric: row.Metric,
                next_hop,
            });
        }
    }
    Ok(out)
}

fn v4_addresses() -> io::Result<Vec<Address>> {
    let mut table = MibTable::<MIB_UNICASTIPADDRESS_TABLE>(null_mut());
    // SAFETY: `table` receives a `MIB_UNICASTIPADDRESS_TABLE` freed by `MibTable::drop`.
    let err = unsafe { GetUnicastIpAddressTable(AF_INET, &mut table.0) };
    if err.0 != 0 {
        return Err(io::Error::from_raw_os_error(err.0 as i32));
    }
    // SAFETY: `NumEntries` elements are valid in `Table`.
    let rows = unsafe {
        let t = &*table.0;
        std::slice::from_raw_parts(t.Table.as_ptr(), t.NumEntries as usize)
    };
    let mut out = Vec::new();
    for row in rows {
        // SAFETY: `AF_INET` table rows use the `Ipv4` union variant.
        unsafe {
            if row.Address.si_family != AF_INET {
                continue;
            }
            let ip = Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            out.push(Address {
                luid: row.InterfaceLuid.Value,
                ip,
                preferred: row.DadState == IpDadStatePreferred,
            });
        }
    }
    Ok(out)
}

fn utf16_z(slice: &[u16]) -> String {
    let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..len])
}

struct NotifyContext {
    tx: mpsc::Sender<()>,
}

/// Registers `NotifyRouteChange2`, `NotifyIpInterfaceChange` and `NotifyUnicastIpAddressChange`
/// and cancels them in `Drop` before freeing the shared callback context.
pub struct NetWatcher {
    handles: Vec<HANDLE>,
    _ctx: Box<NotifyContext>,
}

// SAFETY: `handles` are IP Helper notification handles cancelled synchronously in `Drop`.
unsafe impl Send for NetWatcher {}

impl NetWatcher {
    pub fn start(tx: mpsc::Sender<()>) -> io::Result<Self> {
        let ctx = Box::new(NotifyContext { tx });
        let raw_ctx: *const c_void = (&raw const *ctx).cast();
        let mut handles = Vec::with_capacity(3);
        let mut watcher = Self {
            handles: Vec::new(),
            _ctx: ctx,
        };

        let mut h_route = HANDLE::default();
        // SAFETY: `raw_ctx` stays valid until `CancelMibChangeNotify2` finishes in `Drop`.
        let err = unsafe {
            NotifyRouteChange2(AF_INET, Some(on_route_change), raw_ctx, false, &mut h_route)
        };
        if err.0 != 0 {
            return Err(io::Error::from_raw_os_error(err.0 as i32));
        }
        handles.push(h_route);

        let mut h_iface = HANDLE::default();
        // SAFETY: as above.
        let err = unsafe {
            NotifyIpInterfaceChange(
                AF_INET,
                Some(on_iface_change),
                Some(raw_ctx),
                false,
                &mut h_iface,
            )
        };
        if err.0 != 0 {
            watcher.handles = handles;
            return Err(io::Error::from_raw_os_error(err.0 as i32));
        }
        handles.push(h_iface);

        let mut h_addr = HANDLE::default();
        // SAFETY: as above.
        let err = unsafe {
            NotifyUnicastIpAddressChange(
                AF_INET,
                Some(on_addr_change),
                Some(raw_ctx),
                false,
                &mut h_addr,
            )
        };
        if err.0 != 0 {
            watcher.handles = handles;
            return Err(io::Error::from_raw_os_error(err.0 as i32));
        }
        handles.push(h_addr);
        watcher.handles = handles;
        Ok(watcher)
    }
}

impl Drop for NetWatcher {
    fn drop(&mut self) {
        for handle in self.handles.drain(..) {
            if !handle.is_invalid() {
                // SAFETY: `CancelMibChangeNotify2` blocks until any running callback returns,
                // guaranteeing `_ctx` is not accessed after `drop` proceeds.
                unsafe {
                    let _ = CancelMibChangeNotify2(handle);
                }
            }
        }
    }
}

unsafe extern "system" fn on_route_change(
    callercontext: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _notificationtype: MIB_NOTIFICATION_TYPE,
) {
    notify(callercontext);
}

unsafe extern "system" fn on_iface_change(
    callercontext: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notificationtype: MIB_NOTIFICATION_TYPE,
) {
    notify(callercontext);
}

unsafe extern "system" fn on_addr_change(
    callercontext: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _notificationtype: MIB_NOTIFICATION_TYPE,
) {
    notify(callercontext);
}

fn notify(callercontext: *const c_void) {
    if callercontext.is_null() {
        return;
    }
    // SAFETY: `callercontext` points to `NetWatcher._ctx`, kept alive until `CancelMibChangeNotify2` returns.
    let ctx = unsafe { &*callercontext.cast::<NotifyContext>() };
    let _ = ctx.tx.try_send(());
}

/// Waits for a notification, then coalesces bursts until `DEBOUNCE_QUIET` (250 ms) elapses
/// without another event. Returns `false` when the channel closes.
/// Keep the quiet-period timer alive independently of the service's engine ticks and IPC requests.
pub fn notifications(mut raw: mpsc::Receiver<()>, quiet: Duration) -> mpsc::Receiver<()> {
    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(async move {
        while wait_debounced(&mut raw, quiet).await {
            if matches!(tx.try_send(()), Err(mpsc::error::TrySendError::Closed(_))) {
                break;
            }
        }
    });
    rx
}

async fn wait_debounced(rx: &mut mpsc::Receiver<()>, quiet: Duration) -> bool {
    if rx.recv().await.is_none() {
        return false;
    }
    loop {
        tokio::select! {
            item = rx.recv() => {
                if item.is_none() {
                    return true;
                }
            }
            _ = tokio::time::sleep(quiet) => return true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_reads_adapters_without_error() {
        let snap = snapshot_network().expect("IP Helper snapshot succeeds on host");
        assert!(snap.adapters.iter().all(|a| a.luid != 0));
        assert_eq!(snap.adapters.len(), snap.dhcp.len());
        assert_eq!(
            adapter_state("ProxySwitch-nonexistent-adapter-999").unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn debounce_coalesces_bursts() {
        let (tx, mut rx) = mpsc::channel(16);
        for _ in 0..5 {
            tx.send(()).await.unwrap();
        }
        assert!(wait_debounced(&mut rx, Duration::from_millis(30)).await);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn cancelling_a_receive_does_not_discard_the_network_change() {
        let (tx, rx) = mpsc::channel(1);
        let mut changes = notifications(rx, Duration::from_millis(40));
        tx.send(()).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(5), changes.recv())
                .await
                .is_err()
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), changes.recv())
                .await
                .unwrap(),
            Some(())
        );
        drop(tx);
        assert_eq!(changes.recv().await, None);
    }
}
