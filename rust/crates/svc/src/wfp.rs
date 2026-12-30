//! The kill switch on Windows Filtering Platform (task 2.1, plan reference "Политика WFP").
//!
//! - Blocks and loopback permits exist both at boot and after BFE starts. The persistent DHCP
//!   exception requires the Windows DHCP client. The base policy outlives the service.
//! - The permits of a running tunnel (TUN, transport, Happ) live in a dynamic session and vanish
//!   with its handle, while the base block stays.
//!
//! Inside the sublayer blocks weigh 0 and permits 15. As in WireGuard, only the permits of a
//! process (sing-box, Happ) clear the action right, so no Windows Firewall block can stop them;
//! TUN, loopback and DHCP traffic stays subject to the firewall's own rules.

pub mod ids;

use std::ffi::c_void;
use std::marker::PhantomData;
use std::net::Ipv4Addr;
use std::ptr::null_mut;
use std::sync::OnceLock;
use windows::Win32::Foundation::{
    FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND,
    FWP_E_SUBLAYER_NOT_FOUND, HANDLE, HLOCAL, LocalFree,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_DATA_TYPE,
    FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME, FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
    FWP_FILTER_ENUM_FULLY_CONTAINED, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_TYPE,
    FWP_SECURITY_DESCRIPTOR_TYPE, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_VALUE0,
    FWP_VALUE0_0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ALE_USER_ID,
    FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_PORT,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0, FWPM_FILTER_ENUM_TEMPLATE0,
    FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER_FLAG_DISABLED,
    FWPM_FILTER_FLAG_INDEXED, FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER_FLAGS, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_PROVIDER_FLAG_DISABLED,
    FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_PROVIDER0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0,
    FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER0, FWPM_TXN_READ_ONLY, FwpmEngineClose0,
    FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0, FwpmFilterDeleteByKey0,
    FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFilterGetByKey0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmProviderGetByKey0,
    FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FwpmSubLayerGetByKey0, FwpmTransactionAbort0,
    FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::PSECURITY_DESCRIPTOR;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{GUID, HRESULT, PCWSTR, PWSTR, Result};

/// `NT SERVICE\Dhcp`. A service SID is derived from the service name, so it is the same on
/// every machine (`sc.exe showsid Dhcp`).
pub const DHCP_SERVICE_SID: &str = "S-1-5-80-2940520708-3855866260-481812779-327648279-1710889582";
const PERMIT_WEIGHT: u8 = 15;
const BLOCK_WEIGHT: u8 = 0;
const SUBLAYER_WEIGHT: u16 = 0xFFFF;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
const ENUM_PAGE: u32 = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    V4,
    V6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifetime {
    Persistent,
    BootTime,
    /// Added in a regular WFP session. Survives this service process, expires when BFE stops.
    Static,
    Dynamic,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Condition {
    Loopback,
    Protocol(u8),
    LocalPort(u16),
    RemotePort(u16),
    RemoteV4(Ipv4Addr),
    LocalInterface(u64),
    /// `FwpmGetAppIdFromFileName0` of the program.
    AppId(Vec<u8>),
    /// A self-relative security descriptor that grants the matching user `CC`.
    UserId(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterSpec {
    /// Zero for dynamic filters: `DynamicSession::change` gives each a fresh key.
    pub key: GUID,
    pub name: &'static str,
    pub layer: Layer,
    pub permit: bool,
    /// `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`: a hard permit.
    pub hard: bool,
    pub lifetime: Lifetime,
    pub conditions: Vec<Condition>,
}

/// One of ProxySwitch's filters found in the engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Installed {
    pub key: GUID,
    pub layer: GUID,
    pub flags: u32,
    is_block: bool,
    unrestricted_permit: bool,
    /// The filter's owner, layer, priority, action and conditions match the rule for this key.
    matches_base: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyState {
    pub any_objects: bool,
    pub has_block: bool,
    pub base_complete: bool,
    pub paused: bool,
}

/// The persistent filters and their boot-time twins, keys as in `ids::BASE_FILTERS`. `svchost`
/// is the app id of `%SystemRoot%\System32\svchost.exe`, `dhcp_user` the descriptor of the
/// Dhcp service.
pub fn base_filters(svchost: &[u8], dhcp_user: &[u8]) -> Vec<FilterSpec> {
    use Condition::*;
    let filter = |key, name, layer, permit, lifetime, conditions| FilterSpec {
        key,
        name,
        layer,
        permit,
        hard: false,
        lifetime,
        conditions,
    };
    // Client 68 to server 67 with any remote address: broadcast discovery and unicast renewal.
    let dhcp_service = vec![
        Protocol(UDP),
        LocalPort(68),
        RemotePort(67),
        AppId(svchost.to_vec()),
        UserId(dhcp_user.to_vec()),
    ];
    vec![
        filter(
            ids::BLOCK_V4,
            "ProxySwitch block IPv4",
            Layer::V4,
            false,
            Lifetime::Persistent,
            vec![],
        ),
        filter(
            ids::BLOCK_V6,
            "ProxySwitch block IPv6",
            Layer::V6,
            false,
            Lifetime::Persistent,
            vec![],
        ),
        filter(
            ids::LOOPBACK_V4,
            "ProxySwitch loopback IPv4",
            Layer::V4,
            true,
            Lifetime::Persistent,
            vec![Loopback],
        ),
        filter(
            ids::LOOPBACK_V6,
            "ProxySwitch loopback IPv6",
            Layer::V6,
            true,
            Lifetime::Persistent,
            vec![Loopback],
        ),
        filter(
            ids::DHCP_V4,
            "ProxySwitch DHCPv4",
            Layer::V4,
            true,
            Lifetime::Persistent,
            dhcp_service,
        ),
        filter(
            ids::BOOT_BLOCK_V4,
            "ProxySwitch boot-time block IPv4",
            Layer::V4,
            false,
            Lifetime::BootTime,
            vec![],
        ),
        filter(
            ids::BOOT_BLOCK_V6,
            "ProxySwitch boot-time block IPv6",
            Layer::V6,
            false,
            Lifetime::BootTime,
            vec![],
        ),
        filter(
            ids::BOOT_LOOPBACK_V4,
            "ProxySwitch boot-time loopback IPv4",
            Layer::V4,
            true,
            Lifetime::BootTime,
            vec![Loopback],
        ),
        filter(
            ids::BOOT_LOOPBACK_V6,
            "ProxySwitch boot-time loopback IPv6",
            Layer::V6,
            true,
            Lifetime::BootTime,
            vec![Loopback],
        ),
    ]
}

/// Local traffic of the TUN once its adapter exists.
pub fn tun_filters(tun_luid: u64) -> Vec<FilterSpec> {
    [
        (Layer::V4, "ProxySwitch TUN IPv4"),
        (Layer::V6, "ProxySwitch TUN IPv6"),
    ]
    .into_iter()
    .map(|(layer, name)| FilterSpec {
        key: GUID::zeroed(),
        name,
        layer,
        permit: true,
        hard: false,
        lifetime: Lifetime::Dynamic,
        conditions: vec![Condition::LocalInterface(tun_luid)],
    })
    .collect()
}

pub fn endpoint_filter(
    name: &'static str,
    app: &[u8],
    protocol: u8,
    address: Ipv4Addr,
    port: u16,
    uplink_luid: u64,
) -> FilterSpec {
    FilterSpec {
        key: GUID::zeroed(),
        name,
        layer: Layer::V4,
        permit: true,
        hard: true,
        lifetime: Lifetime::Dynamic,
        conditions: vec![
            Condition::Protocol(protocol),
            Condition::AppId(app.to_vec()),
            Condition::RemoteV4(address),
            Condition::RemotePort(port),
            Condition::LocalInterface(uplink_luid),
        ],
    }
}

pub fn direct_bypass_filter(app: &[u8], uplink_luid: u64) -> FilterSpec {
    FilterSpec {
        key: GUID::zeroed(),
        name: "ProxySwitch direct bypass",
        layer: Layer::V4,
        permit: true,
        hard: true,
        lifetime: Lifetime::Dynamic,
        conditions: vec![
            Condition::Protocol(TCP),
            Condition::AppId(app.to_vec()),
            Condition::LocalInterface(uplink_luid),
        ],
    }
}

/// Any program, any protocol to one LAN device (a printer) while the tunnel runs. Not hard, so
/// Windows Firewall rules still apply.
pub fn lan_host_filter(address: Ipv4Addr) -> FilterSpec {
    FilterSpec {
        key: GUID::zeroed(),
        name: "ProxySwitch LAN host",
        layer: Layer::V4,
        permit: true,
        hard: false,
        lifetime: Lifetime::Dynamic,
        conditions: vec![Condition::RemoteV4(address)],
    }
}

static SYSTEM_BASE_IDENTITIES: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();

fn system_base_filters() -> Result<Vec<FilterSpec>> {
    if let Some((svchost, dhcp_user)) = SYSTEM_BASE_IDENTITIES.get() {
        return Ok(base_filters(svchost, dhcp_user));
    }
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let svchost = app_id(&format!(r"{system_root}\System32\svchost.exe"))?;
    let dhcp_user = security_descriptor(&format!("D:(A;;CC;;;{DHCP_SERVICE_SID})"))?;
    let _ = SYSTEM_BASE_IDENTITIES.set((svchost.clone(), dhcp_user.clone()));
    Ok(base_filters(&svchost, &dhcp_user))
}

/// Replace stale or overbroad rules and add missing ones in a single WFP transaction. An
/// existing rule with another provider's key is a conflict and must never be silently accepted.
pub fn install_base() -> Result<()> {
    set_base(false)
}

/// Replacing the current boot's permits and reconciling both block lifetimes is one transaction.
pub fn pause_until_boot() -> Result<()> {
    set_base(true)
}

/// A failure repairing an unrelated rule must not roll back revocation of today's Off.
pub(crate) fn seal_for_power_transition() -> Result<()> {
    let engine = Engine::open(false)?;
    let confirmed = apply_and_confirm_base_on_engine(&engine, false);
    if confirmed.is_err() {
        engine.transaction(|| {
            for key in ids::PAUSE_FILTERS {
                if engine.filter_is_ours(&key)? {
                    engine.delete_filter(&key)?;
                }
            }
            Ok(())
        })?;
    }
    confirmed
}

fn pause_filters() -> [FilterSpec; 2] {
    [(ids::PAUSE_V4, Layer::V4), (ids::PAUSE_V6, Layer::V6)].map(|(key, layer)| FilterSpec {
        key,
        name: "ProxySwitch manual Off until boot",
        layer,
        permit: true,
        hard: false,
        lifetime: Lifetime::Static,
        conditions: Vec::new(),
    })
}

fn apply_and_confirm_base_on_engine(engine: &Engine, paused: bool) -> Result<()> {
    let base_expected = system_base_filters()?;
    let mut target_expected = base_expected.clone();
    if paused {
        target_expected.extend(pause_filters());
    }
    engine.transaction(|| {
        allow(engine.add_provider(), &[FWP_E_ALREADY_EXISTS])?;
        allow(engine.add_sublayer(), &[FWP_E_ALREADY_EXISTS])?;
        if engine.provider_status()? != Some(true) || engine.sublayer_status()? != Some(true) {
            return Err(FWP_E_ALREADY_EXISTS.into());
        }
        let installed = engine.provider_filters(&target_expected)?;
        let (remove, add) = base_changes(&installed, &target_expected);
        for key in remove {
            engine.delete_filter(&key)?;
        }
        for spec in add {
            engine.add_filter(spec)?;
        }
        Ok(())
    })?;
    let mut inspection_expected = base_expected;
    inspection_expected.extend(pause_filters());
    let confirmed_state = query_policy_state_on_engine(engine, &inspection_expected)?;
    let is_confirmed = if paused {
        confirmed_state.paused
    } else {
        confirmed_state.base_complete
    };
    if is_confirmed {
        Ok(())
    } else {
        Err(FWP_E_NOT_FOUND.into())
    }
}

fn set_base(paused: bool) -> Result<()> {
    let engine = Engine::open(false)?;
    apply_and_confirm_base_on_engine(&engine, paused)
}

/// Every ProxySwitch filter on its two ALE layers, including boot-time and disabled filters.
pub fn inspect() -> Result<Vec<Installed>> {
    let expected = system_base_filters()?;
    let engine = Engine::open(false)?;
    engine.with_transaction(FWPM_TXN_READ_ONLY, || engine.provider_filters(&expected))
}

impl Installed {
    fn stale_base(&self) -> bool {
        !self.matches_base
            && (self.flags & (FWPM_FILTER_FLAG_PERSISTENT.0 | FWPM_FILTER_FLAG_BOOTTIME.0) != 0
                || self.unrestricted_permit
                || ids::BASE_FILTERS.contains(&self.key)
                || ids::PAUSE_FILTERS.contains(&self.key)
                || self.key == ids::BOOT_DHCP_V4)
    }
}

fn base_changes<'a>(
    installed: &[Installed],
    expected: &'a [FilterSpec],
) -> (Vec<GUID>, Vec<&'a FilterSpec>) {
    let remove = installed
        .iter()
        .filter(|f| f.stale_base())
        .map(|f| f.key)
        .collect();
    let add = expected
        .iter()
        .filter(|spec| {
            !installed
                .iter()
                .any(|f| f.key == spec.key && f.matches_base)
        })
        .collect();
    (remove, add)
}

/// Both lifetimes must be complete. A left-over permit from an earlier version can override
/// the block, even when all currently expected filters are installed.
pub fn base_complete(installed: &[Installed]) -> bool {
    !installed
        .iter()
        .any(|f| f.stale_base() || ids::PAUSE_FILTERS.contains(&f.key))
        && ids::BASE_FILTERS
            .iter()
            .all(|key| installed.iter().any(|f| f.key == *key && f.matches_base))
}

fn paused_complete(installed: &[Installed]) -> bool {
    installed.len() == ids::BASE_FILTERS.len() + ids::PAUSE_FILTERS.len()
        && ids::BASE_FILTERS
            .iter()
            .chain(&ids::PAUSE_FILTERS)
            .all(|key| installed.iter().any(|f| f.key == *key && f.matches_base))
}

/// Take one consistent snapshot of the filters and their containers. A partial installation
/// still counts as a reason to recover or finish Off.
fn query_policy_state_on_engine(
    engine: &Engine,
    expected_with_pause: &[FilterSpec],
) -> Result<PolicyState> {
    engine.with_transaction(FWPM_TXN_READ_ONLY, || {
        let provider = engine.provider_status()?;
        let sublayer = engine.sublayer_status()?;
        let filters = engine.provider_filters(expected_with_pause)?;
        Ok(PolicyState {
            any_objects: provider.is_some() || sublayer.is_some() || !filters.is_empty(),
            has_block: provider == Some(true) && filters.iter().any(|f| f.is_block),
            base_complete: provider == Some(true)
                && sublayer == Some(true)
                && base_complete(&filters),
            paused: provider == Some(true) && sublayer == Some(true) && paused_complete(&filters),
        })
    })
}

pub fn policy_state() -> Result<PolicyState> {
    let mut expected = system_base_filters()?;
    expected.extend(pause_filters());
    let engine = Engine::open(false)?;
    query_policy_state_on_engine(&engine, &expected)
}

pub fn base_present() -> Result<bool> {
    Ok(policy_state()?.base_complete)
}

/// Commit removal of our static blocks independently. A dynamic session can keep the sublayer
/// in use, but a later cleanup error must not roll back removal of those blocks.
pub fn remove_all() -> Result<()> {
    let engine = Engine::open(false)?;
    // Known keys remain available even if enumeration fails. Recheck ownership in the same
    // transaction as deletion, including on the per-key fallback path.
    let installed = engine
        .with_transaction(FWPM_TXN_READ_ONLY, || engine.provider_filters(&[]))
        .unwrap_or_default();
    let static_keys = static_filter_keys(&installed);
    let remove_static = |key: &GUID| {
        if engine.filter_is_ours(key)? {
            allow(engine.delete_filter(key), &[FWP_E_FILTER_NOT_FOUND])?;
        }
        Ok(())
    };

    // Stage 1: remove all blocking persistent/boot-time filters and commit independently.
    let mut stage1_err: Option<windows::core::Error> = None;
    let stage1_txn = engine.transaction(|| {
        for key in &static_keys {
            remove_static(key)?;
        }
        Ok(())
    });
    if stage1_txn.is_err() {
        // Fallback: delete each base/static filter individually so no single failure blocks others.
        for key in &static_keys {
            if let Err(err) = engine.transaction(|| remove_static(key))
                && stage1_err.is_none()
            {
                stage1_err = Some(err);
            }
        }
    }

    // Stage 2: clean up any remaining provider filters, sublayer and provider.
    let stage2_res = engine.transaction(|| {
        for filter in engine.provider_filters(&[])? {
            allow(engine.delete_filter(&filter.key), &[FWP_E_FILTER_NOT_FOUND])?;
        }
        if engine.sublayer_status()?.is_some() {
            // SAFETY: the sublayer belongs to our provider in this transaction.
            allow(
                check(unsafe { FwpmSubLayerDeleteByKey0(engine.0, &ids::SUBLAYER) }),
                &[FWP_E_SUBLAYER_NOT_FOUND],
            )?;
        }
        // SAFETY: as above.
        allow(
            check(unsafe { FwpmProviderDeleteByKey0(engine.0, &ids::PROVIDER) }),
            &[FWP_E_PROVIDER_NOT_FOUND],
        )
    });

    stage2_res.map_err(|error| stage1_err.unwrap_or(error))
}

/// Deduplicated keys of all known base filters plus any installed persistent or boot-time
/// provider filters. Dynamic filters are excluded from Stage 1 so an active dynamic session
/// cannot trigger `FWP_E_DYNAMIC_SESSION_IN_PROGRESS` and abort removing the base block.
fn static_filter_keys(installed: &[Installed]) -> Vec<GUID> {
    let static_mask = FWPM_FILTER_FLAG_PERSISTENT.0 | FWPM_FILTER_FLAG_BOOTTIME.0;
    let mut keys: Vec<GUID> = ids::BASE_FILTERS.to_vec();
    keys.push(ids::BOOT_DHCP_V4);
    keys.extend(ids::PAUSE_FILTERS);
    for filter in installed {
        if (filter.flags & static_mask) != 0 && !keys.contains(&filter.key) {
            keys.push(filter.key);
        }
    }
    keys
}

/// A `FWPM_SESSION_FLAG_DYNAMIC` session: its filters vanish when it is dropped or the process
/// ends, and the base block stays.
pub struct DynamicSession(Engine);

impl DynamicSession {
    pub fn open() -> Result<Self> {
        Engine::open(true).map(Self)
    }

    /// One transaction: deletes `remove`, adds `add` under fresh keys and returns those keys.
    /// Replacing the transport permit on an uplink change goes through here.
    pub fn change(&self, remove: &[GUID], add: &[FilterSpec]) -> Result<Vec<GUID>> {
        self.0.transaction(|| {
            for key in remove {
                allow(self.0.delete_filter(key), &[FWP_E_FILTER_NOT_FOUND])?;
            }
            add.iter()
                .map(|spec| {
                    let spec = FilterSpec {
                        key: GUID::new()?,
                        ..spec.clone()
                    };
                    self.0.add_filter(&spec)?;
                    Ok(spec.key)
                })
                .collect()
        })
    }

    pub fn add_tun(&self, tun_luid: u64) -> Result<Vec<GUID>> {
        self.change(&[], &tun_filters(tun_luid))
    }

    pub fn add_transport(
        &self,
        engine_path: &str,
        proxy: Ipv4Addr,
        port: u16,
        uplink_luid: u64,
    ) -> Result<GUID> {
        let spec = endpoint_filter(
            "ProxySwitch transport",
            &app_id(engine_path)?,
            TCP,
            proxy,
            port,
            uplink_luid,
        );
        Ok(self.change(&[], &[spec])?[0])
    }

    pub fn add_happ(
        &self,
        happ_path: &str,
        node: Ipv4Addr,
        port: u16,
        uplink_luid: u64,
    ) -> Result<GUID> {
        let spec = endpoint_filter(
            "ProxySwitch Happ",
            &app_id(happ_path)?,
            TCP,
            node,
            port,
            uplink_luid,
        );
        Ok(self.change(&[], &[spec])?[0])
    }
}

/// The app id WFP matches for a program path (an NT device path blob).
pub fn app_id(path: &str) -> Result<Vec<u8>> {
    let path = wide(path);
    let mut blob = WfpMemory::<FWP_BYTE_BLOB>(null_mut());
    // SAFETY: `path` is NUL-terminated; WFP allocates the blob and `WfpMemory` frees it.
    check(unsafe { FwpmGetAppIdFromFileName0(PCWSTR(path.as_ptr()), &mut blob.0) })?;
    // SAFETY: on success the pointer refers to a valid blob of `size` bytes.
    Ok(unsafe { bytes((*blob.0).data, (*blob.0).size) })
}

/// A self-relative security descriptor from SDDL.
pub fn security_descriptor(sddl: &str) -> Result<Vec<u8>> {
    let sddl = wide(sddl);
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let mut size = 0u32;
    // SAFETY: `sddl` is NUL-terminated; the descriptor is LocalAlloc'd and freed below.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            Some(&mut size),
        )
    }?;
    // SAFETY: the call returned `size` bytes at `descriptor`.
    let copy = unsafe { bytes(descriptor.0.cast(), size) };
    // SAFETY: freed once, as the conversion requires.
    unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
    Ok(copy)
}

/// `FWPM_FILTER_CONDITION0` values and the heap data their pointers refer to.
#[expect(
    clippy::vec_box,
    reason = "the conditions point at each element; a box does not move when the vector grows"
)]
struct RawConditions<'a> {
    list: Vec<FWPM_FILTER_CONDITION0>,
    _luids: Vec<Box<u64>>,
    _blobs: Vec<Box<FWP_BYTE_BLOB>>,
    _spec: PhantomData<&'a [Condition]>,
}

fn raw_conditions(conditions: &[Condition]) -> RawConditions<'_> {
    let mut luids = Vec::new();
    let mut blobs = Vec::new();
    let mut list = Vec::new();
    for condition in conditions {
        let (field, match_type, data_type, value) = match condition {
            Condition::Loopback => (
                FWPM_CONDITION_FLAGS,
                FWP_MATCH_FLAGS_ALL_SET,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 {
                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                },
            ),
            Condition::Protocol(protocol) => (
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_EQUAL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: *protocol },
            ),
            Condition::LocalPort(port) => (
                FWPM_CONDITION_IP_LOCAL_PORT,
                FWP_MATCH_EQUAL,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: *port },
            ),
            Condition::RemotePort(port) => (
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_MATCH_EQUAL,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: *port },
            ),
            // WFP takes IPv4 addresses in host order.
            Condition::RemoteV4(address) => (
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_EQUAL,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 {
                    uint32: u32::from(*address),
                },
            ),
            Condition::LocalInterface(luid) => {
                let mut luid = Box::new(*luid);
                let value = FWP_CONDITION_VALUE0_0 { uint64: &mut *luid };
                luids.push(luid);
                (
                    FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    FWP_MATCH_EQUAL,
                    FWP_UINT64,
                    value,
                )
            }
            Condition::AppId(data) | Condition::UserId(data) => {
                let mut blob = Box::new(FWP_BYTE_BLOB {
                    size: data.len() as u32,
                    data: data.as_ptr().cast_mut(),
                });
                let (field, data_type, value) = if matches!(condition, Condition::AppId(_)) {
                    (
                        FWPM_CONDITION_ALE_APP_ID,
                        FWP_BYTE_BLOB_TYPE,
                        FWP_CONDITION_VALUE0_0 {
                            byteBlob: &mut *blob,
                        },
                    )
                } else {
                    (
                        FWPM_CONDITION_ALE_USER_ID,
                        FWP_SECURITY_DESCRIPTOR_TYPE,
                        FWP_CONDITION_VALUE0_0 { sd: &mut *blob },
                    )
                };
                blobs.push(blob);
                (field, FWP_MATCH_EQUAL, data_type, value)
            }
        };
        list.push(condition0(field, match_type, data_type, value));
    }
    RawConditions {
        list,
        _luids: luids,
        _blobs: blobs,
        _spec: PhantomData,
    }
}

fn condition0(
    field: GUID,
    match_type: FWP_MATCH_TYPE,
    data_type: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: data_type,
            Anonymous: value,
        },
    }
}

/// A `FWPM_FILTER0` with everything its pointers refer to.
struct RawFilter<'a> {
    filter: FWPM_FILTER0,
    _name: Vec<u16>,
    _provider: Box<GUID>,
    _conditions: RawConditions<'a>,
}

fn raw_filter(spec: &FilterSpec) -> RawFilter<'_> {
    let mut name = wide(spec.name);
    let mut provider = Box::new(ids::PROVIDER);
    let mut conditions = raw_conditions(&spec.conditions);
    let lifetime = match spec.lifetime {
        Lifetime::Persistent => FWPM_FILTER_FLAG_PERSISTENT.0,
        Lifetime::BootTime => FWPM_FILTER_FLAG_BOOTTIME.0,
        Lifetime::Static | Lifetime::Dynamic => 0,
    };
    let hard = if spec.hard {
        FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0
    } else {
        0
    };
    let weight = if spec.permit {
        PERMIT_WEIGHT
    } else {
        BLOCK_WEIGHT
    };
    let filter = FWPM_FILTER0 {
        filterKey: spec.key,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR::null(),
        },
        flags: FWPM_FILTER_FLAGS(lifetime | hard),
        providerKey: &mut *provider,
        layerKey: match spec.layer {
            Layer::V4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Layer::V6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        },
        subLayerKey: ids::SUBLAYER,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: weight },
        },
        numFilterConditions: conditions.list.len() as u32,
        filterCondition: if conditions.list.is_empty() {
            null_mut()
        } else {
            conditions.list.as_mut_ptr()
        },
        action: FWPM_ACTION0 {
            r#type: if spec.permit {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            },
            ..Default::default()
        },
        ..Default::default()
    };
    RawFilter {
        filter,
        _name: name,
        _provider: provider,
        _conditions: conditions,
    }
}

unsafe fn installed_filter(filter: &FWPM_FILTER0, expected: &[FilterSpec]) -> Option<Installed> {
    if unsafe { filter.providerKey.as_ref() } != Some(&ids::PROVIDER) {
        return None;
    }
    let matches_base = expected
        .iter()
        .find(|spec| spec.key == filter.filterKey)
        .is_some_and(|spec| {
            let expected_layer = match spec.layer {
                Layer::V4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                Layer::V6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            };
            let expected_action = if spec.permit {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            };
            let expected_lifetime = match spec.lifetime {
                Lifetime::Persistent => FWPM_FILTER_FLAG_PERSISTENT.0,
                Lifetime::BootTime => FWPM_FILTER_FLAG_BOOTTIME.0,
                Lifetime::Static | Lifetime::Dynamic => 0,
            };
            let expected_flags = expected_lifetime
                | if spec.hard {
                    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0
                } else {
                    0
                };
            let expected_weight = if spec.permit {
                PERMIT_WEIGHT
            } else {
                BLOCK_WEIGHT
            };
            if filter.subLayerKey != ids::SUBLAYER
                || filter.layerKey != expected_layer
                || filter.action.r#type != expected_action
                || filter.flags.0 & !FWPM_FILTER_FLAG_INDEXED.0 != expected_flags
                || filter.weight.r#type != FWP_UINT8
                || unsafe { filter.weight.Anonymous.uint8 != expected_weight }
                || filter.numFilterConditions as usize != spec.conditions.len()
            {
                return false;
            }
            if spec.conditions.is_empty() {
                return true;
            }
            if filter.filterCondition.is_null() {
                return false;
            }
            let found = unsafe {
                std::slice::from_raw_parts(
                    filter.filterCondition,
                    filter.numFilterConditions as usize,
                )
            };
            spec.conditions.iter().all(|wanted| {
                found
                    .iter()
                    .any(|actual| unsafe { condition_matches_spec(actual, wanted) })
            })
        });
    Some(Installed {
        key: filter.filterKey,
        layer: filter.layerKey,
        flags: filter.flags.0,
        is_block: filter.action.r#type == FWP_ACTION_BLOCK
            && (filter.flags.0 & FWPM_FILTER_FLAG_DISABLED.0 == 0),
        unrestricted_permit: filter.action.r#type == FWP_ACTION_PERMIT
            && filter.numFilterConditions == 0,
        matches_base,
    })
}

unsafe fn condition_matches_spec(actual: &FWPM_FILTER_CONDITION0, wanted: &Condition) -> bool {
    let actual_value = &actual.conditionValue;
    unsafe {
        match wanted {
            Condition::Loopback => {
                actual.fieldKey == FWPM_CONDITION_FLAGS
                    && actual.matchType == FWP_MATCH_FLAGS_ALL_SET
                    && actual_value.r#type == FWP_UINT32
                    && actual_value.Anonymous.uint32 == FWP_CONDITION_FLAG_IS_LOOPBACK
            }
            Condition::Protocol(protocol) => {
                actual.fieldKey == FWPM_CONDITION_IP_PROTOCOL
                    && actual.matchType == FWP_MATCH_EQUAL
                    && actual_value.r#type == FWP_UINT8
                    && actual_value.Anonymous.uint8 == *protocol
            }
            Condition::LocalPort(port) => {
                actual.fieldKey == FWPM_CONDITION_IP_LOCAL_PORT
                    && actual.matchType == FWP_MATCH_EQUAL
                    && actual_value.r#type == FWP_UINT16
                    && actual_value.Anonymous.uint16 == *port
            }
            Condition::RemotePort(port) => {
                actual.fieldKey == FWPM_CONDITION_IP_REMOTE_PORT
                    && actual.matchType == FWP_MATCH_EQUAL
                    && actual_value.r#type == FWP_UINT16
                    && actual_value.Anonymous.uint16 == *port
            }
            Condition::RemoteV4(address) => {
                actual.fieldKey == FWPM_CONDITION_IP_REMOTE_ADDRESS
                    && actual.matchType == FWP_MATCH_EQUAL
                    && actual_value.r#type == FWP_UINT32
                    && actual_value.Anonymous.uint32 == u32::from(*address)
            }
            Condition::LocalInterface(luid) => {
                actual.fieldKey == FWPM_CONDITION_IP_LOCAL_INTERFACE
                    && actual.matchType == FWP_MATCH_EQUAL
                    && actual_value.r#type == FWP_UINT64
                    && actual_value.Anonymous.uint64.as_ref() == Some(luid)
            }
            Condition::AppId(data) => {
                if actual.fieldKey != FWPM_CONDITION_ALE_APP_ID
                    || actual.matchType != FWP_MATCH_EQUAL
                    || actual_value.r#type != FWP_BYTE_BLOB_TYPE
                {
                    return false;
                }
                let Some(actual_blob) = actual_value.Anonymous.byteBlob.as_ref() else {
                    return false;
                };
                !data.is_empty()
                    && actual_blob.size as usize == data.len()
                    && !actual_blob.data.is_null()
                    && std::slice::from_raw_parts(actual_blob.data, actual_blob.size as usize)
                        == data.as_slice()
            }
            Condition::UserId(data) => {
                if actual.fieldKey != FWPM_CONDITION_ALE_USER_ID
                    || actual.matchType != FWP_MATCH_EQUAL
                    || actual_value.r#type != FWP_SECURITY_DESCRIPTOR_TYPE
                {
                    return false;
                }
                let Some(actual_blob) = actual_value.Anonymous.sd.as_ref() else {
                    return false;
                };
                !data.is_empty()
                    && actual_blob.size as usize == data.len()
                    && !actual_blob.data.is_null()
                    && std::slice::from_raw_parts(actual_blob.data, actual_blob.size as usize)
                        == data.as_slice()
            }
        }
    }
}

struct Engine(HANDLE);

// SAFETY: WFP engine session handles are safe to move between threads when synchronized.
unsafe impl Send for Engine {}

impl Engine {
    fn open(dynamic: bool) -> Result<Self> {
        let mut name = wide("ProxySwitch");
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            flags: if dynamic {
                FWPM_SESSION_FLAG_DYNAMIC
            } else {
                0
            },
            txnWaitTimeoutInMSec: 800,
            ..Default::default()
        };
        let mut handle = HANDLE::default();
        // SAFETY: `session` and `name` live through the call; the handle is closed in `drop`.
        check(unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&raw const session),
                &mut handle,
            )
        })?;
        Ok(Self(handle))
    }

    /// Commits when `body` succeeds and aborts otherwise. A failed call inside a transaction
    /// does not end it (WFP object management), so `allow` can skip expected errors.
    fn transaction<T>(&self, body: impl FnOnce() -> Result<T>) -> Result<T> {
        self.with_transaction(0, body)
    }

    fn with_transaction<T>(&self, flags: u32, body: impl FnOnce() -> Result<T>) -> Result<T> {
        // SAFETY: the handle is open.
        check(unsafe { FwpmTransactionBegin0(self.0, flags) })?;
        let result = body().and_then(|value| {
            // SAFETY: a transaction is open on this handle.
            check(unsafe { FwpmTransactionCommit0(self.0) }).map(|()| value)
        });
        if result.is_err() {
            // SAFETY: abort any remaining transaction before reusing the handle for recovery.
            // If BFE already ended it, keep the original error.
            unsafe { FwpmTransactionAbort0(self.0) };
        }
        result
    }

    fn add_provider(&self) -> Result<()> {
        let mut name = wide("ProxySwitch");
        let provider = FWPM_PROVIDER0 {
            providerKey: ids::PROVIDER,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            ..Default::default()
        };
        // SAFETY: `provider` and `name` live through the call.
        check(unsafe { FwpmProviderAdd0(self.0, &provider, None) })
    }

    fn add_sublayer(&self) -> Result<()> {
        let mut name = wide("ProxySwitch filters");
        let mut provider = ids::PROVIDER;
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: ids::SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut provider,
            weight: SUBLAYER_WEIGHT,
            ..Default::default()
        };
        // SAFETY: `sublayer` and what it points to live through the call.
        check(unsafe { FwpmSubLayerAdd0(self.0, &sublayer, None) })
    }

    fn add_filter(&self, spec: &FilterSpec) -> Result<()> {
        let raw = raw_filter(spec);
        // SAFETY: `raw` keeps every pointer of the filter alive through the call.
        check(unsafe { FwpmFilterAdd0(self.0, &raw.filter, None, None) })
    }

    fn delete_filter(&self, key: &GUID) -> Result<()> {
        // SAFETY: the handle is open and `key` lives through the call.
        check(unsafe { FwpmFilterDeleteByKey0(self.0, key) })
    }

    fn filter_is_ours(&self, key: &GUID) -> Result<bool> {
        let mut filter = WfpMemory::<FWPM_FILTER0>(null_mut());
        // SAFETY: the engine is open. The returned filter is owned by WfpMemory.
        allow(
            check(unsafe { FwpmFilterGetByKey0(self.0, key, &mut filter.0) }),
            &[FWP_E_FILTER_NOT_FOUND],
        )?;
        // SAFETY: WFP owns these pointers until the filter buffer is released.
        Ok(
            unsafe { filter.0.as_ref().and_then(|f| f.providerKey.as_ref()) }
                == Some(&ids::PROVIDER),
        )
    }

    fn provider_status(&self) -> Result<Option<bool>> {
        let mut provider = WfpMemory::<FWPM_PROVIDER0>(null_mut());
        // SAFETY: the engine is open, and the returned object is owned by WfpMemory.
        allow(
            check(unsafe { FwpmProviderGetByKey0(self.0, &ids::PROVIDER, &mut provider.0) }),
            &[FWP_E_PROVIDER_NOT_FOUND],
        )?;
        // SAFETY: non-null means WFP supplied the object.
        Ok(unsafe { provider.0.as_ref() }.map(|p| {
            p.flags & (FWPM_PROVIDER_FLAG_PERSISTENT | FWPM_PROVIDER_FLAG_DISABLED)
                == FWPM_PROVIDER_FLAG_PERSISTENT
        }))
    }

    fn sublayer_status(&self) -> Result<Option<bool>> {
        let mut sublayer = WfpMemory::<FWPM_SUBLAYER0>(null_mut());
        // SAFETY: the engine is open, and the returned object is owned by WfpMemory.
        allow(
            check(unsafe { FwpmSubLayerGetByKey0(self.0, &ids::SUBLAYER, &mut sublayer.0) }),
            &[FWP_E_SUBLAYER_NOT_FOUND],
        )?;
        // SAFETY: the sublayer and its provider key belong to the same live allocation.
        Ok(unsafe {
            sublayer
                .0
                .as_ref()
                .filter(|s| s.providerKey.as_ref() == Some(&ids::PROVIDER))
        }
        .map(|s| s.flags & FWPM_SUBLAYER_FLAG_PERSISTENT != 0 && s.weight == SUBLAYER_WEIGHT))
    }

    fn provider_filters(&self, expected: &[FilterSpec]) -> Result<Vec<Installed>> {
        let mut found = Vec::new();
        // WFP requires all dependent objects to be deleted before their provider.
        if self.provider_status()?.is_none() {
            return Ok(found);
        }
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            self.enumerate_layer(layer, expected, &mut found)?;
        }
        Ok(found)
    }

    fn enumerate_layer(
        &self,
        layer: GUID,
        expected: &[FilterSpec],
        found: &mut Vec<Installed>,
    ) -> Result<()> {
        let mut provider = ids::PROVIDER;
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &mut provider,
            layerKey: layer,
            enumType: FWP_FILTER_ENUM_FULLY_CONTAINED,
            flags: FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
            actionMask: u32::MAX,
            ..Default::default()
        };
        let mut handle = HANDLE::default();
        // SAFETY: the template and its provider key remain valid through the call.
        check(unsafe { FwpmFilterCreateEnumHandle0(self.0, Some(&template), &mut handle) })?;
        let _enum = EnumHandle(self, handle);
        loop {
            let mut page = WfpMemory::<*mut FWPM_FILTER0>(null_mut());
            let mut count = 0u32;
            // SAFETY: WFP allocates the page of pointers; `WfpMemory` frees it.
            let result = check(unsafe {
                FwpmFilterEnum0(self.0, handle, ENUM_PAGE, &mut page.0, &mut count)
            });
            if let Err(e) = result {
                return allow(Err(e), &[FWP_E_FILTER_NOT_FOUND, FWP_E_NOT_FOUND]);
            }
            for index in 0..count as usize {
                // SAFETY: the page holds `count` valid filter pointers until it is freed.
                let filter = unsafe { &**page.0.add(index) };
                // SAFETY: filter and its nested buffers are part of the live enumeration page.
                if let Some(owned) = unsafe { installed_filter(filter, expected) } {
                    found.push(owned);
                }
            }
            if count < ENUM_PAGE {
                return Ok(());
            }
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the handle came from FwpmEngineOpen0 and is closed once.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

struct EnumHandle<'a>(&'a Engine, HANDLE);

impl Drop for EnumHandle<'_> {
    fn drop(&mut self) {
        // SAFETY: the enum handle belongs to this engine and is destroyed once.
        unsafe { FwpmFilterDestroyEnumHandle0((self.0).0, self.1) };
    }
}

/// Memory that WFP allocated and `FwpmFreeMemory0` releases.
struct WfpMemory<T>(*mut T);

impl<T> Drop for WfpMemory<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut pointer = self.0.cast::<c_void>();
            // SAFETY: WFP allocated this pointer; it is freed once.
            unsafe { FwpmFreeMemory0(&mut pointer) };
        }
    }
}

/// Copies `size` bytes from a WFP or LocalAlloc buffer.
///
/// # Safety
/// `data` must point at `size` readable bytes (or be null with `size` 0).
unsafe fn bytes(data: *const u8, size: u32) -> Vec<u8> {
    if data.is_null() || size == 0 {
        return Vec::new();
    }
    // SAFETY: guaranteed by the caller.
    unsafe { std::slice::from_raw_parts(data, size as usize) }.to_vec()
}

fn check(code: u32) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(HRESULT::from_win32(code).into())
    }
}

/// Treats the listed errors as success.
fn allow(result: Result<()>, codes: &[HRESULT]) -> Result<()> {
    match result {
        Err(error) if codes.contains(&error.code()) => Ok(()),
        other => other,
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

#[cfg(test)]
mod tests;
