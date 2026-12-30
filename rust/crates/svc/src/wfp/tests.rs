use super::*;
use std::collections::HashSet;

const SVCHOST: &[u8] = b"\\device\\harddiskvolume3\\windows\\system32\\svchost.exe";
const DHCP_USER: &[u8] = &[1, 0, 4, 128];

fn by_key(filters: &[FilterSpec], key: GUID) -> &FilterSpec {
    filters
        .iter()
        .find(|f| f.key == key)
        .expect("filter present")
}

/// Live WFP tests change the machine's network policy: they run only on the test bench.
fn on_stand() -> std::sync::MutexGuard<'static, ()> {
    static TEST_POLICY: std::sync::Mutex<()> = std::sync::Mutex::new(());
    assert_eq!(
        std::env::var("PROXYSWITCH_STAND").as_deref(),
        Ok("1"),
        "WFP test: run only on the stand VM with PROXYSWITCH_STAND=1 (plan, rule 1)"
    );
    TEST_POLICY.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn keys_are_unique_and_set() {
    let mut keys = vec![ids::PROVIDER, ids::SUBLAYER];
    keys.extend(ids::BASE_FILTERS);
    keys.push(ids::BOOT_DHCP_V4);
    assert!(keys.iter().all(|k| *k != GUID::zeroed()));
    assert_eq!(keys.iter().collect::<HashSet<_>>().len(), keys.len());
}

#[test]
fn base_filters_block_everything_but_loopback_and_dhcp() {
    let base = base_filters(SVCHOST, DHCP_USER);
    assert_eq!(
        base.iter().map(|f| f.key).collect::<Vec<_>>(),
        ids::BASE_FILTERS
    );
    assert!(
        base.iter()
            .all(|f| !f.hard && f.lifetime != Lifetime::Dynamic)
    );
    for (persistent, boot) in [
        (ids::BLOCK_V4, ids::BOOT_BLOCK_V4),
        (ids::BLOCK_V6, ids::BOOT_BLOCK_V6),
        (ids::LOOPBACK_V4, ids::BOOT_LOOPBACK_V4),
        (ids::LOOPBACK_V6, ids::BOOT_LOOPBACK_V6),
    ] {
        let (persistent, boot) = (by_key(&base, persistent), by_key(&base, boot));
        assert_eq!(
            (persistent.lifetime, boot.lifetime),
            (Lifetime::Persistent, Lifetime::BootTime)
        );
        assert_eq!(
            (persistent.layer, persistent.permit),
            (boot.layer, boot.permit)
        );
        assert!(
            boot.conditions
                .iter()
                .all(|c| persistent.conditions.contains(c)),
            "{}",
            boot.name
        );
    }
    for key in [ids::BLOCK_V4, ids::BLOCK_V6] {
        let block = by_key(&base, key);
        assert!(!block.permit && block.conditions.is_empty());
    }
    for key in [ids::LOOPBACK_V4, ids::LOOPBACK_V6] {
        assert_eq!(by_key(&base, key).conditions, [Condition::Loopback]);
    }
    let dhcp = by_key(&base, ids::DHCP_V4);
    assert!(
        base.iter()
            .filter(|f| f.lifetime == Lifetime::BootTime && f.permit)
            .all(|f| f.conditions == [Condition::Loopback])
    );
    assert_eq!(dhcp.layer, Layer::V4);
    assert_eq!(
        dhcp.conditions,
        [
            Condition::Protocol(17),
            Condition::LocalPort(68),
            Condition::RemotePort(67),
            Condition::AppId(SVCHOST.to_vec()),
            Condition::UserId(DHCP_USER.to_vec()),
        ]
    );
    // Renewal goes unicast to the server, so no remote address is fixed.
    assert!(
        !dhcp
            .conditions
            .iter()
            .any(|c| matches!(c, Condition::RemoteV4(_)))
    );
}

#[test]
fn tunnel_permits_are_dynamic_and_only_processes_are_hard() {
    let tun = tun_filters(0x0047_0000_0000_0011);
    assert_eq!(
        tun.iter().map(|f| f.layer).collect::<Vec<_>>(),
        [Layer::V4, Layer::V6]
    );
    for filter in &tun {
        assert!(filter.permit && !filter.hard && filter.lifetime == Lifetime::Dynamic);
        assert_eq!(
            filter.conditions,
            [Condition::LocalInterface(0x0047_0000_0000_0011)]
        );
    }
    let transport = endpoint_filter("t", b"app", TCP, Ipv4Addr::new(192, 0, 2, 10), 8080, 42);
    assert!(transport.permit && transport.hard && transport.lifetime == Lifetime::Dynamic);
    assert_eq!(transport.layer, Layer::V4);
    assert_eq!(
        transport.conditions,
        [
            Condition::Protocol(6),
            Condition::AppId(b"app".to_vec()),
            Condition::RemoteV4(Ipv4Addr::new(192, 0, 2, 10)),
            Condition::RemotePort(8080),
            Condition::LocalInterface(42),
        ]
    );
    let tsubasa = endpoint_filter("t", b"app", UDP, Ipv4Addr::new(192, 0, 2, 10), 15300, 42);
    assert_eq!(
        tsubasa.conditions,
        [
            Condition::Protocol(17),
            Condition::AppId(b"app".to_vec()),
            Condition::RemoteV4(Ipv4Addr::new(192, 0, 2, 10)),
            Condition::RemotePort(15300),
            Condition::LocalInterface(42),
        ]
    );
    let direct_bypass = direct_bypass_filter(b"app", 42);
    assert!(
        direct_bypass.permit && direct_bypass.hard && direct_bypass.lifetime == Lifetime::Dynamic
    );
    assert_eq!(direct_bypass.layer, Layer::V4);
    assert_eq!(
        direct_bypass.conditions,
        [
            Condition::Protocol(6),
            Condition::AppId(b"app".to_vec()),
            Condition::LocalInterface(42),
        ]
    );
}

#[test]
fn condition_arrays_carry_the_wfp_types() {
    let conditions = [
        Condition::Loopback,
        Condition::Protocol(17),
        Condition::LocalPort(68),
        Condition::RemotePort(67),
        Condition::RemoteV4(Ipv4Addr::new(192, 0, 2, 10)),
        Condition::LocalInterface(0x0047_0000_0000_0011),
        Condition::AppId(SVCHOST.to_vec()),
        Condition::UserId(DHCP_USER.to_vec()),
    ];
    let raw = raw_conditions(&conditions);
    let list = &raw.list;
    assert_eq!(list.len(), conditions.len());
    let head = |i: usize| {
        (
            list[i].fieldKey,
            list[i].matchType,
            list[i].conditionValue.r#type,
        )
    };
    assert_eq!(
        head(0),
        (FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32)
    );
    assert_eq!(
        head(1),
        (FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, FWP_UINT8)
    );
    assert_eq!(
        head(2),
        (FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL, FWP_UINT16)
    );
    assert_eq!(
        head(3),
        (FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16)
    );
    assert_eq!(
        head(4),
        (
            FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWP_MATCH_EQUAL,
            FWP_UINT32
        )
    );
    assert_eq!(
        head(5),
        (
            FWPM_CONDITION_IP_LOCAL_INTERFACE,
            FWP_MATCH_EQUAL,
            FWP_UINT64
        )
    );
    assert_eq!(
        head(6),
        (
            FWPM_CONDITION_ALE_APP_ID,
            FWP_MATCH_EQUAL,
            FWP_BYTE_BLOB_TYPE
        )
    );
    assert_eq!(
        head(7),
        (
            FWPM_CONDITION_ALE_USER_ID,
            FWP_MATCH_EQUAL,
            FWP_SECURITY_DESCRIPTOR_TYPE
        )
    );
    // SAFETY: each union field is read with the type its condition set; pointers refer to
    // `raw` and `conditions`, both alive here.
    unsafe {
        let value = |i: usize| list[i].conditionValue.Anonymous;
        assert_eq!(value(0).uint32, FWP_CONDITION_FLAG_IS_LOOPBACK);
        assert_eq!(value(1).uint8, 17);
        assert_eq!((value(2).uint16, value(3).uint16), (68, 67));
        assert_eq!(value(4).uint32, 0xC000_020A, "host order of 192.0.2.10");
        assert_eq!(*value(5).uint64, 0x0047_0000_0000_0011);
        let app = &*value(6).byteBlob;
        assert_eq!(
            std::slice::from_raw_parts(app.data, app.size as usize),
            SVCHOST
        );
        let sd = &*value(7).sd;
        assert_eq!(
            std::slice::from_raw_parts(sd.data, sd.size as usize),
            DHCP_USER
        );
    }
}

#[test]
fn filters_get_flags_weights_and_keys() {
    let base = base_filters(SVCHOST, DHCP_USER);
    let transport = endpoint_filter(
        "ProxySwitch transport",
        b"app",
        TCP,
        Ipv4Addr::new(192, 0, 2, 10),
        8080,
        42,
    );
    let cases = [
        (
            by_key(&base, ids::BLOCK_V4),
            FWPM_FILTER_FLAG_PERSISTENT.0,
            0,
            FWP_ACTION_BLOCK,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        ),
        (
            by_key(&base, ids::BOOT_BLOCK_V6),
            FWPM_FILTER_FLAG_BOOTTIME.0,
            0,
            FWP_ACTION_BLOCK,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ),
        (
            by_key(&base, ids::DHCP_V4),
            FWPM_FILTER_FLAG_PERSISTENT.0,
            15,
            FWP_ACTION_PERMIT,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        ),
        (
            &transport,
            FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0,
            15,
            FWP_ACTION_PERMIT,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        ),
    ];
    for (spec, flags, weight, action, layer) in cases {
        let raw = raw_filter(spec);
        let f = &raw.filter;
        assert_eq!(
            (
                f.filterKey,
                f.flags.0,
                f.action.r#type,
                f.layerKey,
                f.subLayerKey
            ),
            (spec.key, flags, action, layer, ids::SUBLAYER),
            "{}",
            spec.name
        );
        assert_eq!(f.weight.r#type, FWP_UINT8);
        // SAFETY: the weight is FWP_UINT8; the provider key and name point into `raw`.
        unsafe {
            assert_eq!(f.weight.Anonymous.uint8, weight, "{}", spec.name);
            assert_eq!(*f.providerKey, ids::PROVIDER);
            assert_eq!(f.displayData.name.to_string().unwrap(), spec.name);
        }
        assert_eq!(f.numFilterConditions as usize, spec.conditions.len());
        assert_eq!(f.filterCondition.is_null(), spec.conditions.is_empty());
    }
}

fn observed(spec: &FilterSpec, expected: &[FilterSpec]) -> Installed {
    let raw = raw_filter(spec);
    // SAFETY: raw owns every pointer for the entire call.
    unsafe { installed_filter(&raw.filter, expected) }.unwrap()
}

#[test]
fn manual_off_uses_two_nonpersistent_soft_permits_and_keeps_the_complete_boot_policy() {
    let base = base_filters(b"svchost", b"dhcp");
    let expected: Vec<_> = base.iter().cloned().chain(pause_filters()).collect();
    let paused: Vec<_> = expected.iter().map(|s| observed(s, &expected)).collect();
    assert!(paused_complete(&paused));
    assert!(!base_complete(&paused));
    assert!(base_changes(&paused, &expected).0.is_empty());
    for spec in pause_filters() {
        let raw = raw_filter(&spec);
        assert_eq!(spec.lifetime, Lifetime::Static);
        assert_eq!(raw.filter.flags.0, 0); // no persistence, boot flag or hard permit
        assert!(spec.permit && spec.conditions.is_empty());
    }
    // Active policy reconciliation must delete both allowances in its single transaction.
    let for_connect: Vec<_> = expected.iter().map(|s| observed(s, &base)).collect();
    let (remove, add) = base_changes(&for_connect, &base);
    assert_eq!(remove, ids::PAUSE_FILTERS);
    assert!(add.is_empty());
    // BFE drops static objects on restart. Both families remain blocked before and after BFE.
    let after_boot: Vec<_> = expected
        .iter()
        .filter(|s| s.lifetime != Lifetime::Static)
        .map(|s| observed(s, &expected))
        .collect();
    assert!(base_complete(&after_boot));
    assert!(!paused_complete(&after_boot));
    for layer in [Layer::V4, Layer::V6] {
        for lifetime in [Lifetime::BootTime, Lifetime::Persistent] {
            assert!(base.iter().any(|s| s.layer == layer
                && s.lifetime == lifetime
                && !s.permit
                && s.conditions.is_empty()));
        }
    }
    let mut malformed = expected.clone();
    malformed.last_mut().unwrap().hard = true;
    let malformed: Vec<_> = malformed.iter().map(|s| observed(s, &expected)).collect();
    assert!(!paused_complete(&malformed) && !base_complete(&malformed));
    assert!(!paused_complete(&paused[..paused.len() - 1]));
}

#[test]
#[ignore = "стенд: wfp"]
fn pause_survives_closing_the_service_handle_and_connect_revokes_it() {
    let _stand = on_stand();
    pause_until_boot().unwrap();
    pause_until_boot().unwrap();
    assert!(policy_state().unwrap().paused);
    assert!(!base_present().unwrap());
    install_base().unwrap();
    assert!(base_present().unwrap());
    assert!(!policy_state().unwrap().paused);
    pause_until_boot().unwrap();
    remove_all().unwrap();
    assert!(!policy_state().unwrap().any_objects);
}

#[test]
fn full_protection_requires_both_lifetimes_and_the_actual_rules() {
    let base = base_filters(SVCHOST, DHCP_USER);
    let all: Vec<_> = base.iter().map(|s| observed(s, &base)).collect();
    assert!(base_complete(&all));
    for key in ids::BASE_FILTERS {
        let remaining: Vec<_> = all.iter().copied().filter(|f| f.key != key).collect();
        assert!(!base_complete(&remaining), "missing {key:?}");
    }
    let block = by_key(&base, ids::BLOCK_V6).clone();
    let wrong = [
        FilterSpec {
            permit: true,
            ..block.clone()
        },
        FilterSpec {
            layer: Layer::V4,
            ..block.clone()
        },
        FilterSpec {
            lifetime: Lifetime::Dynamic,
            ..block.clone()
        },
        FilterSpec {
            conditions: vec![Condition::Loopback],
            ..block.clone()
        },
    ];
    for spec in wrong {
        let mut installed = all.clone();
        let filter = installed.iter_mut().find(|f| f.key == block.key).unwrap();
        *filter = observed(&spec, &base);
        assert!(!base_complete(&installed));
        let (remove, add) = base_changes(&installed, &base);
        assert_eq!(remove, [block.key]);
        assert_eq!(add, [&block]);
    }
}

#[test]
fn filter_readback_checks_owner_sublayer_weight_disabled_state_and_service_identity() {
    let base = base_filters(SVCHOST, DHCP_USER);
    let block = by_key(&base, ids::BLOCK_V4);
    let mut raw_block = raw_filter(block);
    assert!(
        unsafe { installed_filter(&raw_block.filter, &base) }
            .unwrap()
            .is_block
    );
    raw_block.filter.flags.0 |= FWPM_FILTER_FLAG_DISABLED.0;
    assert!(
        !unsafe { installed_filter(&raw_block.filter, &base) }
            .unwrap()
            .is_block
    );

    let dhcp = by_key(&base, ids::DHCP_V4);
    let mut raw = raw_filter(dhcp);
    let read = |r: &RawFilter<'_>| {
        // SAFETY: the test supplies pointers to live RawFilter allocations.
        unsafe { installed_filter(&r.filter, &base) }
    };
    assert!(!read(&raw).unwrap().is_block);
    raw.filter.flags.0 |= FWPM_FILTER_FLAG_INDEXED.0;
    raw._conditions.list.reverse();
    assert!(read(&raw).unwrap().matches_base);
    raw.filter.flags.0 |= FWPM_FILTER_FLAG_DISABLED.0;
    assert!(!read(&raw).unwrap().matches_base);
    raw.filter.flags.0 &= !FWPM_FILTER_FLAG_DISABLED.0;
    raw.filter.weight.Anonymous.uint8 = 0;
    assert!(!read(&raw).unwrap().matches_base);
    raw.filter.weight.Anonymous.uint8 = PERMIT_WEIGHT;
    raw.filter.subLayerKey = GUID::zeroed();
    assert!(!read(&raw).unwrap().matches_base);
    raw.filter.subLayerKey = ids::SUBLAYER;
    *raw._provider = GUID::zeroed();
    assert_eq!(read(&raw), None);

    let mut other = dhcp.clone();
    other
        .conditions
        .retain(|c| !matches!(c, Condition::UserId(_)));
    assert!(!observed(&other, &base).matches_base);
    other.conditions.push(Condition::UserId(vec![99]));
    assert!(!observed(&other, &base).matches_base);
}

#[test]
fn same_base_condition_matches_and_rejects_uint64_interface_luids() {
    let expected_key = GUID::from_u128(0x9999_8888_7777_6666_5555_4444_3333_2222);
    let expected_spec = FilterSpec {
        key: expected_key,
        name: "ProxySwitch interface check",
        layer: Layer::V4,
        permit: true,
        hard: false,
        lifetime: Lifetime::Persistent,
        conditions: vec![Condition::LocalInterface(0x0047_0000_0000_0011)],
    };
    let matching_spec = expected_spec.clone();
    let mismatched_spec = FilterSpec {
        conditions: vec![Condition::LocalInterface(0x0047_0000_0000_0012)],
        ..expected_spec.clone()
    };

    assert!(observed(&matching_spec, std::slice::from_ref(&expected_spec)).matches_base);
    assert!(!observed(&mismatched_spec, std::slice::from_ref(&expected_spec)).matches_base);

    let matching_conditions = raw_conditions(&[Condition::LocalInterface(0x0047_0000_0000_0011)]);
    let mut null_uint64_conditions =
        raw_conditions(&[Condition::LocalInterface(0x0047_0000_0000_0011)]);
    null_uint64_conditions.list[0]
        .conditionValue
        .Anonymous
        .uint64 = null_mut();
    let expected_condition = Condition::LocalInterface(0x0047_0000_0000_0011);
    assert!(unsafe { condition_matches_spec(&matching_conditions.list[0], &expected_condition) });
    assert!(!unsafe {
        condition_matches_spec(&null_uint64_conditions.list[0], &expected_condition)
    });
}

#[test]
fn upgrade_removes_every_ports_only_boot_permit_and_preserves_dynamic_filters() {
    let base = base_filters(SVCHOST, DHCP_USER);
    let mut installed: Vec<_> = base.iter().map(|s| observed(s, &base)).collect();
    let mut old_dhcp = by_key(&base, ids::DHCP_V4).clone();
    old_dhcp.key = ids::BOOT_DHCP_V4;
    old_dhcp.lifetime = Lifetime::BootTime;
    old_dhcp.conditions.truncate(3);
    installed.push(observed(&old_dhcp, &base));
    let extra_key = GUID::from_u128(0x61158ec7_bec6_434e_b535_4bab8974cb09);
    old_dhcp.key = extra_key;
    installed.push(observed(&old_dhcp, &base));
    installed.push(observed(&tun_filters(42)[0], &base));
    assert!(!base_complete(&installed));

    let (remove, add) = base_changes(&installed, &base);
    assert_eq!(remove, [ids::BOOT_DHCP_V4, extra_key]);
    assert!(add.is_empty());
    installed.retain(|f| !remove.contains(&f.key));
    assert!(base_complete(&installed));
    assert_eq!(base_changes(&installed, &base), (vec![], vec![]));
}

#[test]
fn dhcp_service_sid_matches_sc_showsid() {
    let output = std::process::Command::new("sc.exe")
        .args(["showsid", "Dhcp"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains(DHCP_SERVICE_SID), "{text}");
}

#[test]
fn dhcp_descriptor_converts_and_bad_sddl_fails() {
    let descriptor = security_descriptor(&format!("D:(A;;CC;;;{DHCP_SERVICE_SID})")).unwrap();
    assert!(descriptor.len() > 20);
    assert!(security_descriptor("D:(A;;CC;;;not-a-sid)").is_err());
}

#[test]
fn app_id_is_the_nt_device_path() {
    let root = std::env::var("SystemRoot").unwrap();
    let id = app_id(&format!(r"{root}\System32\svchost.exe")).unwrap();
    let (units, rest) = id.as_chunks::<2>();
    assert!(rest.is_empty());
    let path = String::from_utf16(
        &units
            .iter()
            .map(|u| u16::from_le_bytes(*u))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let path = path.trim_end_matches('\0').to_lowercase();
    assert!(
        path.starts_with(r"\device\") && path.ends_with(r"\windows\system32\svchost.exe"),
        "{path}"
    );
}

#[test]
fn static_filter_keys_includes_base_and_static_but_skips_dynamic() {
    let extra_persistent = GUID::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888);
    let extra_boot = GUID::from_u128(0x2222_3333_4444_5555_6666_7777_8888_9999);
    let dynamic_tun = GUID::from_u128(0x3333_4444_5555_6666_7777_8888_9999_aaaa);
    let dynamic_hard = GUID::from_u128(0x4444_5555_6666_7777_8888_9999_aaaa_bbbb);
    let installed = vec![
        Installed {
            key: ids::BLOCK_V4,
            layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            flags: FWPM_FILTER_FLAG_PERSISTENT.0,
            is_block: true,
            unrestricted_permit: false,
            matches_base: true,
        },
        Installed {
            key: extra_persistent,
            layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            flags: FWPM_FILTER_FLAG_PERSISTENT.0,
            is_block: false,
            unrestricted_permit: false,
            matches_base: false,
        },
        Installed {
            key: extra_boot,
            layer: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            flags: FWPM_FILTER_FLAG_BOOTTIME.0,
            is_block: false,
            unrestricted_permit: false,
            matches_base: false,
        },
        Installed {
            key: dynamic_tun,
            layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            flags: 0,
            is_block: false,
            unrestricted_permit: false,
            matches_base: false,
        },
        Installed {
            key: dynamic_hard,
            layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            flags: FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0,
            is_block: false,
            unrestricted_permit: false,
            matches_base: false,
        },
    ];
    let keys = static_filter_keys(&installed);
    for base in ids::BASE_FILTERS {
        assert_eq!(keys.iter().filter(|k| **k == base).count(), 1);
    }
    assert!(keys.contains(&extra_persistent));
    assert!(keys.contains(&extra_boot));
    assert!(keys.contains(&ids::BOOT_DHCP_V4));
    assert!(!keys.contains(&dynamic_tun));
    assert!(!keys.contains(&dynamic_hard));
}

#[test]
fn recovery_keeps_dependency_and_access_errors_distinct_from_missing_objects() {
    use windows::Win32::Foundation::{E_ACCESSDENIED, FWP_E_IN_USE};
    assert!(
        allow(
            check(FWP_E_FILTER_NOT_FOUND.0 as u32),
            &[FWP_E_FILTER_NOT_FOUND]
        )
        .is_ok()
    );
    assert_eq!(
        allow(check(FWP_E_IN_USE.0 as u32), &[FWP_E_FILTER_NOT_FOUND])
            .unwrap_err()
            .code(),
        FWP_E_IN_USE
    );
    assert_eq!(check(5).unwrap_err().code(), E_ACCESSDENIED);
}

#[test]
#[ignore = "стенд: wfp"]
fn install_twice_inspect_and_remove_twice() {
    let _stand = on_stand();
    install_base().unwrap();
    install_base().unwrap();
    let installed = inspect().unwrap();
    assert!(base_complete(&installed));
    assert_eq!(installed.len(), ids::BASE_FILTERS.len());
    assert!(policy_state().unwrap().base_complete);
    remove_all().unwrap();
    remove_all().unwrap();
    assert!(inspect().unwrap().is_empty());
    assert!(!policy_state().unwrap().any_objects);
}

#[test]
#[ignore = "стенд: wfp"]
fn dynamic_permits_vanish_with_the_session_and_the_block_stays() {
    let _stand = on_stand();
    install_base().unwrap();
    let engine = std::env::var("PROXYSWITCH_SING_BOX")
        .expect("PROXYSWITCH_SING_BOX: path of sing-box.exe on the stand");
    let session = DynamicSession::open().unwrap();
    let tun = session.add_tun(0x0047_0000_0000_0011).unwrap();
    let transport = session
        .add_transport(
            &engine,
            Ipv4Addr::new(192, 0, 2, 10),
            8080,
            0x0047_0000_0000_0012,
        )
        .unwrap();
    let replaced = session
        .change(
            &[transport],
            &[endpoint_filter(
                "ProxySwitch transport",
                &app_id(&engine).unwrap(),
                TCP,
                Ipv4Addr::new(192, 0, 2, 10),
                8080,
                0x0006_0000_0000_0001,
            )],
        )
        .unwrap();
    let installed: HashSet<GUID> = inspect().unwrap().into_iter().map(|f| f.key).collect();
    assert!(tun.iter().chain(&replaced).all(|k| installed.contains(k)));
    assert!(!installed.contains(&transport));
    drop(session);
    let installed: HashSet<GUID> = inspect().unwrap().into_iter().map(|f| f.key).collect();
    assert!(!tun.iter().chain(&replaced).any(|k| installed.contains(k)));
    assert!(installed.contains(&ids::BLOCK_V4));
    remove_all().unwrap();
}

#[test]
#[ignore = "стенд: wfp"]
fn off_with_a_live_dynamic_session_commits_static_removal_before_returning_partial() {
    let _stand = on_stand();
    install_base().unwrap();
    let session = DynamicSession::open().unwrap();
    let tun = session.add_tun(0x0047_0000_0000_0011).unwrap();
    assert!(remove_all().is_err());
    let left = inspect().unwrap();
    assert!(left.iter().all(|f| tun.contains(&f.key)));
    assert!(!base_complete(&left));
    assert!(policy_state().unwrap().any_objects);
    drop(session);
    remove_all().unwrap();
    remove_all().unwrap();
    assert!(!policy_state().unwrap().any_objects);
}
