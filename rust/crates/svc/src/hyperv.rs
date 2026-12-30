//! Hyper-V outbound isolation rules with the `ProxySwitchSvc-` prefix (plan tasks 2.3 and 3.6).

use crate::commands;
use crate::state::Store;
use std::sync::{Mutex, OnceLock};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, NO_ERROR,
    WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegEnumValueW,
    RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW,
};
use windows::core::{GUID, PCWSTR, PWSTR};

type VerifiedHyperVRuleCache = Mutex<Option<Vec<(String, String)>>>;

static VERIFIED_HYPERV_RULES: OnceLock<VerifiedHyperVRuleCache> = OnceLock::new();

pub const RULE_PREFIX: &str = "ProxySwitchSvc-";
const FIREWALL_CREATORS_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\HyperVVMCreators";
const FIREWALL_HYPERV_RULES_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\HyperVRules";
const DISCOVER_CREATORS: &str = r#"
$ErrorActionPreference = 'Stop'
try { $null = Get-Command Get-NetFirewallHyperVVMSetting -ErrorAction Stop }
catch [System.Management.Automation.CommandNotFoundException] { exit 0 }
Get-NetFirewallHyperVVMSetting -PolicyStore ActiveStore | ForEach-Object { $_.Name }
"#;

const VERIFY_RULE: &str = r#"
$blocks = @($active | Where-Object {
    $r = $_
    $limits = @($r.LocalAddresses; $r.RemoteAddresses; $r.LocalPorts; $r.RemotePorts) |
        Where-Object { $_ -and $_ -notin @('Any','*') }
    [guid]$r.VMCreatorId -eq [guid]$creator -and
        [string]$r.Enabled -eq 'True' -and [string]$r.Action -eq 'Block' -and
        [string]$r.Direction -eq 'Outbound' -and [string]$r.Profiles -eq 'Any' -and
        [string]$r.Protocol -in @('','Any','*','256') -and !$limits -and
        [string]$r.EnforcementStatus -in @('OK','NoApplicablePorts')
})
if ($blocks.Count -eq 0) { throw 'Hyper-V isolation rule is not active for this creator.' }
"#;

pub fn is_owned_rule(name: &str) -> bool {
    name.starts_with(RULE_PREFIX)
}

pub fn rule_name_for_vm(vm_id: &str) -> Option<String> {
    let id = vm_id
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(vm_id);
    GUID::try_from(id).ok()?;
    Some(format!("{RULE_PREFIX}{}", id.to_ascii_lowercase()))
}

struct OpenedRegistryKey(HKEY);

impl Drop for OpenedRegistryKey {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

fn read_registry_value_names(
    root_key: HKEY,
    subkey_path: &str,
) -> Result<Option<Vec<String>>, WIN32_ERROR> {
    let wide_subkey: Vec<u16> = subkey_path.encode_utf16().chain([0]).collect();
    let mut opened_key = HKEY::default();
    let open_status = unsafe {
        RegOpenKeyExW(
            root_key,
            PCWSTR(wide_subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &mut opened_key,
        )
    };
    if open_status == ERROR_FILE_NOT_FOUND || open_status == ERROR_PATH_NOT_FOUND {
        return Ok(None);
    }
    if open_status != NO_ERROR {
        return Err(open_status);
    }
    let key_guard = OpenedRegistryKey(opened_key);
    let mut value_count = 0u32;
    let mut max_name_chars = 0u32;
    let query_status = unsafe {
        RegQueryInfoKeyW(
            key_guard.0,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mut value_count),
            Some(&mut max_name_chars),
            None,
            None,
            None,
        )
    };
    if query_status != NO_ERROR {
        return Err(query_status);
    }
    if value_count == 0 {
        return Ok(Some(Vec::new()));
    }
    let mut name_buffer = vec![0u16; (max_name_chars as usize).saturating_add(2).max(64)];
    let mut value_names = Vec::with_capacity(value_count as usize);
    let mut value_index = 0u32;
    loop {
        let mut name_len = name_buffer.len() as u32;
        let enum_status = unsafe {
            RegEnumValueW(
                key_guard.0,
                value_index,
                Some(PWSTR(name_buffer.as_mut_ptr())),
                &mut name_len,
                None,
                None,
                None,
                None,
            )
        };
        if enum_status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if enum_status == ERROR_MORE_DATA {
            name_buffer.resize(name_buffer.len().saturating_mul(2).max(256), 0);
            continue;
        }
        if enum_status != NO_ERROR {
            return Err(enum_status);
        }
        value_names.push(String::from_utf16_lossy(&name_buffer[..name_len as usize]));
        value_index = value_index.saturating_add(1);
    }
    Ok(Some(value_names))
}

fn discover_vm_rule_names_in_registry(
    root_key: HKEY,
    subkey_path: &str,
) -> Result<Option<Vec<String>>, String> {
    let value_names = match read_registry_value_names(root_key, subkey_path) {
        Ok(None) => return Ok(Some(Vec::new())),
        Ok(Some(names)) => names,
        Err(_) => return Ok(None),
    };
    let mut rule_names = Vec::with_capacity(value_names.len());
    for creator_text in value_names {
        let trimmed_creator = creator_text.trim();
        if trimmed_creator.is_empty() {
            continue;
        }
        let rule_name = rule_name_for_vm(trimmed_creator)
            .ok_or_else(|| "Не удалось распознать идентификатор создателя Hyper-V.".to_owned())?;
        if !rule_names.contains(&rule_name) {
            rule_names.push(rule_name);
        }
    }
    Ok(Some(rule_names))
}

fn has_owned_rules_in_registry(root_key: HKEY, subkey_path: &str) -> Option<bool> {
    match read_registry_value_names(root_key, subkey_path) {
        Ok(None) => Some(false),
        Ok(Some(names)) => Some(names.iter().any(|rule_name| is_owned_rule(rule_name))),
        Err(_) => None,
    }
}

fn discover_vm_rule_names() -> Result<Vec<String>, String> {
    if let Some(registry_rules) =
        discover_vm_rule_names_in_registry(HKEY_LOCAL_MACHINE, FIREWALL_CREATORS_SUBKEY)?
    {
        return Ok(registry_rules);
    }
    let output = commands::powershell_output(DISCOVER_CREATORS)
        .ok_or_else(|| "Не удалось проверить настройки изоляции Hyper-V.".to_owned())?;
    let mut created = Vec::new();
    for line in output.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let name = rule_name_for_vm(line)
            .ok_or_else(|| "Не удалось распознать идентификатор создателя Hyper-V.".to_owned())?;
        if !created.contains(&name) {
            created.push(name);
        }
    }
    Ok(created)
}

fn read_registry_string_values(
    root_key: HKEY,
    subkey_path: &str,
    rule_names: &[String],
) -> Option<Vec<(String, String)>> {
    let wide_subkey: Vec<u16> = subkey_path.encode_utf16().chain([0]).collect();
    let mut opened_key = HKEY::default();
    let open_status = unsafe {
        RegOpenKeyExW(
            root_key,
            PCWSTR(wide_subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &mut opened_key,
        )
    };
    if open_status != NO_ERROR {
        return None;
    }
    let key_guard = OpenedRegistryKey(opened_key);
    let mut pairs = Vec::with_capacity(rule_names.len());
    for name in rule_names {
        let wide_name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let mut value_type = REG_VALUE_TYPE::default();
        let mut byte_len = 0u32;
        let probe = unsafe {
            RegQueryValueExW(
                key_guard.0,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut value_type),
                None,
                Some(&mut byte_len),
            )
        };
        if probe != NO_ERROR || value_type != REG_SZ || byte_len == 0 || !byte_len.is_multiple_of(2)
        {
            return None;
        }
        let mut units = vec![0u16; (byte_len as usize) / 2];
        let mut read_len = byte_len;
        let query = unsafe {
            RegQueryValueExW(
                key_guard.0,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut value_type),
                Some(units.as_mut_ptr().cast()),
                Some(&mut read_len),
            )
        };
        if query != NO_ERROR || value_type != REG_SZ || !read_len.is_multiple_of(2) {
            return None;
        }
        let slice = &units[..(read_len as usize / 2).min(units.len())];
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        pairs.push((name.clone(), String::from_utf16_lossy(&slice[..end])));
    }
    Some(pairs)
}

fn clear_verified_hyperv_cache() {
    if let Some(cache) = VERIFIED_HYPERV_RULES.get() {
        *cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

pub fn install_vm_blocks(store: &Store) -> Result<(), String> {
    let created = discover_vm_rule_names()?;
    if created.is_empty() {
        clear_verified_hyperv_cache();
        return Ok(());
    }
    let already_recorded = {
        let current = store.snapshot();
        created
            .iter()
            .all(|rule| current.hyper_v_rules.contains(rule))
    };
    if already_recorded
        && let Some(live_values) =
            read_registry_string_values(HKEY_LOCAL_MACHINE, FIREWALL_HYPERV_RULES_SUBKEY, &created)
        && VERIFIED_HYPERV_RULES
            .get()
            .and_then(|cache| {
                cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone()
            })
            .is_some_and(|cached| cached == live_values)
    {
        return Ok(());
    }
    if !already_recorded {
        store
            .update(|state| {
                for rule in &created {
                    if !state.hyper_v_rules.contains(rule) {
                        state.hyper_v_rules.push(rule.clone());
                    }
                }
            })
            .map_err(|e| format!("Не удалось сохранить правила Hyper-V: {e}"))?;
    }

    let mut script = String::from("$ErrorActionPreference = 'Stop'\n");
    for rule in &created {
        let vm_guid = &rule[RULE_PREFIX.len()..];
        script.push_str(&format!(
            r#"$creator = '{{{vm_guid}}}'
$name = '{rule}'
$local = @(Get-NetFirewallHyperVRule -PolicyStore PersistentStore | Where-Object Name -eq $name)
if ($local.Count -eq 0) {{
    New-NetFirewallHyperVRule -PolicyStore PersistentStore -Name $name -DisplayName 'Proxy Switch VM isolation' -Direction Outbound -VMCreatorId $creator -Action Block -Enabled True | Out-Null
}}
$active = @(Get-NetFirewallHyperVRule -PolicyStore ActiveStore -Name $name)
{VERIFY_RULE}
"#
        ));
    }
    if !commands::powershell(&script) {
        clear_verified_hyperv_cache();
        return Err("Не удалось подтвердить действующее правило изоляции Hyper-V.".into());
    }

    let verified_snapshot =
        read_registry_string_values(HKEY_LOCAL_MACHINE, FIREWALL_HYPERV_RULES_SUBKEY, &created);
    *VERIFIED_HYPERV_RULES
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = verified_snapshot;

    Ok(())
}

pub fn remove_recorded_vm_blocks(recorded: &[String]) -> Vec<&'static str> {
    clear_verified_hyperv_cache();
    let mut errors = Vec::new();
    let mut quoted_names = Vec::new();
    for name in recorded {
        let is_ours = is_owned_rule(name);
        let quoted_name = commands::quoted(name);
        if !is_ours || quoted_name.is_none() {
            errors.push("удалить правило Hyper-V");
            continue;
        }
        quoted_names.push(quoted_name.unwrap());
    }
    if !quoted_names.is_empty() {
        let names_array = quoted_names.join(", ");
        let script = format!(
            r#"$ErrorActionPreference = 'Stop'
foreach ($name in @({names_array})) {{
    foreach ($owned in @(Get-NetFirewallHyperVRule -PolicyStore PersistentStore | Where-Object Name -eq $name)) {{ $owned | Remove-NetFirewallHyperVRule }}
    if (@(Get-NetFirewallHyperVRule -PolicyStore ActiveStore | Where-Object Name -eq $name).Count) {{ throw 'Hyper-V rule remains active.' }}
}}"#
        );
        if !commands::powershell(&script) {
            errors.push("удалить правило Hyper-V");
        }
    }
    errors.dedup();
    errors
}

pub fn remove_recorded_and_orphaned_vm_blocks(recorded: &[String]) -> Vec<&'static str> {
    clear_verified_hyperv_cache();
    let mut errors = Vec::new();
    let mut quoted_names = Vec::new();
    for name in recorded {
        let is_ours = is_owned_rule(name);
        let quoted_name = commands::quoted(name);
        if !is_ours || quoted_name.is_none() {
            errors.push("удалить правило Hyper-V");
            continue;
        }
        if let Some(valid_literal) = quoted_name {
            quoted_names.push(valid_literal);
        }
    }
    let has_registry_rules =
        has_owned_rules_in_registry(HKEY_LOCAL_MACHINE, FIREWALL_HYPERV_RULES_SUBKEY);
    if quoted_names.is_empty() && has_registry_rules == Some(false) {
        errors.dedup();
        return errors;
    }
    let script = if quoted_names.is_empty() {
        r#"$ErrorActionPreference = 'Stop'
try { $null = Get-Command Get-NetFirewallHyperVRule -ErrorAction Stop }
catch [System.Management.Automation.CommandNotFoundException] { exit 0 }
foreach ($owned in @(Get-NetFirewallHyperVRule -PolicyStore PersistentStore | Where-Object Name -like 'ProxySwitchSvc-*')) { $owned | Remove-NetFirewallHyperVRule }
if (@(Get-NetFirewallHyperVRule -PolicyStore ActiveStore | Where-Object Name -like 'ProxySwitchSvc-*').Count) { throw 'Hyper-V rules remain active.' }"#.to_owned()
    } else {
        let names_array = quoted_names.join(", ");
        format!(
            r#"$ErrorActionPreference = 'Stop'
try {{ $null = Get-Command Get-NetFirewallHyperVRule -ErrorAction Stop }}
catch [System.Management.Automation.CommandNotFoundException] {{ exit 0 }}
$recordedNames = @({names_array})
foreach ($owned in @(Get-NetFirewallHyperVRule -PolicyStore PersistentStore | Where-Object {{ $_.Name -like 'ProxySwitchSvc-*' -or $_.Name -in $recordedNames }})) {{ $owned | Remove-NetFirewallHyperVRule }}
if (@(Get-NetFirewallHyperVRule -PolicyStore ActiveStore | Where-Object {{ $_.Name -like 'ProxySwitchSvc-*' -or $_.Name -in $recordedNames }}).Count) {{ throw 'Hyper-V rules remain active.' }}"#
        )
    };
    if !commands::powershell(&script) {
        errors.push("удалить правило Hyper-V");
    }
    errors.dedup();
    errors
}

pub fn sweep_orphaned_vm_blocks() -> Vec<&'static str> {
    remove_recorded_and_orphaned_vm_blocks(&[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_foreign_hyperv_rules_without_prefix() {
        assert!(is_owned_rule("ProxySwitchSvc-vm1"));
        assert!(!is_owned_rule("Other-vm1"));
        assert_eq!(
            remove_recorded_vm_blocks(&["SomeoneElse-rule".into()]),
            ["удалить правило Hyper-V"]
        );
    }

    #[test]
    fn windows_creator_guids_with_braces_map_to_a_safe_stable_rule_name() {
        let id = "abcdf098-7654-4321-abba-998877665544";
        let name = format!("{RULE_PREFIX}{id}");
        assert_eq!(rule_name_for_vm(id), Some(name.clone()));
        assert_eq!(
            rule_name_for_vm(&format!("{{{}}}", id.to_uppercase())),
            Some(name)
        );
        for invalid in [
            "",
            "{bad}",
            "vm1",
            "');",
            "{abcdf098-7654-4321-abba-998877665544",
        ] {
            assert_eq!(rule_name_for_vm(invalid), None);
        }
    }

    #[test]
    fn verifies_hyperv_rule_scope_with_mocked_objects() {
        // The script contains only synthetic objects and the predicate, no networking cmdlets.
        let base = r#"$ErrorActionPreference = 'Stop'
$creator = '{abcdf098-7654-4321-abba-998877665544}'
$rule = [pscustomobject]@{ VMCreatorId=$creator; Direction='Outbound'; Action='Block'; Enabled='True';
    LocalAddresses='Any'; RemoteAddresses='Any'; LocalPorts='Any'; RemotePorts='Any'; Protocol='Any';
    Profiles='Any'; EnforcementStatus='OK' }
$active = @($rule)
"#;
        for (change, succeeds) in [
            ("", true),
            ("$rule.EnforcementStatus = 'NoApplicablePorts'", true),
            ("$rule.Enabled = 'False'", false),
            ("$rule.RemotePorts = @('443')", false),
            ("$rule.EnforcementStatus = 'PartiallyEnforced'", false),
            ("$active = @()", false),
        ] {
            assert_eq!(
                commands::powershell(&format!("{base}\n{change}\n{VERIFY_RULE}")),
                succeeds,
                "{change}"
            );
        }
    }

    #[test]
    fn registry_discovery_and_rule_detection_avoid_unnecessary_powershell() {
        use windows::Win32::System::Registry::{
            HKEY_CURRENT_USER, KEY_WRITE, REG_SZ, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW,
        };

        struct TempRegistryTree {
            subkey: Vec<u16>,
        }
        impl Drop for TempRegistryTree {
            fn drop(&mut self) {
                unsafe {
                    let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(self.subkey.as_ptr()));
                }
            }
        }

        let base_subkey = format!(r"Software\ProxySwitchHyperVTest-{}", std::process::id());
        let creators_subkey = format!(r"{base_subkey}\HyperVVMCreators");
        let rules_subkey = format!(r"{base_subkey}\HyperVRules");
        let _cleanup = TempRegistryTree {
            subkey: base_subkey.encode_utf16().chain([0]).collect(),
        };

        assert_eq!(
            discover_vm_rule_names_in_registry(HKEY_CURRENT_USER, &creators_subkey),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            has_owned_rules_in_registry(HKEY_CURRENT_USER, &rules_subkey),
            Some(false)
        );

        let create_and_set = |subkey: &str, value_name: &str| {
            let wide_subkey: Vec<u16> = subkey.encode_utf16().chain([0]).collect();
            let wide_name: Vec<u16> = value_name.encode_utf16().chain([0]).collect();
            let wide_payload: Vec<u16> = "v2.33|Active=TRUE|".encode_utf16().chain([0]).collect();
            let mut created_key = HKEY::default();
            unsafe {
                assert_eq!(
                    RegCreateKeyExW(
                        HKEY_CURRENT_USER,
                        PCWSTR(wide_subkey.as_ptr()),
                        Some(0),
                        None,
                        Default::default(),
                        KEY_READ | KEY_WRITE,
                        None,
                        &mut created_key,
                        None,
                    ),
                    NO_ERROR
                );
                let _guard = OpenedRegistryKey(created_key);
                let payload_bytes = std::slice::from_raw_parts(
                    wide_payload.as_ptr().cast::<u8>(),
                    wide_payload.len() * 2,
                );
                assert_eq!(
                    RegSetValueExW(
                        created_key,
                        PCWSTR(wide_name.as_ptr()),
                        Some(0),
                        REG_SZ,
                        Some(payload_bytes),
                    ),
                    NO_ERROR
                );
            }
        };

        create_and_set(&creators_subkey, "{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}");
        assert_eq!(
            discover_vm_rule_names_in_registry(HKEY_CURRENT_USER, &creators_subkey),
            Ok(Some(vec![
                "ProxySwitchSvc-40e0ac32-46a5-438a-a0b2-2b479e8f2e90".to_owned()
            ]))
        );

        create_and_set(
            &rules_subkey,
            "WslCore-Allow-Inbound-ICMPv4-1-40e0ac32-46a5-438a-a0b2-2b479e8f2e90",
        );
        assert_eq!(
            has_owned_rules_in_registry(HKEY_CURRENT_USER, &rules_subkey),
            Some(false)
        );

        create_and_set(
            &rules_subkey,
            "ProxySwitchSvc-40e0ac32-46a5-438a-a0b2-2b479e8f2e90",
        );
        assert_eq!(
            has_owned_rules_in_registry(HKEY_CURRENT_USER, &rules_subkey),
            Some(true)
        );
    }
}
