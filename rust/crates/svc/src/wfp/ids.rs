//! Fixed keys of the ProxySwitch WFP objects. The installer and the standalone Off delete them by
//! these keys without the service (plan, section 3), so a published key never changes.

use windows::core::GUID;

pub const PROVIDER: GUID = GUID::from_u128(0x544a863a_b623_46df_a8b1_e66a206f2787);
pub const SUBLAYER: GUID = GUID::from_u128(0x71159eef_309c_439d_9fa2_abf24689a893);

pub const BLOCK_V4: GUID = GUID::from_u128(0xb6411317_089a_485c_9b5b_24e769850ed3);
pub const BLOCK_V6: GUID = GUID::from_u128(0xc84cfd12_5c56_49dd_9480_d220bcb0a9f9);
pub const LOOPBACK_V4: GUID = GUID::from_u128(0x032ed0ec_c13c_4f9b_a1fd_bf60d67be1f4);
pub const LOOPBACK_V6: GUID = GUID::from_u128(0x938dfe07_f93c_40e5_9ddd_15a5bf5425ac);
pub const DHCP_V4: GUID = GUID::from_u128(0x048c67ba_f742_4433_8a26_8fc7a1c0848b);

pub const BOOT_BLOCK_V4: GUID = GUID::from_u128(0x22c6a13e_73d1_45dc_94f5_dd2566ab868e);
pub const BOOT_BLOCK_V6: GUID = GUID::from_u128(0xaf3ba0b9_a908_43e6_ad1a_e48dc7cfc082);
pub const BOOT_LOOPBACK_V4: GUID = GUID::from_u128(0x8274458a_7e06_4633_8108_8bf726080b54);
pub const BOOT_LOOPBACK_V6: GUID = GUID::from_u128(0xb633b8ab_ec48_465b_af37_424ecc31199e);
/// Retired ports-only DHCP permit. Remove it when upgrading an existing policy.
pub const BOOT_DHCP_V4: GUID = GUID::from_u128(0x66f92c05_9c69_44ca_b30f_9bb6c668e25b);
/// Nonpersistent, non-dynamic permits for an explicit Off in the current BFE lifetime.
pub const PAUSE_V4: GUID = GUID::from_u128(0x842fc634_4eca_4604_8994_c1d0770bdc67);
pub const PAUSE_V6: GUID = GUID::from_u128(0x26475dcb_0172_4958_8cb3_b3895cfdc5f0);
pub const PAUSE_FILTERS: [GUID; 2] = [PAUSE_V4, PAUSE_V6];

/// The persistent and boot-time filters, in the order of `base_filters`.
pub const BASE_FILTERS: [GUID; 9] = [
    BLOCK_V4,
    BLOCK_V6,
    LOOPBACK_V4,
    LOOPBACK_V6,
    DHCP_V4,
    BOOT_BLOCK_V4,
    BOOT_BLOCK_V6,
    BOOT_LOOPBACK_V4,
    BOOT_LOOPBACK_V6,
];
