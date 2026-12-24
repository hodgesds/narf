// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! API77 MVM WoWLAN/D3 wire contract.
//!
//! Mirrors Linux `mvm/d3.c` (`__iwl_mvm_suspend`, `iwl_mvm_get_wowlan_config`,
//! `iwl_mvm_wowlan_config`, `iwl_mvm_wowlan_config_rsc_tsc`,
//! `iwl_mvm_send_patterns`, `iwl_mvm_wait_d3_notif`,
//! `iwl_mvm_parse_wowlan_info_notif_v1`, `iwl_mvm_query_wakeup_reasons`),
//! `iwl_mvm_wowlan_config_key_params` (KEK/KCK material),
//! `iwl_mvm_setup_connection_keep` (firmware GTK rekeys),
//! `mvm/offloading.c::iwl_mvm_send_proto_offload`, `fw/api/d3.h` and
//! `fw/api/offload.h`. Only the exact command/notification versions that the
//! installed 22000/API77 images advertise are admitted; every other version
//! is refused instead of guessed.
//!
//! Those images set `IWL_UCODE_TLV_CAPA_CNSLDTD_D3_D0_IMG` (capability 17):
//! the runtime image is also the D3 image, so Linux never loads a separate
//! `IWL_UCODE_WOWLAN` image (`iwl_mvm_switch_to_d3` only runs for
//! non-unified images) and neither does NARF. A firmware without that bit
//! is refused.
use super::boot_context::{put16, put32};
use super::firmware_api::FirmwareApi;
use alloc::vec::Vec;
use narf_wireless::{WowlanConfig, WowlanSupport};
use zeroize::Zeroizing;

/// Narrow LONG_GROUP opcodes (`fw/api/commands.h`).
pub(super) const D3_CONFIG_CMD: u8 = 0xd3;
pub(super) const PROT_OFFLOAD_CONFIG_CMD: u8 = 0xd4;
pub(super) const WOWLAN_PATTERNS: u8 = 0xe0;
pub(super) const WOWLAN_CONFIGURATION: u8 = 0xe1;
pub(super) const WOWLAN_TSC_RSC_PARAM: u8 = 0xe2;
pub(super) const WOWLAN_KEK_KCK_MATERIAL: u8 = 0xe4;
pub(super) const SCAN_OFFLOAD_UPDATE_PROFILES_CMD: u8 = 0x6e;
pub(super) const D0I3_END_CMD: u8 = 0xed;
/// `PROT_OFFLOAD_GROUP` notifications (`fw/api/offload.h`).
pub(super) const PROT_OFFLOAD_GROUP: u8 = 0xb;
pub(super) const WOWLAN_WAKE_PKT_NOTIFICATION: u8 = 0xfc;
pub(super) const WOWLAN_INFO_NOTIFICATION: u8 = 0xfd;
pub(super) const D3_END_NOTIFICATION: u8 = 0xfe;

const CAPA_CNSLDTD_D3_D0_IMG: usize = 17;
const CAPA_D0I3_END_FIRST: usize = 41;
const CAPA_OFFLOAD_BTM_SUPPORT: usize = 113;
const API_WOWLAN_TCP_SYN_WAKE: usize = 53;
const FLAGS_NEW_NSOFFL_SMALL: u32 = 1 << 15;
const FLAGS_NEW_NSOFFL_LARGE: u32 = 1 << 16;

/// `IWL_WOWLAN_MAX_PATTERNS` / `IWL_WOWLAN_{MIN,MAX}_PATTERN_LEN`.
pub(super) const MAX_PATTERNS: usize = 20;
pub(super) const MIN_PATTERN_LEN: usize = 16;
pub(super) const MAX_PATTERN_LEN: usize = 128;

/// `enum iwl_wowlan_wakeup_filters`.
pub(super) mod filter {
    pub const MAGIC_PACKET: u32 = 1 << 0;
    pub const PATTERN_MATCH: u32 = 1 << 1;
    pub const BEACON_MISS: u32 = 1 << 2;
    pub const LINK_CHANGE: u32 = 1 << 3;
    pub const GTK_REKEY_FAIL: u32 = 1 << 4;
}
/// `enum iwl_wowlan_flags`.
mod flags {
    pub const IS_11W_ASSOC: u8 = 1 << 0;
    pub const ENABLE_L3_FILTERING: u8 = 1 << 1;
    pub const ENABLE_NBNS_FILTERING: u8 = 1 << 2;
    pub const ENABLE_DHCP_FILTERING: u8 = 1 << 3;
}
/// `enum iwl_wowlan_wakeup_reason`.
pub(super) mod reason {
    pub const MAGIC_PACKET: u32 = 1 << 0;
    pub const PATTERN: u32 = 1 << 1;
    pub const MISSED_BEACON: u32 = 1 << 2;
    pub const DEAUTH: u32 = 1 << 3;
    pub const GTK_REKEY_FAILURE: u32 = 1 << 4;
    pub const RFKILL_DEASSERTED: u32 = 1 << 5;
    pub const UCODE_ERROR: u32 = 1 << 6;
    pub const EAPOL_REQUEST: u32 = 1 << 7;
    pub const FOUR_WAY_HANDSHAKE: u32 = 1 << 8;
    pub const UNPROTECTED_DEAUTH: u32 = 1 << 17;
    pub const TCP_SYN: u32 = 0xf << 18;
    /// `IWL_WOWLAN_WAKEUP_REASON_HAS_WAKEUP_PKT`.
    pub const HAS_WAKE_PACKET: u32 = MAGIC_PACKET | PATTERN | TCP_SYN;
}
/// `IWL_D0I3_RESET_REQUIRE`.
const D0I3_RESET_REQUIRE: u32 = 1 << 0;
/// `IWL_MCAST_KEY_MAP_INVALID`.
const MCAST_KEY_MAP_INVALID: u8 = 0xff;

/// Exact admitted D3 command surface of one parsed firmware.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct D3Api {
    /// `IWL_UCODE_TLV_CAPA_OFFLOAD_BTM_SUPPORT`: Linux sets
    /// `IWL_D3_PROTO_OFFLOAD_BTM` whenever firmware advertises it.
    pub btm: bool,
    /// WOWLAN_KEK_KCK_MATERIAL v4 (`iwl_wowlan_kek_kck_material_cmd_v4`):
    /// GTK rekey offload. Linux also sends v2/v3; NARF admits only the
    /// version every installed API77 image advertises. Version >= 3 is
    /// Linux's `WIPHY_FLAG_SUPPORTS_EXT_KEK_KCK` condition.
    pub rekey: bool,
    /// `iwl_umac_scan_get_max_profiles`: 8 with SCAN_OFFLOAD_UPDATE_PROFILES
    /// v3+, else 11; also `wowlan.max_nd_match_sets` (net-detect).
    pub nd_profiles: u8,
}

impl D3Api {
    /// Admit only the 22000/API77 unified-image notification-based flow:
    /// WOWLAN_CONFIGURATION v6, WOWLAN_PATTERNS v3 (TCP-SYN-wake layout),
    /// WOWLAN_TSC_RSC_PARAM v5, PROT_OFFLOAD_CONFIG v4 (large NS layout),
    /// D3_CONFIG v4, D0I3_END_FIRST and WOWLAN_INFO v1 / WAKE_PKT v1 /
    /// D3_END v1. Linux would
    /// fall back to WOWLAN_GET_STATUSES or older layouts for other images;
    /// those are not implemented and fail closed here.
    pub(super) fn admit(api: &FirmwareApi<'_>) -> Result<Self, &'static str> {
        if !api.has_capability(CAPA_CNSLDTD_D3_D0_IMG) {
            return Err("MVM WoWLAN requires the consolidated D3/D0 image");
        }
        // Every installed API77 image sets D0I3_END_FIRST; the 22000 resume
        // then starts with D0I3_END_CMD (`iwl_mvm_resume_firmware`). The
        // doorbell/late-D0I3_END variants are not implemented.
        if !api.has_capability(CAPA_D0I3_END_FIRST) {
            return Err("MVM WoWLAN requires D0I3_END_FIRST resume");
        }
        let exact = |command, version| api.command_version(0, command) == Some(version);
        if !exact(WOWLAN_CONFIGURATION, 6) {
            return Err("MVM WoWLAN configuration version not admitted");
        }
        if !exact(WOWLAN_PATTERNS, 3)
            || api.api_changes[API_WOWLAN_TCP_SYN_WAKE / 32] & (1 << (API_WOWLAN_TCP_SYN_WAKE % 32))
                == 0
        {
            return Err("MVM WoWLAN pattern version not admitted");
        }
        if !exact(WOWLAN_TSC_RSC_PARAM, 5) {
            return Err("MVM WoWLAN RSC/TSC version not admitted");
        }
        if !exact(PROT_OFFLOAD_CONFIG_CMD, 4)
            || api.flags & FLAGS_NEW_NSOFFL_LARGE == 0
            || api.flags & FLAGS_NEW_NSOFFL_SMALL != 0
        {
            return Err("MVM WoWLAN protocol offload version not admitted");
        }
        if !exact(D3_CONFIG_CMD, 4) {
            return Err("MVM D3 configuration version not admitted");
        }
        // `iwl_mvm_d3_resume_notif_based`: all three notifications present.
        let notif = |command| api.versions(PROT_OFFLOAD_GROUP, command).map(|v| v.1);
        if notif(WOWLAN_INFO_NOTIFICATION) != Some(1)
            || notif(WOWLAN_WAKE_PKT_NOTIFICATION) != Some(1)
            || notif(D3_END_NOTIFICATION) != Some(1)
        {
            return Err("MVM WoWLAN resume notification versions not admitted");
        }
        Ok(Self {
            btm: api.has_capability(CAPA_OFFLOAD_BTM_SUPPORT),
            rekey: exact(WOWLAN_KEK_KCK_MATERIAL, 4),
            nd_profiles: match api.command_version(0, SCAN_OFFLOAD_UPDATE_PROFILES_CMD) {
                Some(version) if version != 99 && version >= 3 => 8,
                _ => 11,
            },
        })
    }
}

/// `mvm/mac80211.c::iwl_mvm_mac_setup_register` limits, narrowed to the
/// triggers whose complete NARF path exists: disconnect, magic packet,
/// bitmask patterns and, with KEK/KCK v4, GTK rekey offload
/// (`WIPHY_WOWLAN_SUPPORTS_GTK_REKEY`) and its failure trigger. Linux's
/// `max_pkt_offset` stays zero. Net-detect advertises
/// `max_nd_match_sets = iwl_umac_scan_get_max_profiles` and
/// `NL80211_FEATURE_ND_RANDOM_MAC_ADDR` (set unconditionally by mvm). The
/// EAP-identity, 4-way and RF-kill triggers have no field in the shared
/// WoWLAN contract and stay unadvertised.
pub(super) const fn support(api: &D3Api) -> WowlanSupport {
    WowlanSupport {
        disconnect: true,
        magic_packet: true,
        gtk_rekey: api.rekey,
        gtk_rekey_failure: api.rekey,
        max_patterns: MAX_PATTERNS as u8,
        min_pattern_len: MIN_PATTERN_LEN as u8,
        max_pattern_len: MAX_PATTERN_LEN as u16,
        max_packet_offset: 0,
        net_detect_max_match_sets: api.nd_profiles,
        net_detect_random_mac: true,
    }
}

/// One firmware bitmask pattern (`struct iwl_wowlan_pattern_v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Pattern {
    pub mask: Vec<u8>,
    pub bytes: Vec<u8>,
}

/// The validated cfg80211 request this firmware programs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Wake {
    pub disconnect: bool,
    pub magic_packet: bool,
    pub gtk_rekey_failure: bool,
    pub patterns: Vec<Pattern>,
    /// An external supplicant's `set_rekey_data` material for the current
    /// BSS; the in-driver supplicant supplies its own PTK instead.
    pub rekey: Option<alloc::boxed::Box<RekeyMaterial>>,
    /// The interface addresses for ARP/NS offload at suspend time.
    pub addresses: HostAddresses,
    /// `wowlan->nd_config`, used only when no AP station exists.
    pub net_detect: Option<alloc::boxed::Box<narf_wireless::NetDetectConfig>>,
}

/// The addresses mac80211 hands mvm for protocol offload:
/// `vif->cfg.arp_addr_list` (the netdev's IPv4 addresses, `ieee80211_ifa_changed`)
/// and `iwl_mvm_ipv6_addr_change` (the inet6 device's addresses with their
/// `IFA_F_TENTATIVE` bit, at most `IWL_PROTO_OFFLOAD_NUM_IPV6_ADDRS_MAX`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct HostAddresses {
    /// `arp_addr_list[0]`, network byte order.
    pub ipv4: Option<[u8; 4]>,
    /// Address and tentative (DAD not complete, or failed).
    pub ipv6: Vec<([u8; 16], bool)>,
}

impl HostAddresses {
    /// The current narf_net addresses of `name`: the primary IPv4 address
    /// (the interface record, else the first `ifaddr` entry), then its IPv6
    /// registry in order. A DAD-failed (`Invalid`) address is tentative, as
    /// Linux keeps `IFA_F_TENTATIVE | IFA_F_DADFAILED` set.
    #[cfg(feature = "builtin")]
    pub(super) fn of_interface(name: &str) -> Self {
        let primary = narf_net::iface::lookup(name)
            .map(|entry| entry.ipv4)
            .filter(|ip| *ip != [0; 4]);
        let ipv4 =
            primary.or_else(|| narf_net::ifaddr::iface_primary_addr(name).map(|addr| addr.addr.0));
        let ipv6 = narf_net::ipv6::addrs::list_iface(name)
            .into_iter()
            .take(PROTO_OFFLOAD_IPV6_MAX)
            .map(|addr| {
                use narf_net::ipv6::addrs::AddrState;
                let tentative = matches!(
                    addr.state,
                    AddrState::Tentative | AddrState::Duplicate | AddrState::Invalid
                );
                (addr.addr, tentative)
            })
            .collect();
        Self { ipv4, ipv6 }
    }
}

/// `IWL_PROTO_OFFLOAD_NUM_IPV6_ADDRS_MAX` (= `_V3L`) and `_NUM_NS_CONFIG_V3L`.
const PROTO_OFFLOAD_IPV6_MAX: usize = 12;
const PROTO_OFFLOAD_NS_CONFIGS: usize = 4;
/// `enum iwl_proto_offloads`.
mod proto {
    pub const OFFLOAD_ARP: u32 = 1 << 0;
    pub const OFFLOAD_NS: u32 = 1 << 1;
    pub const IPV4_VALID: u32 = 1 << 2;
    pub const IPV6_VALID: u32 = 1 << 3;
    pub const OFFLOAD_BTM: u32 = 1 << 4;
}

impl Wake {
    /// Re-validate a shared configuration against [`support`]; nl80211
    /// already applied the same limits, but the driver never trusts them.
    pub(super) fn from_config(config: &WowlanConfig, api: &D3Api) -> Result<Self, &'static str> {
        if config.gtk_rekey_failure && !api.rekey {
            return Err("MVM WoWLAN trigger not advertised");
        }
        if let Some(detect) = &config.net_detect {
            // No net-detect profiles: `WIPHY_WOWLAN_NET_DETECT` unset.
            if api.nd_profiles == 0
                || detect.matches.len() > usize::from(api.nd_profiles)
                || detect.plans.is_empty()
                || detect.plans.len() > 2
            {
                return Err("MVM WoWLAN net-detect outside firmware limits");
            }
        }
        if config.patterns.len() > MAX_PATTERNS {
            return Err("MVM WoWLAN pattern count exceeds firmware limit");
        }
        let mut patterns = Vec::with_capacity(config.patterns.len());
        for pattern in &config.patterns {
            let len = pattern.pattern.len();
            if !(MIN_PATTERN_LEN..=MAX_PATTERN_LEN).contains(&len)
                || pattern.mask.len() != len.div_ceil(8)
                || pattern.offset != 0
            {
                return Err("MVM WoWLAN pattern outside firmware limits");
            }
            patterns.push(Pattern {
                mask: pattern.mask.clone(),
                bytes: pattern.pattern.clone(),
            });
        }
        if !config.disconnect
            && !config.magic_packet
            && !config.gtk_rekey_failure
            && config.net_detect.is_none()
            && patterns.is_empty()
        {
            return Err("MVM WoWLAN configuration has no trigger");
        }
        Ok(Self {
            disconnect: config.disconnect,
            magic_packet: config.magic_packet,
            gtk_rekey_failure: config.gtk_rekey_failure,
            patterns,
            rekey: None,
            addresses: HostAddresses::default(),
            net_detect: config.net_detect.clone().map(alloc::boxed::Box::new),
        })
    }

    /// `iwl_mvm_get_wowlan_config` wakeup filter.
    pub(super) fn filter(&self) -> u32 {
        let mut value = 0;
        if self.disconnect {
            value |= filter::BEACON_MISS | filter::LINK_CHANGE;
        }
        if self.magic_packet {
            value |= filter::MAGIC_PACKET;
        }
        if self.gtk_rekey_failure {
            value |= filter::GTK_REKEY_FAIL;
        }
        if !self.patterns.is_empty() {
            value |= filter::PATTERN_MATCH;
        }
        value
    }
}

/// Facts of the associated station that WOWLAN_CONFIGURATION carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Station {
    pub sta_id: u8,
    pub ht: bool,
    pub mfp: bool,
    /// Next QoS sequence number per TID (mac80211 `tid_data[].seq_number`).
    pub next_qos_seq: [u16; 8],
}

/// `struct iwl_wowlan_config_cmd_v6` (WOWLAN_CONFIG_API_S_VER_6). Version 6
/// leaves `non_qos_seq` reserved; version < 7 carries `qos_seq` as the last
/// used value (`iwl_mvm_set_wowlan_qos_seq`). TID 0 is the offload TID.
pub(super) fn configuration_v6(wake: &Wake, station: &Station) -> [u8; 28] {
    let mut bytes = [0; 28];
    put32(&mut bytes, 0, wake.filter());
    for (tid, next) in station.next_qos_seq.iter().enumerate() {
        put16(&mut bytes, 6 + 2 * tid, next.wrapping_sub(0x10));
    }
    bytes[22] = 0; // wowlan_ba_teardown_tids (Linux TODO)
    bytes[23] = station.ht as u8;
    bytes[24] = 0; // offloading_tid
    bytes[25] = flags::ENABLE_L3_FILTERING
        | flags::ENABLE_NBNS_FILTERING
        | flags::ENABLE_DHCP_FILTERING
        | if station.mfp { flags::IS_11W_ASSOC } else { 0 };
    bytes[26] = station.sta_id;
    bytes
}

/// `struct iwl_wowlan_pattern_v2` size: type + 3 reserved + union (148).
const PATTERN_V2: usize = 152;

/// `iwl_mvm_send_patterns` with `struct iwl_wowlan_patterns_cmd` v3. `None`
/// means no command is sent, exactly as Linux returns early.
pub(super) fn patterns_v3(sta_id: u8, patterns: &[Pattern]) -> Option<Vec<u8>> {
    if patterns.is_empty() {
        return None;
    }
    let mut bytes = alloc::vec![0; 4 + patterns.len() * PATTERN_V2];
    bytes[0] = patterns.len() as u8;
    bytes[1] = sta_id;
    for (index, pattern) in patterns.iter().enumerate() {
        let base = 4 + index * PATTERN_V2;
        bytes[base] = 0; // WOWLAN_PATTERN_TYPE_BITMASK
        let body = base + 4;
        bytes[body..body + pattern.mask.len()].copy_from_slice(&pattern.mask);
        bytes[body + 16..body + 16 + pattern.bytes.len()].copy_from_slice(&pattern.bytes);
        bytes[body + 144] = pattern.mask.len() as u8;
        bytes[body + 145] = pattern.bytes.len() as u8;
    }
    Some(bytes)
}

/// Host RX replay state handed to firmware for D3.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Counters {
    /// Highest accepted PTK PN per TID (`ucast_rsc`).
    pub ptk: Option<[u64; 8]>,
    /// Up to two installed GTKs: key index and highest accepted PN per TID.
    pub gtks: Vec<(u8, [u64; 8])>,
}

/// `struct iwl_wowlan_rsc_tsc_params_cmd` (ALL_TSC_RSC_API_S_VER_5), filled
/// like `iwl_mvm_wowlan_get_rsc_v5_data`. `None` mirrors Linux skipping the
/// command when no PTK/GTK has an RSC (`have_rsc`).
pub(super) fn rsc_tsc_v5(
    sta_id: u8,
    counters: &Counters,
) -> Result<Option<[u8; 200]>, &'static str> {
    if counters.ptk.is_none() && counters.gtks.is_empty() {
        return Ok(None);
    }
    if counters.gtks.len() > 2 {
        return Err("MVM WoWLAN more than two GTKs");
    }
    let mut bytes = [0; 200];
    if let Some(ptk) = counters.ptk {
        for (tid, pn) in ptk.iter().enumerate() {
            put64(&mut bytes, tid * 8, *pn);
        }
    }
    bytes[196..200].fill(MCAST_KEY_MAP_INVALID);
    for (slot, (id, pns)) in counters.gtks.iter().enumerate() {
        if *id > 3 || counters.gtks[..slot].iter().any(|(other, _)| other == id) {
            return Err("MVM WoWLAN GTK index invalid");
        }
        for (tid, pn) in pns.iter().enumerate() {
            put64(&mut bytes, 64 + slot * 64 + tid * 8, *pn);
        }
        bytes[196 + usize::from(*id)] = slot as u8;
    }
    put32(&mut bytes, 192, u32::from(sta_id));
    Ok(Some(bytes))
}

/// `iwl_mvm_send_proto_offload(disable_offloading = false, offload_ns =
/// true)` with `struct iwl_proto_offload_cmd_v4`
/// (PROT_OFFLOAD_CONFIG_CMD_DB_S_VER_4, the NEW_NSOFFL_LARGE layout): sta_id,
/// common {enabled, remote_ipv4, host_ipv4 (BE), arp_mac, reserved},
/// num_valid_ipv6_addrs, 12 `iwl_targ_addr` {addr, config_num} and 4
/// `iwl_ns_config` {source, dest (solicited-node), target_mac, reserved}.
/// Tentative addresses are skipped (RFC 4862) but, exactly as Linux, keep
/// their target slot index; addresses sharing a solicited-node group share
/// one NS configuration.
pub(super) fn proto_offload_v4(
    sta_id: u8,
    api: &D3Api,
    mac: [u8; 6],
    addresses: &HostAddresses,
) -> Vec<u8> {
    const TARGETS: usize = 28;
    const NS: usize = TARGETS + PROTO_OFFLOAD_IPV6_MAX * 20;
    let mut bytes = alloc::vec![0; NS + PROTO_OFFLOAD_NS_CONFIGS * 40];
    put32(&mut bytes, 0, u32::from(sta_id));
    let mut enabled = 0;
    let (mut index, mut configs, mut skipped) = (0, 0, 0);
    while index < addresses.ipv6.len()
        && index < PROTO_OFFLOAD_IPV6_MAX
        && configs < PROTO_OFFLOAD_NS_CONFIGS
    {
        let (address, tentative) = addresses.ipv6[index];
        if tentative {
            skipped += 1;
            index += 1;
            continue;
        }
        // addrconf_addr_solict_mult: ff02::1:ffXX:XXXX.
        let mut solicited = [0; 16];
        solicited[..2].copy_from_slice(&[0xff, 0x02]);
        solicited[11..13].copy_from_slice(&[0x01, 0xff]);
        solicited[13..].copy_from_slice(&address[13..]);
        let config = (0..configs)
            .find(|&j| bytes[NS + j * 40 + 16..NS + j * 40 + 32] == solicited)
            .unwrap_or(configs);
        if config == configs {
            configs += 1;
        }
        let target = TARGETS + index * 20;
        bytes[target..target + 16].copy_from_slice(&address);
        put32(&mut bytes, target + 16, config as u32);
        let ns = NS + config * 40;
        bytes[ns + 16..ns + 32].copy_from_slice(&solicited);
        bytes[ns + 32..ns + 38].copy_from_slice(&mac);
        index += 1;
    }
    if addresses.ipv6.len() > skipped {
        enabled |= proto::IPV6_VALID | proto::OFFLOAD_NS;
    }
    put32(&mut bytes, 24, (index - skipped) as u32);
    if let Some(ipv4) = addresses.ipv4 {
        enabled |= proto::OFFLOAD_ARP | proto::IPV4_VALID;
        bytes[12..16].copy_from_slice(&ipv4);
        bytes[16..22].copy_from_slice(&mac);
    }
    if api.btm {
        enabled |= proto::OFFLOAD_BTM;
    }
    put32(&mut bytes, 4, enabled);
    bytes
}

/// `mvmvif->rekey_data` (`iwl_mvm_set_rekey_data`) plus the installed key
/// ciphers `iwl_mvm_wowlan_gtk_type_iter` reports: everything
/// WOWLAN_KEK_KCK_MATERIAL carries. Never printed; zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct RekeyMaterial {
    kck: Zeroizing<[u8; 32]>,
    kck_len: u8,
    kek: Zeroizing<[u8; 32]>,
    kek_len: u8,
    /// Last accepted EAPOL-Key replay counter (host order; firmware LE64).
    pub replay: u64,
    /// `data->akm & 0xff` (AKM suite type, 0 when unknown).
    pub akm: u8,
    /// `STA_KEY_FLG_*` cipher of the installed GTK, IGTK (0: none).
    pub gtk_cipher: u32,
    pub igtk_cipher: u32,
}

impl core::fmt::Debug for RekeyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RekeyMaterial")
            .field("kck_len", &self.kck_len)
            .field("kek_len", &self.kek_len)
            .field("akm", &self.akm)
            .finish_non_exhaustive()
    }
}

impl RekeyMaterial {
    /// KEK 16/32 and KCK 16/24/32 octets (`IWL_K{C,E}K_MAX_SIZE` = 32).
    pub(super) fn new(kck: &[u8], kek: &[u8], replay: u64, akm: u8) -> Option<Self> {
        if !matches!(kck.len(), 16 | 24 | 32) || !matches!(kek.len(), 16 | 32) {
            return None;
        }
        let mut material = Self {
            kck: Zeroizing::new([0; 32]),
            kck_len: kck.len() as u8,
            kek: Zeroizing::new([0; 32]),
            kek_len: kek.len() as u8,
            replay,
            akm,
            gtk_cipher: 0,
            igtk_cipher: 0,
        };
        material.kck[..kck.len()].copy_from_slice(kck);
        material.kek[..kek.len()].copy_from_slice(kek);
        Some(material)
    }
    /// An external supplicant's `cfg80211_gtk_rekey_data`: the replay
    /// counter arrives big-endian (`be64_to_cpup`), the AKM as a suite.
    pub(super) fn from_nl80211(data: &narf_wireless::GtkRekeyMaterial) -> Option<Self> {
        Self::new(
            data.kck(),
            data.kek(),
            u64::from_be_bytes(data.replay_counter),
            data.akm.map_or(0, |akm| akm as u8),
        )
    }
}

/// `STA_KEY_FLG_*` for `iwl_mvm_wowlan_gtk_type_iter`: CCMP and AES-CMAC are
/// CCM (2), GCMP/GCMP-256 and BIP-GMAC-128/256 GCMP (5); others none.
pub(super) fn key_type_cipher(suite: u8) -> u32 {
    use narf_wireless::rsn::*;
    match suite {
        CIPHER_CCMP_128 | CIPHER_BIP_CMAC_128 | CIPHER_BIP_CMAC_256 => 2,
        CIPHER_GCMP_128 | CIPHER_GCMP_256 | CIPHER_BIP_GMAC_128 | CIPHER_BIP_GMAC_256 => 5,
        CIPHER_TKIP => 3,
        _ => 0,
    }
}

/// `struct iwl_wowlan_kek_kck_material_cmd_v4` (KEK_KCK_MATERIAL_API_S_VER_4,
/// 96 octets): sta_id, kck[32], kek[32], kck_len, kek_len, replay_ctr (LE64),
/// akm, gtk_cipher, igtk_cipher, bigtk_cipher (no BIGTK: zero).
pub(super) fn kek_kck_material_v4(sta_id: u8, material: &RekeyMaterial) -> Zeroizing<[u8; 96]> {
    let mut bytes = Zeroizing::new([0; 96]);
    put32(&mut bytes[..], 0, u32::from(sta_id));
    bytes[4..36].copy_from_slice(&material.kck[..]);
    bytes[36..68].copy_from_slice(&material.kek[..]);
    put16(&mut bytes[..], 68, u16::from(material.kck_len));
    put16(&mut bytes[..], 70, u16::from(material.kek_len));
    put64(&mut bytes[..], 72, material.replay);
    put32(&mut bytes[..], 80, u32::from(material.akm));
    put32(&mut bytes[..], 84, material.gtk_cipher);
    put32(&mut bytes[..], 88, material.igtk_cipher);
    bytes
}

/// `struct iwl_d3_manager_config` (D3_MANAGER_CONFIG_CMD_S_VER_4): Linux's
/// ten-second minimum sleep, no debug wake flags, no host timer.
pub(super) fn d3_config() -> [u8; 12] {
    let mut bytes = [0; 12];
    put32(&mut bytes, 0, 10 * 1000 * 1000);
    bytes
}

/// One GTK reported back by firmware (`iwl_mvm_convert_gtk_v3`).
pub(super) struct ReportedGtk {
    pub id: u8,
    pub len: u8,
    pub flags: u8,
    pub key: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for ReportedGtk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReportedGtk")
            .field("id", &self.id)
            .field("len", &self.len)
            .field("key", &"[redacted]")
            .finish()
    }
}

/// Converted `struct iwl_wowlan_info_notif_v1` (`iwl_wowlan_status_data`).
#[derive(Debug, Default)]
pub(super) struct WakeStatus {
    pub reasons: u32,
    pub pattern_number: u16,
    /// Last QoS sequence number firmware used per TID.
    pub qos_seq: [u16; 8],
    pub gtk_rekeys: u32,
    pub replay_counter: u64,
    pub received_beacons: u32,
    pub wake_packet_length: u32,
    pub tid_tear_down: u8,
    pub station_id: u8,
    /// PTK RX PN per TID from `gtk[0].sc.ucast_rsc`.
    pub ptk_rx: [u64; 8],
    /// GTK RX PN per TID, keyed by AP key index (`mcast_key_id_map`).
    pub gtk_rx: Vec<(u8, [u64; 8])>,
    pub gtks: Vec<ReportedGtk>,
    /// `iwl_mvm_convert_igtk` of `igtk[0]`.
    pub igtk: Option<ReportedIgtk>,
    /// WOWLAN_INFO v5+: the TID firmware transmitted on (`qos_seq[tid]`
    /// is then the only valid counter); 0 for older versions.
    pub tid_offloaded_tx: u8,
    /// A BIGTK with key material was reported (v3+).
    pub new_bigtk: bool,
    /// `num_mlo_link_keys` (v5+).
    pub mlo_keys: u8,
    /// The `mlo_gtks` entries (mld `iwl_mld_convert_mlo_keys`, at most
    /// `WOWLAN_MAX_MLO_KEYS`).
    pub mlo_gtks: Vec<MloGtk>,
}

/// One `struct iwl_wowlan_mlo_gtk`: a further link's rekeyed group key
/// (`enum iwl_wowlan_mlo_gtk_flag`: key id, spec link id, key type).
pub(super) struct MloGtk {
    pub link_id: u8,
    /// `enum iwl_wowlan_mlo_gtk_type`: GTK 0, IGTK 1, BIGTK 2.
    pub kind: u8,
    pub id: u8,
    pub key: Zeroizing<[u8; 32]>,
    /// The little-endian six-octet PN.
    pub pn: u64,
}

impl core::fmt::Debug for MloGtk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MloGtk")
            .field("link_id", &self.link_id)
            .field("kind", &self.kind)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The IGTK firmware reports (`struct iwl_multicast_key_data`): key index
/// 4/5 and the IPN converted from its little-endian six octets.
pub(super) struct ReportedIgtk {
    pub id: u16,
    pub len: u8,
    pub ipn: u64,
    pub key: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for ReportedIgtk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReportedIgtk")
            .field("id", &self.id)
            .field("len", &self.len)
            .field("key", &"[redacted]")
            .finish()
    }
}

/// `sizeof(struct iwl_wowlan_info_notif_v1)`.
pub(super) const INFO_V1_LEN: usize = 624;
const GTK_STATUS_V3: usize = 244;

/// `iwl_mvm_parse_wowlan_info_notif_v1`: a short notification is invalid.
pub(super) fn parse_info_v1(bytes: &[u8]) -> Result<WakeStatus, &'static str> {
    if bytes.len() < INFO_V1_LEN {
        return Err("MVM WoWLAN info notification truncated");
    }
    let mut status = WakeStatus::default();
    // iwl_mvm_convert_key_counters_v5 uses gtk[0].sc for every counter.
    let sc = &bytes[44..44 + 200]; // key32 len flags res2 mic8
    for (tid, pn) in status.ptk_rx.iter_mut().enumerate() {
        *pn = get64(sc, tid * 8);
    }
    for (id, &entry) in sc[196..200].iter().enumerate() {
        if usize::from(entry) < 2 {
            let mut pns = [0; 8];
            for (tid, pn) in pns.iter_mut().enumerate() {
                *pn = get64(sc, 64 + usize::from(entry) * 64 + tid * 8);
            }
            status.gtk_rx.push((id as u8, pns));
        }
    }
    for index in 0..2 {
        let gtk = &bytes[index * GTK_STATUS_V3..(index + 1) * GTK_STATUS_V3];
        let len = gtk[32];
        if len == 0 {
            continue;
        }
        if usize::from(len) > 32 {
            return Err("MVM WoWLAN reported GTK length invalid");
        }
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&gtk[..32]);
        status.gtks.push(ReportedGtk {
            id: gtk[33] & 3,
            len,
            flags: gtk[33],
            key,
        });
    }
    // igtk[0] (`struct iwl_wowlan_igtk_status_v1`): key[32] ipn[6] len flags.
    let igtk = &bytes[2 * GTK_STATUS_V3..2 * GTK_STATUS_V3 + 40];
    if igtk[38] != 0 {
        if usize::from(igtk[38]) > 32 {
            return Err("MVM WoWLAN reported IGTK length invalid");
        }
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&igtk[..32]);
        let mut ipn = [0; 8];
        ipn[..6].copy_from_slice(&igtk[32..38]);
        status.igtk = Some(ReportedIgtk {
            // IWL_WOWLAN_IGTK_BIGTK_IDX_MASK + WOWLAN_IGTK_MIN_INDEX.
            id: u16::from(igtk[39] & 1) + 4,
            len: igtk[38],
            ipn: u64::from_le_bytes(ipn),
            key,
        });
    }
    status.replay_counter = get64(bytes, 568);
    status.pattern_number = get16(bytes, 576);
    for (tid, seq) in status.qos_seq.iter_mut().enumerate() {
        *seq = get16(bytes, 580 + 2 * tid);
    }
    status.reasons = get32(bytes, 596);
    status.gtk_rekeys = get32(bytes, 600);
    status.received_beacons = get32(bytes, 608);
    status.wake_packet_length = get32(bytes, 612);
    status.tid_tear_down = bytes[620];
    status.station_id = bytes[621];
    Ok(status)
}

/// `struct iwl_wowlan_wake_pkt_notif`: the captured frame, bounded by both
/// the reported length and the received payload.
pub(super) fn parse_wake_packet(bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
    if bytes.len() < 8 {
        return Err("MVM WoWLAN wake packet notification truncated");
    }
    let length = get32(bytes, 0) as usize;
    let body = &bytes[8..];
    Ok(body[..length.min(body.len())].to_vec())
}

/// `struct iwl_d3_end_notif`: `IWL_D0I3_RESET_REQUIRE`.
pub(super) fn parse_d3_end(bytes: &[u8]) -> Result<bool, &'static str> {
    if bytes.len() < 4 {
        return Err("Invalid D3 end notification size");
    }
    Ok(get32(bytes, 0) & D0I3_RESET_REQUIRE != 0)
}

/// `iwl_mvm_setup_connection_keep`: a disconnection wake ends the session.
/// A reported GTK rekey is installed only when this suspend handed firmware
/// KEK/KCK material (`rekey_offloaded`); otherwise firmware could not have
/// rekeyed and the report fails closed. A firmware error (Linux
/// `iwl_mvm_check_rt_status`) also restarts.
pub(super) fn keeps_connection(status: &WakeStatus, rekey_offloaded: bool) -> bool {
    status.reasons & (reason::MISSED_BEACON | reason::DEAUTH | reason::UCODE_ERROR) == 0
        && (status.gtk_rekeys == 0 || rekey_offloaded)
}

/// cfg80211 `struct cfg80211_wowlan_wakeup` subset this driver reports
/// (`iwl_mvm_report_wakeup_reasons`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WakeReport {
    pub non_wireless: bool,
    pub magic_packet: bool,
    pub pattern_index: Option<u16>,
    pub disconnect: bool,
    pub gtk_rekey_failure: bool,
    pub rfkill_release: bool,
    pub eap_identity_request: bool,
    pub four_way_handshake: bool,
    pub unprotected_deauth_disassoc: bool,
    pub packet: Vec<u8>,
    /// `cfg80211_wowlan_nd_info`: the matched SSIDs and the frequencies
    /// each was found on.
    pub net_detect: Option<Vec<(Vec<u8>, Vec<u32>)>>,
}

impl WakeReport {
    /// The cfg80211 wake report (`cfg80211_report_wowlan_wakeup`);
    /// `None` is the NULL report for a non-wireless wake. The wake
    /// packet is 802.3, except an unprotected deauth/disassoc frame,
    /// which Linux reports as the 802.11 packet with disconnect.
    pub fn cfg80211(&self) -> Option<narf_wireless::WowlanWakeup> {
        if self.non_wireless {
            return None;
        }
        Some(narf_wireless::WowlanWakeup {
            disconnect: self.disconnect || self.unprotected_deauth_disassoc,
            magic_packet: self.magic_packet,
            gtk_rekey_failure: self.gtk_rekey_failure,
            eap_identity_request: self.eap_identity_request,
            four_way_handshake: self.four_way_handshake,
            rfkill_release: self.rfkill_release,
            pattern_idx: self.pattern_index.map(u32::from),
            packet: self.packet.clone(),
            packet_80211: self.unprotected_deauth_disassoc,
            net_detect: self.net_detect.as_ref().map(|matches| {
                matches
                    .iter()
                    .map(
                        |(ssid, frequencies_mhz)| narf_wireless::WowlanNetDetectMatch {
                            ssid: ssid.clone(),
                            frequencies_mhz: frequencies_mhz.clone(),
                        },
                    )
                    .collect()
            }),
        })
    }
}

/// `iwl_mvm_report_wakeup_reasons` mapping.
pub(super) fn report(status: &WakeStatus, packet: Vec<u8>) -> WakeReport {
    let reasons = status.reasons;
    if reasons == 0 {
        return WakeReport {
            non_wireless: true,
            ..WakeReport::default()
        };
    }
    WakeReport {
        non_wireless: false,
        magic_packet: reasons & reason::MAGIC_PACKET != 0,
        pattern_index: (reasons & reason::PATTERN != 0).then_some(status.pattern_number),
        disconnect: reasons & (reason::MISSED_BEACON | reason::DEAUTH | reason::GTK_REKEY_FAILURE)
            != 0,
        gtk_rekey_failure: reasons & reason::GTK_REKEY_FAILURE != 0,
        rfkill_release: reasons & reason::RFKILL_DEASSERTED != 0,
        eap_identity_request: reasons & reason::EAPOL_REQUEST != 0,
        four_way_handshake: reasons & reason::FOUR_WAY_HANDSHAKE != 0,
        unprotected_deauth_disassoc: reasons & reason::UNPROTECTED_DEAUTH != 0,
        net_detect: None,
        packet: if reasons & reason::HAS_WAKE_PACKET != 0 {
            packet
        } else {
            Vec::new()
        },
    }
}

/// `struct iwl_scan_offload_match_info` (SCAN_OFFLOAD_MATCH_INFO_NOTIFICATION
/// v1): the matched-profile bitmap and, per profile, the 56-bit matching
/// channel bitmap of `struct iwl_scan_offload_profile_match` (v2, 18 octets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MatchInfo {
    pub matched_profiles: u32,
    pub channels: Vec<[u8; 7]>,
}

/// `iwl_mvm_nd_match_info_handler`: a notification shorter than the header
/// plus `max_profiles` matches is invalid.
pub(super) fn parse_match_info(bytes: &[u8], profiles: usize) -> Result<MatchInfo, &'static str> {
    if bytes.len() < 24 + profiles * 18 {
        return Err("Invalid scan match info notification");
    }
    Ok(MatchInfo {
        matched_profiles: get32(bytes, 0),
        channels: (0..profiles)
            .map(|index| {
                let at = 24 + index * 18 + 11;
                bytes[at..at + 7].try_into().unwrap()
            })
            .collect(),
    })
}

/// `iwl_mvm_query_netdetect_reasons`: any firmware reason other than
/// none reports only itself (RF-kill release); no reason and no valid match
/// is a non-wireless wake. Profile `i` holds match set `n - i - 1` (the
/// scan request inverted the SSID order); its channel bits index the scan's
/// channel list, given here as `frequencies` (`nd_channels`).
pub(super) fn report_net_detect(
    status: &WakeStatus,
    info: Option<&MatchInfo>,
    matches: &[narf_wireless::NetDetectMatch],
    frequencies: &[u32],
) -> WakeReport {
    let mut report = WakeReport {
        rfkill_release: status.reasons & reason::RFKILL_DEASSERTED != 0,
        ..WakeReport::default()
    };
    if status.reasons != 0 {
        return report;
    }
    let Some(info) = info.filter(|info| info.matched_profiles != 0) else {
        report.non_wireless = true;
        return report;
    };
    let count = matches.len().min(info.channels.len());
    let found = (0..count)
        .filter(|index| info.matched_profiles & (1 << index) != 0)
        .map(|index| {
            let bits = &info.channels[index];
            let channels = (0..56)
                .filter(|bit| bits[bit / 8] & (1 << (bit % 8)) != 0)
                .collect::<Vec<usize>>();
            // "if (mvm->n_nd_channels < n_channels) continue": keep the SSID
            // without frequencies.
            let frequencies = if frequencies.len() < channels.len() {
                Vec::new()
            } else {
                channels
                    .into_iter()
                    .filter_map(|bit| frequencies.get(bit).copied())
                    .collect()
            };
            (matches[matches.len() - index - 1].ssid.clone(), frequencies)
        })
        .collect();
    report.net_detect = Some(found);
    report
}

fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
fn get64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}
fn get32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
fn get16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "mvm_d3_tests.rs"]
mod tests;
