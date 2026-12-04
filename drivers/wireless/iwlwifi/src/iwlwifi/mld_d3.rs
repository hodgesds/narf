// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen3 WoWLAN/D3 wire contract for the MLD-API station owner.
//!
//! AX210/AX211/AX411 API89 images are driven by Linux `mvm` (`mvm/d3.c`,
//! shared with AX200) on the MLD firmware API; Bz/BE200 and Sc/BE211 are
//! driven by `mld/d3.c`. Both keep the unified-image flow of §3.80: the
//! runtime image is the D3 image (`IWL_UCODE_TLV_CAPA_CNSLDTD_D3_D0_IMG`),
//! keys stay installed, and resume is notification based (WOWLAN_INFO,
//! WOWLAN_WAKE_PKT, D3_END). The differences admitted here:
//!
//! - mvm/API89: WOWLAN_CONFIGURATION v6 (host QoS sequence numbers) and
//!   `struct iwl_wowlan_info_notif_v3` (adds BIGTK, per-TID `qos_seq_ctr`,
//!   `iwl_mvm_parse_wowlan_info_notif_v3`). AX210 resumes through the
//!   transport doorbell, never with D0I3_END_CMD (`iwl_mvm_resume_firmware`).
//! - mld/Bz-Sc: WOWLAN_CONFIGURATION v7 (`struct iwl_wowlan_config_cmd`,
//!   no sequence numbers), WOWLAN_INFO v5 or v6 (one `qos_seq_ctr` for
//!   `tid_offloaded_tx`, MLO GTKs; v6 adds `key_status`), and with
//!   `RSC_NOTIF` (DATA_PATH_GROUP 0xf1) firmware reports the receive
//!   counters per RX queue instead of in WOWLAN_INFO
//!   (`iwl_mld_handle_wowlan_info_notif`, `iwl_mld_handle_rsc_notif`).
//!
//! Every other version is refused instead of guessed.
use super::firmware_api::FirmwareApi;
use super::mvm_d3::{self as d3, ReportedGtk, ReportedIgtk, WakeStatus};
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// `WIDE_ID(DATA_PATH_GROUP, RSC_NOTIF)`.
pub(super) const DATA_PATH_GROUP: u8 = 5;
pub(super) const RSC_NOTIF: u8 = 0xf1;
/// `sizeof(struct iwl_wowlan_all_rsc_tsc_v5)`.
pub(super) const RSC_LEN: usize = 200;
/// `IWL_WOWLAN_OFFLOAD_TID` (mld) / `offloading_tid = 0` (mvm).
pub(super) const OFFLOAD_TID: u8 = 0;

const CAPA_CNSLDTD_D3_D0_IMG: usize = 17;
const API_WOWLAN_TCP_SYN_WAKE: usize = 53;
const FLAGS_NEW_NSOFFL_SMALL: u32 = 1 << 15;
const FLAGS_NEW_NSOFFL_LARGE: u32 = 1 << 16;
const CAPA_OFFLOAD_BTM_SUPPORT: usize = 113;

/// Which Linux op-mode drives the family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OpMode {
    /// `mvm/d3.c` (AX210 API89).
    Mvm,
    /// `mld/d3.c` (Bz, Sc).
    Mld,
}

/// The exact admitted Gen3 D3 surface of one parsed firmware.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Api {
    /// Shared facts: BTM offload, KEK/KCK v4 rekey offload, and the
    /// net-detect match sets (8 with SCAN_OFFLOAD_UPDATE_PROFILES v3, the
    /// only profile layout the Gen3 scheduled scan sends; else none).
    pub base: d3::D3Api,
    pub op: OpMode,
    /// `PROT_OFFLOAD_GROUP` WOWLAN_INFO notification version (3, 5 or 6).
    pub info: u8,
    /// `RSC_NOTIF` is advertised: the RX counters arrive per queue.
    pub rsc_notif: bool,
}

impl Api {
    pub(super) fn admit(api: &FirmwareApi<'_>, op: OpMode) -> Result<Self, &'static str> {
        if !api.has_capability(CAPA_CNSLDTD_D3_D0_IMG) {
            return Err("Gen3 WoWLAN requires the consolidated D3/D0 image");
        }
        let exact = |command, version| api.command_version(0, command) == Some(version);
        let config = match op {
            OpMode::Mvm => 6,
            OpMode::Mld => 7,
        };
        if !exact(d3::WOWLAN_CONFIGURATION, config) {
            return Err("Gen3 WoWLAN configuration version not admitted");
        }
        if !exact(d3::WOWLAN_PATTERNS, 3)
            || api.api_changes[API_WOWLAN_TCP_SYN_WAKE / 32] & (1 << (API_WOWLAN_TCP_SYN_WAKE % 32))
                == 0
        {
            return Err("Gen3 WoWLAN pattern version not admitted");
        }
        if !exact(d3::WOWLAN_TSC_RSC_PARAM, 5) {
            return Err("Gen3 WoWLAN RSC/TSC version not admitted");
        }
        if !exact(d3::PROT_OFFLOAD_CONFIG_CMD, 4)
            || api.flags & FLAGS_NEW_NSOFFL_LARGE == 0
            || api.flags & FLAGS_NEW_NSOFFL_SMALL != 0
        {
            return Err("Gen3 WoWLAN protocol offload version not admitted");
        }
        if !exact(d3::D3_CONFIG_CMD, 4) {
            return Err("Gen3 D3 configuration version not admitted");
        }
        let notif = |group, command| api.versions(group, command).map(|v| v.1);
        let info = notif(d3::PROT_OFFLOAD_GROUP, d3::WOWLAN_INFO_NOTIFICATION);
        let info = match (op, info) {
            (OpMode::Mvm, Some(3)) => 3,
            (OpMode::Mld, Some(version @ (5 | 6))) => version,
            _ => return Err("Gen3 WoWLAN info notification version not admitted"),
        };
        if notif(d3::PROT_OFFLOAD_GROUP, d3::WOWLAN_WAKE_PKT_NOTIFICATION) != Some(1)
            || notif(d3::PROT_OFFLOAD_GROUP, d3::D3_END_NOTIFICATION) != Some(1)
        {
            return Err("Gen3 WoWLAN resume notification versions not admitted");
        }
        let rsc_notif = match (op, notif(DATA_PATH_GROUP, RSC_NOTIF)) {
            (_, None) => false,
            (OpMode::Mld, Some(1)) => true,
            _ => return Err("Gen3 RSC notification version not admitted"),
        };
        // mld sends KEK/KCK v4 unconditionally and always sets the BTM
        // offload; mvm needs the v4 command and capability 113.
        let rekey = exact(d3::WOWLAN_KEK_KCK_MATERIAL, 4);
        Ok(Self {
            base: d3::D3Api {
                btm: op == OpMode::Mld || api.has_capability(CAPA_OFFLOAD_BTM_SUPPORT),
                rekey,
                // mvm `iwl_umac_scan_get_max_profiles` (v3: 8), mld
                // `IWL_SCAN_MAX_PROFILES_V2` (mld_net_detect.rs).
                nd_profiles: if api.command_version(0, d3::SCAN_OFFLOAD_UPDATE_PROFILES_CMD)
                    == Some(3)
                {
                    8
                } else {
                    0
                },
            },
            op,
            info,
            rsc_notif,
        })
    }

    /// `wiphy->wowlan` as `mvm/mac80211.c::iwl_mvm_mac_setup_register` and
    /// `mld/mac80211.c::iwl_mld_hw_set_pm` register it, narrowed to the
    /// triggers whose complete NARF path exists (§3.80), with net-detect
    /// and `NL80211_FEATURE_ND_RANDOM_MAC_ADDR` (both op-modes) when the
    /// profiles are admitted (§3.181).
    pub(super) fn support(&self) -> narf_wireless::WowlanSupport {
        narf_wireless::WowlanSupport {
            net_detect_random_mac: self.base.nd_profiles != 0,
            ..d3::support(&self.base)
        }
    }

    /// `sizeof` of the admitted WOWLAN_INFO version.
    pub(super) fn info_len(&self) -> usize {
        layout(self.info).len
    }
}

/// `struct iwl_wowlan_config_cmd` (WOWLAN_CONFIG_API_S_VER_7, 12 octets),
/// filled by `iwl_mld_set_wowlan_config_cmd`: no sequence numbers.
pub(super) fn configuration_v7(wake: &d3::Wake, station: &d3::Station) -> [u8; 12] {
    let v6 = d3::configuration_v6(wake, station);
    let mut bytes = [0; 12];
    bytes[..4].copy_from_slice(&v6[..4]); // wakeup_filter
    bytes[4..9].copy_from_slice(&v6[22..27]); // teardown, 11n, tid, flags, sta
    bytes
}

/// One WOWLAN_INFO layout: IGTK/BIGTK entry size and offsets, the offset of
/// the tail (`replay_ctr`), the struct size and whether entries carry
/// `key_status`.
struct Layout {
    igtk_size: usize,
    bigtk: usize,
    tail: usize,
    len: usize,
    key_status: bool,
}

const GTK_STATUS: usize = 244;
const GTKS: usize = 2 * GTK_STATUS;

fn layout(version: u8) -> Layout {
    match version {
        // iwl_wowlan_info_notif_v3: igtk_status_v1 (40), u16 qos_seq[8].
        3 => Layout {
            igtk_size: 40,
            bigtk: GTKS + 80,
            tail: GTKS + 160,
            len: 696,
            key_status: false,
        },
        // _v5: as v3, single qos_seq, MLO GTK count and offload TID.
        5 => Layout {
            igtk_size: 40,
            bigtk: GTKS + 80,
            tail: GTKS + 160,
            len: 680,
            key_status: false,
        },
        // iwl_wowlan_info_notif (v6): gtk_status v4 and igtk_status v2
        // (44) with key_status.
        _ => Layout {
            igtk_size: 44,
            bigtk: GTKS + 88,
            tail: GTKS + 176,
            len: 696,
            key_status: true,
        },
    }
}

/// `enum iwl_wowlan_key_status`.
const KEY_STATUS_NEW: u8 = 2;
/// `sizeof(struct iwl_wowlan_mlo_gtk)`.
const MLO_GTK: usize = 40;
/// fw/api/d3.h `WOWLAN_MAX_MLO_KEYS`.
const MAX_MLO_KEYS: usize = 18;

/// `iwl_mld_convert_mlo_keys`: the reported `mlo_gtks` (at most
/// `WOWLAN_MAX_MLO_KEYS`, as Linux truncates), flags decoded as
/// `WOWLAN_MLO_GTK_FLAG_{KEY_ID,LINK_ID,KEY_TYPE}_MSK`.
fn mlo_gtks(entries: &[u8]) -> Vec<super::mvm_d3::MloGtk> {
    entries
        .chunks_exact(MLO_GTK)
        .take(MAX_MLO_KEYS)
        .map(|entry| {
            let flags = get16(entry, 32);
            let mut key = Zeroizing::new([0; 32]);
            key.copy_from_slice(&entry[..32]);
            let mut pn = [0; 8];
            pn[..6].copy_from_slice(&entry[34..40]);
            super::mvm_d3::MloGtk {
                link_id: ((flags >> 4) & 0xf) as u8,
                kind: ((flags >> 8) & 3) as u8,
                id: ((flags >> 1) & 7) as u8,
                key,
                pn: u64::from_le_bytes(pn),
            }
        })
        .collect()
}

/// `iwl_mvm_parse_wowlan_info_notif_v3` (`version` 3) or
/// `iwl_mld_handle_wowlan_info_notif` (5, 6, the v5 notification converted
/// as `iwl_mld_convert_wowlan_notif_v5`). A short notification, one whose
/// MLO keys overrun it, or (v5+) an offload TID other than
/// `IWL_WOWLAN_OFFLOAD_TID` is invalid.
pub(super) fn parse_info(version: u8, bytes: &[u8]) -> Result<WakeStatus, &'static str> {
    let l = layout(version);
    if !matches!(version, 3 | 5 | 6) || bytes.len() < l.len {
        return Err("Gen3 WoWLAN info notification truncated");
    }
    let mut status = WakeStatus::default();
    // Counters of `gtk[0].sc` (iwl_mvm_convert_key_counters_v5); mld uses
    // them only without RSC_NOTIF.
    let (ptk, gtks) = rsc(&bytes[44..44 + RSC_LEN]);
    status.ptk_rx = ptk;
    status.gtk_rx = gtks;
    for index in 0..2 {
        let gtk = &bytes[index * GTK_STATUS..(index + 1) * GTK_STATUS];
        let len = gtk[32];
        // v6: only NEW_KEY carries material; OLD_KEY is metadata only.
        if len == 0 || l.key_status && gtk[34] != KEY_STATUS_NEW {
            continue;
        }
        if usize::from(len) > 32 {
            return Err("Gen3 WoWLAN reported GTK length invalid");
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
    // igtk[0]: key[32] ipn[6] len flags (v6: key_status).
    let igtk = &bytes[GTKS..GTKS + l.igtk_size];
    let present = if l.key_status {
        igtk[40] != 0
    } else {
        igtk[38] != 0
    };
    if present {
        if usize::from(igtk[38]) > 32 {
            return Err("Gen3 WoWLAN reported IGTK length invalid");
        }
        let new = !l.key_status || igtk[40] == KEY_STATUS_NEW;
        let mut key = Zeroizing::new([0; 32]);
        if new {
            key.copy_from_slice(&igtk[..32]);
        }
        let mut ipn = [0; 8];
        ipn[..6].copy_from_slice(&igtk[32..38]);
        status.igtk = Some(ReportedIgtk {
            id: u16::from(igtk[39] & 1) + 4,
            // OLD_KEY: only the IPN of the installed key (len 0).
            len: if new { igtk[38] } else { 0 },
            ipn: u64::from_le_bytes(ipn),
            key,
        });
    }
    for index in 0..2 {
        let bigtk = &bytes[l.bigtk + index * l.igtk_size..l.bigtk + (index + 1) * l.igtk_size];
        let new = if l.key_status {
            bigtk[40] == KEY_STATUS_NEW
        } else {
            bigtk[38] != 0
        };
        status.new_bigtk |= new && bigtk[38] != 0;
    }
    let tail = &bytes[l.tail..];
    status.replay_counter = get64(tail, 0);
    status.pattern_number = get16(tail, 8);
    if version == 3 {
        for (tid, seq) in status.qos_seq.iter_mut().enumerate() {
            *seq = get16(tail, 12 + 2 * tid);
        }
        status.reasons = get32(tail, 28);
        status.gtk_rekeys = get32(tail, 32);
        status.received_beacons = get32(tail, 40);
        status.tid_tear_down = tail[44];
        status.station_id = tail[45];
    } else {
        status.reasons = get32(tail, 12);
        status.gtk_rekeys = get32(tail, 16);
        status.received_beacons = get32(tail, 24);
        status.tid_tear_down = tail[28];
        status.station_id = tail[29];
        status.mlo_keys = tail[30];
        status.tid_offloaded_tx = tail[31];
        if status.tid_offloaded_tx != OFFLOAD_TID {
            return Err("Gen3 WoWLAN invalid tid_offloaded_tx");
        }
        let mlo_end = l.len + usize::from(status.mlo_keys) * MLO_GTK;
        if bytes.len() < mlo_end {
            return Err("Gen3 WoWLAN info notification MLO keys truncated");
        }
        status.mlo_gtks = mlo_gtks(&bytes[l.len..mlo_end]);
        status.qos_seq[usize::from(status.tid_offloaded_tx)] = get16(tail, 10);
    }
    Ok(status)
}

/// `struct iwl_wowlan_all_rsc_tsc_v5` -> PTK PN per TID and the GTK PNs per
/// AP key index (`mcast_key_id_map`, `IWL_MCAST_KEY_MAP_INVALID` skipped).
pub(super) type Rsc = ([u64; 8], Vec<(u8, [u64; 8])>);

fn rsc(sc: &[u8]) -> Rsc {
    let mut ptk = [0; 8];
    for (tid, pn) in ptk.iter_mut().enumerate() {
        *pn = get64(sc, tid * 8);
    }
    let mut gtks = Vec::new();
    for (id, &entry) in sc[196..200].iter().enumerate() {
        if usize::from(entry) < 2 {
            let mut pns = [0; 8];
            for (tid, pn) in pns.iter_mut().enumerate() {
                *pn = get64(sc, 64 + usize::from(entry) * 64 + tid * 8);
            }
            gtks.push((id as u8, pns));
        }
    }
    (ptk, gtks)
}

/// `iwl_mld_handle_rsc_notif`: exactly one `iwl_wowlan_all_rsc_tsc_v5`.
pub(super) fn parse_rsc_notif(bytes: &[u8]) -> Result<Rsc, &'static str> {
    if bytes.len() != RSC_LEN {
        return Err("invalid RSC notification size");
    }
    Ok(rsc(bytes))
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
#[path = "mld_d3_tests.rs"]
mod tests;
