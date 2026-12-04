// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Scan features as the Linux op-modes advertise and apply them (B15):
//! the random probe source (`get_random_mask_addr` in
//! `iwl_mvm_build_scan_probe` / `iwl_mld_scan_build_probe_req`), the
//! caller's probe elements in the common template segment, the
//! `max_scan_ie_len` mac80211 publishes, LOW_PRIORITY,
//! SCAN_MIN_PREQ_CONTENT and the OCE/FILS flags
//! (`IWL_UMAC_SCAN_GEN_FLAGS_V2_OCE`, mvm/scan.c
//! `iwl_mvm_scan_umac_flags_v2`, mld/scan.c `iwl_mld_scan_get_cmd_gen_flags`).
use narf_wireless::{ScanFeatures, ScanFlags, ScanRandomMac};

/// fw/file.h `IWL_UCODE_TLV_API_OCE` (`iwl_mvm_is_oce_supported`).
pub(super) const API_OCE: usize = 33;
/// fw/file.h `IWL_UCODE_TLV_CAPA_DS_PARAM_SET_IE_SUPPORT`
/// (`iwl_mvm_rrm_scan_needed`).
pub(super) const CAPA_DS_PARAM_SET_IE_SUPPORT: usize = 9;
/// SCAN_OFFLOAD_PROBE_REQ_SIZE and the driver-built parts of the
/// template: MAC header, SSID element, WFA TPC element, DS parameter set.
const PROBE_REQ_SIZE: u16 = 512;
const MAC_HDR_LEN: u16 = 24;
const SSID_IE_LEN: u16 = 2;
const WFA_TPC_IE_LEN: u16 = 9;
const DS_IE_LEN: u16 = 3;
/// `IWL_UMAC_SCAN_GEN_FLAGS_V2_OCE` and `_FORCE_PASSIVE`.
const GEN_FLAGS_V2_OCE: u16 = 1 << 15;
const GEN_FLAGS_V2_FORCE_PASSIVE: u16 = 1 << 11;

/// The scan facts of one wiphy, fixed at registration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::iwlwifi) struct Caps {
    /// The firmware scan builder honours the OCE request flags.
    oce: bool,
    /// mvm with SCAN_REQ_UMAC < 15 also advertises probe deferral and
    /// suppression.
    deferral: bool,
    max_ie_len: u16,
}

/// mac80211 main.c `local->scan_ies_len`: the IEs mac80211 adds itself
/// ((extended) supported rates for the 12 iwlwifi bitrates, DS params, HT,
/// VHT, HE with PPE thresholds, the 6 GHz capability and EHT), which it
/// subtracts from the driver's template room for `max_scan_ie_len`.
fn mac80211_scan_ies_len(phy: &super::ht_vht::Local, six_ghz: bool) -> u16 {
    let mut len = 4 + 12 + 3;
    if phy.ht {
        len += 2 + 26;
    }
    if phy.vht {
        len += 2 + 12;
    }
    if phy.he {
        len += 3 + 17 + 12 + 25;
        if six_ghz {
            len += 3 + 2;
        }
        if phy.eht {
            len += 3 + 11 + 9 + 32;
        }
    }
    len
}

impl Caps {
    /// Gen3: mvm (AX210 API89) `iwl_mvm_mac_setup_register` or mld
    /// `iwl_mld_hw_set_*`.
    pub(super) fn new(
        hw: &super::runtime::Hardware,
        phy: &super::ht_vht::Local,
        six_ghz: bool,
    ) -> Self {
        let ies = mac80211_scan_ies_len(phy, six_ghz);
        if hw.is_mvm89() {
            let oce = hw.firmware_api(API_OCE);
            Self {
                oce,
                deferral: oce && hw.version(1, 0xd).is_some_and(|v| v.0 < 15),
                max_ie_len: Self::mvm_room(hw).saturating_sub(ies),
            }
        } else {
            // iwl_mld_scan_max_template_size.
            let room = PROBE_REQ_SIZE - (MAC_HDR_LEN + WFA_TPC_IE_LEN + DS_IE_LEN + SSID_IE_LEN);
            Self {
                oce: true,
                deferral: false,
                max_ie_len: room.saturating_sub(ies),
            }
        }
    }

    /// Gen2 (AX200/AX201 API77, mvm): the same template arithmetic; the
    /// passive-only owner sends no probe, so the OCE flags stay
    /// unadvertised (they would change nothing it sends).
    pub(super) fn gen2(hw: &super::runtime::Hardware, phy: &super::ht_vht::Local) -> Self {
        Self {
            oce: false,
            deferral: false,
            max_ie_len: Self::mvm_room(hw).saturating_sub(mac80211_scan_ies_len(phy, false)),
        }
    }

    /// `iwl_mvm_max_scan_ie_fw_cmd_room` (= `iwl_mvm_max_scan_ie_len`).
    fn mvm_room(hw: &super::runtime::Hardware) -> u16 {
        let mut room = PROBE_REQ_SIZE - (MAC_HDR_LEN + SSID_IE_LEN + WFA_TPC_IE_LEN);
        if hw.firmware_capa(CAPA_DS_PARAM_SET_IE_SUPPORT) {
            room -= DS_IE_LEN;
        }
        room
    }

    pub(super) fn max_scan_ie_len(&self) -> u16 {
        self.max_ie_len
    }

    /// The nl80211 scan features: LOW_PRIORITY_SCAN and
    /// SCAN_MIN_PREQ_CONTENT always; ACCEPT_BCAST_PROBE_RESP,
    /// FILS_MAX_CHANNEL_TIME and OCE_PROBE_REQ_HIGH_TX_RATE with OCE (mld
    /// always, mvm with `IWL_UCODE_TLV_API_OCE`); deferral/suppression only
    /// on mvm before SCAN_REQ_UMAC v15. The flags mac80211 consumes
    /// (low priority only matters to its software scan) need no firmware
    /// change.
    pub(super) fn features(&self) -> ScanFeatures {
        ScanFeatures {
            low_priority: true,
            min_preq_content: true,
            fils_max_channel_time: self.oce,
            accept_bcast_probe_resp: self.oce,
            oce_probe_req_high_tx_rate: self.oce,
            oce_probe_req_deferral_suppression: self.deferral,
        }
    }

    /// `IWL_UMAC_SCAN_GEN_FLAGS_V2_OCE` for a request carrying
    /// ACCEPT_BCAST_PROBE_RESP, OCE_PROBE_REQ_HIGH_TX_RATE or
    /// FILS_MAX_CHANNEL_TIME (general params flags at offset 8).
    pub(super) fn apply_flags(&self, body: &mut [u8], flags: &ScanFlags) {
        if !self.oce
            || !(flags.accept_bcast_probe_resp
                || flags.oce_probe_req_high_tx_rate
                || flags.fils_max_channel_time)
            || body.len() < 10
        {
            return;
        }
        let gen = u16::from_le_bytes([body[8], body[9]]) | GEN_FLAGS_V2_OCE;
        body[8..10].copy_from_slice(&gen.to_le_bytes());
    }
}

/// `get_random_mask_addr`: the bits the mask keeps come from the
/// requested address, the rest are random; the result stays a
/// locally-administered unicast address (cfg80211 parsed it so).
pub(super) fn probe_source(
    random: Option<&ScanRandomMac>,
    own: [u8; 6],
) -> Result<[u8; 6], &'static str> {
    let Some(random) = random else {
        return Ok(own);
    };
    let mut bytes = [0; 6];
    narf_crypto::try_fill_random_bytes(&mut bytes).map_err(|_| "scan random MAC entropy")?;
    Ok(mask_address(bytes, random))
}

fn mask_address(mut bytes: [u8; 6], random: &ScanRandomMac) -> [u8; 6] {
    bytes[0] = (bytes[0] | 2) & !1;
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = (*byte & !random.mask[i]) | (random.addr[i] & random.mask[i]);
    }
    bytes
}

/// The template's segment descriptors (`iwl_scan_probe_req`): MAC
/// header, the three band segments and the common segment, then the
/// 512-octet buffer, at the end of SCAN_PROBE_PARAMS v4.
fn probe_offset(version: u8) -> Result<usize, &'static str> {
    let capacity = match version {
        14..=17 => 67,
        18 => 68,
        _ => return Err("unsupported scan version"),
    };
    Ok(48 + capacity * 8 + 12)
}

/// The caller's remaining probe elements (`ies->common_ies`) follow the
/// band segments in the common segment, as mvm/mld build the template.
/// Elements the driver generates itself (SSID, rates, DS, HT/VHT, HE/EHT
/// capabilities) are refused, as the 6 GHz template does; a template that
/// would overflow is refused (mvm's -ENOBUFS). A passive scan sends no
/// probe and keeps its template.
pub(super) fn with_extra_ies(
    version: u8,
    body: &mut [u8],
    extra_ies: &[u8],
) -> Result<(), &'static str> {
    if extra_ies.is_empty() {
        return Ok(());
    }
    let probe = probe_offset(version)?;
    if body.len() < probe + 20 + usize::from(PROBE_REQ_SIZE) {
        return Err("short scan probe template");
    }
    if u16::from_le_bytes([body[8], body[9]]) & GEN_FLAGS_V2_FORCE_PASSIVE != 0 {
        return Ok(());
    }
    let mut rest = extra_ies;
    while !rest.is_empty() {
        let len = usize::from(*rest.get(1).ok_or("short probe IE")?);
        let element = rest.get(2..2 + len).ok_or("short probe IE extent")?;
        if matches!(rest[0], 0 | 1 | 3 | 45 | 50 | 61 | 191 | 192)
            || rest[0] == 255
                && element
                    .first()
                    .is_some_and(|id| matches!(id, 35 | 59 | 108))
        {
            return Err("probe IE overrides a driver-generated element");
        }
        rest = &rest[2 + len..];
    }
    let read = |at: usize| usize::from(u16::from_le_bytes([body[at], body[at + 1]]));
    let end = [0usize, 4, 8, 12]
        .iter()
        .map(|&segment| read(probe + segment) + read(probe + segment + 2))
        .max()
        .unwrap_or(0);
    let total = end + extra_ies.len();
    if total > usize::from(PROBE_REQ_SIZE) {
        return Err("probe IEs exceed the scan template");
    }
    let at = probe + 20 + end;
    body[at..at + extra_ies.len()].copy_from_slice(extra_ies);
    body[probe + 16..probe + 18].copy_from_slice(&(end as u16).to_le_bytes());
    body[probe + 18..probe + 20].copy_from_slice(&(extra_ies.len() as u16).to_le_bytes());
    Ok(())
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "scan_features_tests.rs"]
mod tests;
