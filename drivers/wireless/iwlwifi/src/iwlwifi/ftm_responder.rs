// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! FTM responder (`mvm/ftm-responder.c`) for the AP owners of the families
//! Linux drives with mvm (AX200/AX201 API77, AX210 API89). Linux's mld op
//! mode has no responder. `NL80211_EXT_FEATURE_ENABLE_FTM_RESPONDER` is set
//! with `IWL_UCODE_TLV_CAPA_FTM_CALIBRATED`; a started AP with
//! `bss_conf->ftm_responder` sends TOF_RESPONDER_CONFIG_CMD (LOCATION_GROUP
//! 0x8/0x4, v6..v10) and, with LCI or civic location, the
//! TOF_RESPONDER_DYN_CONFIG_CMD (0x5, v2/v3) Measurement Report elements
//! (`iwl_mvm_ftm_start_responder`, from `iwl_mvm_ftm_restart_responder` at
//! AP start and BSS_CHANGED_FTM_RESPONDER). A failure is only logged, as
//! Linux warns and keeps the AP. PASN responder stations exist only
//! through Linux's vendor/debugfs paths and are not built.
use super::ap_wire::Plan;
use super::ftm_initiator::{EINVAL, EOPNOTSUPP, LOCATION_GROUP};
use super::runtime::Hardware;
use alloc::vec::Vec;
use narf_wireless::pmsr;

const TOF_RESPONDER_CONFIG_CMD: u8 = 0x04;
const TOF_RESPONDER_DYN_CONFIG_CMD: u8 = 0x05;
const CAPA_FTM_CALIBRATED: usize = 47;
/// `-ENOBUFS`.
const ENOBUFS: i32 = 105;
/// `WLAN_EID_MEASURE_REPORT`.
const MEASURE_REPORT: u8 = 39;
/// `IWL_LCI_CIVIC_IE_MAX_SIZE`, `IWL_LCI_MAX_SIZE`.
const LCI_CIVIC_MAX: usize = 400;
const LCI_MAX: usize = 160;

// enum iwl_tof_responder_cmd_valid_field.
const VALID_CHAN_INFO: u32 = 1 << 0;
const VALID_BSSID: u32 = 1 << 4;
const VALID_STA_ID: u32 = 1 << 12;
const VALID_NDP_PARAMS: u32 = 1 << 23;
const VALID_BSS_COLOR: u32 = 1 << 26;
const VALID_MIN_MAX_TIME_BETWEEN_MSR: u32 = 1 << 27;
// mvm/constants.h; `IWL_RESPONDER_STS_POS`, `_TOTAL_LTF_POS`.
const NDP_PARAMS: u8 = 7 | 1 << 3 | 3 << 6;
const NON_TB_MIN_TIME_BETWEEN_MSR: u16 = 7;
const NON_TB_MAX_TIME_BETWEEN_MSR: u16 = 1000;

/// The responder commands the firmware advertises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::iwlwifi) struct Firmware {
    /// `iwl_fw_lookup_cmd_ver(.., TOF_RESPONDER_CONFIG_CMD, 6)`.
    pub config: u8,
    /// `iwl_fw_lookup_cmd_ver(.., TOF_RESPONDER_DYN_CONFIG_CMD, 2)`.
    pub dynamic: u8,
}

impl Firmware {
    /// FTM_CALIBRATED with a TOF_RESPONDER_CONFIG_CMD layout Linux builds.
    pub(in crate::iwlwifi) fn of(hw: &Hardware) -> Option<Self> {
        let firmware = Self {
            config: hw
                .version(LOCATION_GROUP, TOF_RESPONDER_CONFIG_CMD)
                .map_or(6, |v| v.0),
            dynamic: hw
                .version(LOCATION_GROUP, TOF_RESPONDER_DYN_CONFIG_CMD)
                .map_or(2, |v| v.0),
        };
        (hw.firmware_capa(CAPA_FTM_CALIBRATED) && (6..=10).contains(&firmware.config))
            .then_some(firmware)
    }
}

/// `iwl_mvm_ftm_responder_cmd`: the channel, width (NL80211_CHAN_WIDTH_*),
/// control frequency and centre, band, our address and the AP's broadcast
/// station.
pub(in crate::iwlwifi) fn config_command(
    version: u8,
    chandef: &pmsr::Chandef,
    own: [u8; 6],
    bcast_sta: u8,
) -> Result<Vec<u8>, i32> {
    let mut valid = VALID_CHAN_INFO | VALID_BSSID | VALID_STA_ID;
    let mut out = alloc::vec![0u8; if version >= 9 { 32 } else { 28 }];
    if version >= 10 {
        // iwl_mvm_phy_band_from_nl80211.
        out[13] = match chandef.band() {
            pmsr::BAND_2GHZ => 1,
            pmsr::BAND_6GHZ => 2,
            _ => 0,
        };
    }
    if version >= 9 {
        // "Use a default of bss_color=1 for now".
        valid |= VALID_BSS_COLOR | VALID_MIN_MAX_TIME_BETWEEN_MSR;
        out[9] = 1;
        out[28..30].copy_from_slice(&NON_TB_MIN_TIME_BETWEEN_MSR.to_le_bytes());
        out[30..32].copy_from_slice(&NON_TB_MAX_TIME_BETWEEN_MSR.to_le_bytes());
    }
    if version >= 8 {
        // iwl_mvm_ftm_responder_set_ndp.
        out[26] = NDP_PARAMS;
        out[27] = NDP_PARAMS;
        valid |= VALID_NDP_PARAMS;
    }
    // iwl_mvm_ftm_responder_set_bw_v2 (v7+) / _v1.
    let width = chandef.width;
    out[8] = if version >= 7 {
        match width {
            pmsr::WIDTH_20_NOHT => 0,
            pmsr::WIDTH_20 => 1,
            pmsr::WIDTH_40 => 1 | 1 << 4,
            pmsr::WIDTH_80 => 2 | 2 << 4,
            pmsr::WIDTH_160 if version >= 9 => 3 | 3 << 4,
            _ => return Err(EOPNOTSUPP),
        }
    } else {
        match width {
            pmsr::WIDTH_20_NOHT => 0,
            pmsr::WIDTH_20 => 1,
            pmsr::WIDTH_40 => 2,
            pmsr::WIDTH_80 => 3,
            _ => return Err(EOPNOTSUPP),
        }
    };
    if width > pmsr::WIDTH_20 {
        // iwl_mvm_get_ctrl_pos.
        let offset = chandef.center_freq as i32 - chandef.center_freq1 as i32;
        if offset != 0 {
            let index = ((offset.unsigned_abs() - 10) / 20) as u8;
            out[11] = (index & 0x3) | ((index & 0x4) << 1) | if offset > 0 { 0x4 } else { 0 };
        }
    }
    out[10] = chandef.channel();
    out[12] = bcast_sta;
    out[20..26].copy_from_slice(&own);
    out[0..4].copy_from_slice(&valid.to_le_bytes());
    Ok(out)
}

/// `iwl_mvm_ftm_responder_dyn_cfg_cmd`: the LCI and civic Measurement
/// Report elements (v2: lengths then the 4-aligned elements; v3: fixed
/// buffers with valid flags). Unknown versions are -EOPNOTSUPP.
pub(in crate::iwlwifi) fn dynamic_command(
    version: u8,
    lci: &[u8],
    civic: &[u8],
) -> Result<Vec<u8>, i32> {
    if lci.len() > u8::MAX as usize || civic.len() > u8::MAX as usize {
        return Err(EINVAL);
    }
    let element = |body: &[u8]| {
        let mut out = alloc::vec![MEASURE_REPORT, body.len() as u8];
        out.extend_from_slice(body);
        out
    };
    match version {
        2 => {
            let aligned = |len: usize| (len + 2 + 3) & !3;
            if aligned(lci.len()) + aligned(civic.len()) > LCI_CIVIC_MAX {
                return Err(ENOBUFS);
            }
            let mut out = Vec::new();
            out.extend_from_slice(&(lci.len() as u32 + 2).to_le_bytes());
            out.extend_from_slice(&(civic.len() as u32 + 2).to_le_bytes());
            for body in [lci, civic] {
                let mut part = element(body);
                part.resize(aligned(body.len()), 0);
                out.extend_from_slice(&part);
            }
            Ok(out)
        }
        3 => {
            if lci.len() + 2 > LCI_MAX || civic.len() + 2 > LCI_MAX {
                return Err(ENOBUFS);
            }
            // cipher, valid_flags (LCI | CIVIC), lci_len, civic_len,
            // lci_buf[160], civic_buf[160], hltk[32], addr[6], reserved[2].
            let mut out = alloc::vec![0u8; 4 + 2 * LCI_MAX + 32 + 8];
            out[1] = 1 | 1 << 1;
            out[2] = lci.len() as u8 + 2;
            out[3] = civic.len() as u8 + 2;
            let lci = element(lci);
            out[4..4 + lci.len()].copy_from_slice(&lci);
            let civic = element(civic);
            out[4 + LCI_MAX..4 + LCI_MAX + civic.len()].copy_from_slice(&civic);
            Ok(out)
        }
        _ => Err(EOPNOTSUPP),
    }
}

/// The AP plan's chandef (the native AP owners run 20 MHz, HT or not).
fn chandef(plan: &Plan) -> pmsr::Chandef {
    pmsr::Chandef {
        center_freq: plan.config.frequency_mhz,
        width: plan.config.channel_width,
        center_freq1: plan
            .config
            .center_freq1_mhz
            .unwrap_or(plan.config.frequency_mhz),
        center_freq2: 0,
    }
}

/// `iwl_mvm_ftm_start_responder` for a started AP whose configuration
/// enables the responder; `config` replaces the plan's (SET_BEACON).
pub(in crate::iwlwifi) async fn start(
    hw: &mut Hardware,
    firmware: Option<Firmware>,
    plan: &Plan,
    own: [u8; 6],
    config: Option<&narf_wireless::FtmResponderConfig>,
) {
    let (Some(firmware), Some(config)) = (firmware, config.or(plan.config.ftm_responder.as_ref()))
    else {
        return;
    };
    if plan.go.is_some() {
        return; // "Cannot start responder, not in AP mode" (vif->p2p)
    }
    let result = async {
        let command = config_command(firmware.config, &chandef(plan), own, super::ap_wire::BCAST)?;
        super::ap_session::command(hw, LOCATION_GROUP, TOF_RESPONDER_CONFIG_CMD, &command)
            .await
            .map_err(|_| 5)?;
        // mac80211 keeps ftmr_params only with LCI or civic location.
        if !config.lci.is_empty() || !config.civicloc.is_empty() {
            let command = dynamic_command(firmware.dynamic, &config.lci, &config.civicloc)?;
            super::ap_session::command(hw, LOCATION_GROUP, TOF_RESPONDER_DYN_CONFIG_CMD, &command)
                .await
                .map_err(|_| 5)?;
        }
        Ok::<(), i32>(())
    }
    .await;
    if let Err(errno) = result {
        narf_console::klog!("iwlwifi: Failed to enable FTM responder ({})", -errno);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "ftm_responder_tests.rs"]
mod tests;
