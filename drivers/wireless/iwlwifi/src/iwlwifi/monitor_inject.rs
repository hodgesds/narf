// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Monitor frame injection onto the monitor station's TID-8 queue. Linux
//! mvm/tx.c `iwl_mvm_tx_skb_non_sta` → `iwl_mvm_set_tx_params` (new TX API:
//! ENCRYPT_DIS without a hardware key, CMD_RATE because no station is
//! given) with `iwl_mvm_get_tx_rate_n_flags`, and mld/tx.c
//! `iwl_mld_fill_tx_cmd` with `iwl_mld_get_tx_rate_n_flags`. The radiotap
//! parse is mac80211's (`narf_wireless::monitor::parse_tx`).
use narf_wireless::monitor::{TxInjection, TxRateKind};

/// IWL_RATE_*_INDEX bitrates in 500kbps units: CCK 0..3, OFDM 4..11.
const LEGACY: [u8; 12] = [2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];
const FIRST_OFDM: u8 = 4;
const MOD_HT: u32 = 2 << 8;
const MOD_VHT: u32 = 3 << 8;
const MOD_OFDM: u32 = 1 << 8;
const ANT_POS: u32 = 14;
const NSS: u32 = 1 << 5;
const SGI: u32 = 1 << 20;
const LDPC: u32 = 1 << 16;
const STBC: u32 = 1 << 17;

/// The injection consumer of one listener session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Injector {
    /// The monitor chandef width (`ieee80211_rate_bw_usable`).
    pub width_mhz: u32,
    pub two_ghz: bool,
    /// Valid TX antenna mask (NVM `valid_tx_ant`).
    pub tx_chains: u32,
    /// `mvm->fw_rates_ver` / MLD (always 3).
    pub rates_version: u8,
}

/// `iwl_mvm_next_antenna(valid, 0)`: the management antenna Linux starts
/// from (`iwl_mvm_toggle_tx_ant` at op-mode start; MLD likewise).
pub(super) fn management_antenna(valid: u32) -> u32 {
    for index in [1u32, 0] {
        if valid & (1 << index) != 0 {
            return index;
        }
    }
    0
}

/// IWL rate index of a radiotap RATE value, by bitrate.
pub(super) fn legacy_index(rate_500kbps: u8, two_ghz: bool) -> Option<u8> {
    let index = LEGACY.iter().position(|&r| r == rate_500kbps)? as u8;
    // A 5GHz sband has only the OFDM rates (RATES_52_OFFSET).
    (two_ghz || index >= FIRST_OFDM).then_some(index)
}

/// `iwl_mvm_convert_rate_idx` / `iwl_mld_mac80211_rate_idx_to_fw` for an
/// IWL index; `None` takes `iwl_*_get_lowest_rate` of a monitor vif with no
/// basic rates: 1Mbps CCK on 2.4GHz, else 6Mbps OFDM.
fn legacy(index: Option<u8>, two_ghz: bool) -> u32 {
    let index = index.unwrap_or(if two_ghz { 0 } else { FIRST_OFDM });
    if index < FIRST_OFDM {
        u32::from(index)
    } else {
        MOD_OFDM | u32::from(index - FIRST_OFDM)
    }
}

impl Injector {
    /// `rate_n_flags` for an injected frame, in the firmware's rate format.
    pub(super) fn rate(&self, injection: &TxInjection) -> u32 {
        let antennas = if injection.antennas != 0 {
            u32::from(injection.antennas & 3) << ANT_POS
        } else {
            (1 << management_antenna(self.tx_chains)) << ANT_POS
        };
        let width = |mhz: u32| match mhz {
            40 => 1 << 11,
            80 => 2 << 11,
            160 => 3 << 11,
            _ => 0,
        };
        let rate = match injection.rate {
            Some(rate) => match rate.kind {
                TxRateKind::Vht { mcs, nss } => {
                    // NSS is the 0-based field value; Linux mvm/mld pass
                    // ieee80211_rate_get_vht_nss()'s 1-based count to
                    // u32_encode_bits, which swaps 1 and 2 streams.
                    MOD_VHT
                        | u32::from(mcs & 0xf)
                        | if nss >= 2 { NSS } else { 0 }
                        | if rate.short_gi { SGI } else { 0 }
                        | width(rate.width_mhz)
                }
                TxRateKind::Ht(index) => {
                    MOD_HT
                        | u32::from(index & 7)
                        | if index > 7 { NSS } else { 0 }
                        | if rate.short_gi { SGI } else { 0 }
                        | width(rate.width_mhz.min(40))
                        | if injection.ldpc { LDPC } else { 0 }
                        | if injection.stbc != 0 { STBC } else { 0 }
                }
                TxRateKind::Legacy(value) => {
                    legacy(legacy_index(value, self.two_ghz), self.two_ghz)
                }
            },
            None => legacy(None, self.two_ghz),
        } | antennas;
        // iwl_mvm_v3_rate_to_fw: format v2 keeps NSS in bit 4.
        if self.rates_version == 2 {
            (rate & !NSS) | ((rate & NSS) >> 1)
        } else {
            rate
        }
    }

    /// Parse an injected radiotap frame: the MPDU range, its MAC header
    /// length and the rate, or `None` for a frame mac80211 would drop.
    pub(super) fn prepare(&self, frame: &[u8]) -> Option<(core::ops::Range<usize>, usize, u32)> {
        let injection = narf_wireless::monitor::parse_tx(frame, self.width_mhz).ok()?;
        Some((
            injection.header_len..injection.end,
            injection.mac_header_len,
            self.rate(&injection),
        ))
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "monitor_inject_tests.rs"]
mod tests;
