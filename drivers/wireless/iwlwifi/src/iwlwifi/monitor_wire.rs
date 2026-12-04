// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Monitor (NL80211_IFTYPE_MONITOR) firmware contexts. Linux mld/iface.c
//! (`iwl_mld_mac80211_iftype_to_fw`, the MONITOR filter in
//! `iwl_mld_mac_fw_action`, `iwl_mld_set_wifi_gen`), mvm/mld-mac.c
//! (`iwl_mvm_mld_mac_ctxt_cmd_listener`), mld/sta.c (`iwl_mld_add_mon_sta`)
//! and mvm/phy-ctxt.c (`iwl_mvm_get_ctrl_pos`); cfg80211
//! `cfg80211_chandef_usable` for the selected receive channel.
//! Encoding a context grants no receive or transmit authority.
use super::{boot_context::put32, ht_vht::Local, native_band, station_api};
use narf_wireless::{monitor::Channel, WirelessError};

pub(super) const IFTYPE: u32 = 6;

/// NL80211_MNTR_FLAG_CONTROL (3) and _OTHER_BSS (4) only adjust mac80211's
/// FIF_* filter totals, which the fixed listener filter already passes.
/// FCSFAIL/PLCPFAIL need bad-CRC delivery, COOK_FRAMES is rejected by
/// cfg80211, ACTIVE needs ACK generation and SKIP_TX/no-SKIP_TX need
/// transmit status reporting: none of them is accepted.
pub(super) fn flags_supported(flags: u32) -> bool {
    flags & !((1 << 3) | (1 << 4)) == 0
}

/// MAC_CFG_FILTER_PROMISC | ACCEPT_CONTROL_AND_MGMT | ACCEPT_GRP |
/// ACCEPT_BEACON | ACCEPT_PROBE_REQ.
pub(super) const LISTENER_FILTER: u32 = 1 | 2 | 4 | 8 | 0x20;

/// FW_MAC_TYPE_LISTENER (fw/api/mac.h).
pub(super) const FW_MAC_TYPE_LISTENER: u32 = 2;

/// MAC_CONFIG_CMD for the monitor MAC. The MLD op-mode reports the
/// hardware's HE (and EHT) support for a sniffer; mvm's MLD API takes HE
/// only from link configuration, which a monitor never sets.
pub(super) fn mac(action: u32, own: [u8; 6], mld: bool, eht: bool) -> [u8; 52] {
    let mut body = station_api::mac(action, own, None);
    put32(&mut body, 8, FW_MAC_TYPE_LISTENER);
    put32(&mut body, 20, LISTENER_FILTER);
    if mld {
        // MAC_CONTEXT_CONFIG_CMD_API_S_VER_3 wifi_gen: u8 fields.
        body[24] = 1;
        body[26] = u8::from(eht);
    }
    body
}

/// STA_CONFIG_CMD for `mon_sta`/`snif_sta`: STATION_TYPE_BCAST_MGMT with
/// no peer address, MFP set for the broadcast-management type, on link 0.
pub(super) fn station(id: u8) -> [u8; 104] {
    let mut body = station_api::peer([0; 6]);
    put32(&mut body, 0, u32::from(id));
    put32(&mut body, 24, 1);
    put32(&mut body, 36, 1);
    body
}

/// `IWL_MAX_TID_COUNT`: the monitor station's injection queue TID.
pub(super) const TID: u8 = 8;

/// A validated monitor channel definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Plan {
    pub primary: native_band::Channel,
    /// IWL_PHY_CHANNEL_MODE20/40/80/160.
    pub width: u8,
    pub ctrl_pos: u8,
}

impl Plan {
    /// `cfg80211_chandef_usable` against the actual NVM: every 20MHz
    /// subchannel valid, the control channel's HT40 direction and the
    /// 40/80/160MHz NVM width flags. 80+80 and 320MHz are not offered.
    pub fn new(
        channel: Channel,
        phy: Local,
        channels: &[u8],
        six: &[native_band::Channel],
    ) -> Result<Self, WirelessError> {
        let primary_mhz = channel.frequency_mhz;
        let (band, number) = narf_wireless::association::channel::from_frequency_band(primary_mhz)
            .ok_or(WirelessError::InvalidArgs)?;
        let primary = match band {
            narf_wireless::association::channel::Band::Ghz6 => native_band::Channel::six(number),
            _ => native_band::Channel::legacy(number),
        }
        .filter(|c| c.frequency() == primary_mhz)
        .ok_or(WirelessError::InvalidArgs)?;
        let (width, span) = match channel.width {
            0 | 1 => (0u8, 20u32),
            2 => (1, 40),
            3 => (2, 80),
            5 => (3, 160),
            _ => return Err(WirelessError::NotSupported),
        };
        if channel.center2_mhz != 0 {
            return Err(WirelessError::NotSupported);
        }
        let center = channel.center1_mhz;
        let low = center
            .checked_sub(span / 2 - 10)
            .ok_or(WirelessError::InvalidArgs)?;
        if primary_mhz < low
            || primary_mhz > center + span / 2 - 10
            || (primary_mhz - low) % 20 != 0
        {
            return Err(WirelessError::InvalidArgs);
        }
        let enabled = |mhz: u32| -> Option<native_band::Channel> {
            let channel = native_band::Channel::from_frequency(
                u8::try_from(match primary.band {
                    native_band::Band::Two if mhz == 2484 => 14,
                    native_band::Band::Two => (mhz.checked_sub(2407)?) / 5,
                    native_band::Band::Five => (mhz.checked_sub(5000)?) / 5,
                    native_band::Band::Six => (mhz.checked_sub(5950)?) / 5,
                })
                .ok()?,
                mhz,
            )?;
            (channel.band == primary.band
                && match channel.band {
                    native_band::Band::Six => six.contains(&channel),
                    _ => channels.contains(&channel.number),
                })
            .then_some(channel)
        };
        let mut subchannels = alloc::vec::Vec::new();
        for i in 0..span / 20 {
            subchannels.push(enabled(low + 20 * i).ok_or(WirelessError::InvalidArgs)?);
        }
        let legacy_bit = |mask: u64, channel: native_band::Channel| {
            channel
                .index()
                .is_some_and(|index| index < 51 && mask & (1u64 << index) != 0)
        };
        let six_bit =
            |map: u64, channel: native_band::Channel| map & (1u64 << (channel.number / 4)) != 0;
        let permitted = match (primary.band, width) {
            (_, 0) => true,
            (native_band::Band::Six, w) => {
                phy.he
                    && subchannels
                        .iter()
                        .all(|c| six_bit(phy.six_widths[usize::from(w - 1)], *c))
            }
            (band, 1) => {
                // iwl_get_channel_flags: 2.4GHz HT40+ up to channel 9 and
                // HT40- from channel 5; 5GHz pairs are fixed by index.
                let above = center > primary_mhz;
                let direction = match band {
                    native_band::Band::Two if above => primary.number <= 9,
                    native_band::Band::Two => primary.number >= 5,
                    _ => primary
                        .index()
                        .is_some_and(|index| ((index - 14) % 2 == 0) == above),
                };
                phy.ht && direction && legacy_bit(phy.width40_channels, primary)
            }
            (native_band::Band::Five, 2) => {
                phy.vht
                    && subchannels
                        .iter()
                        .all(|c| legacy_bit(phy.width80_channels, *c))
            }
            (native_band::Band::Five, 3) => {
                phy.permits160(u8::try_from((center - 5000) / 5).unwrap_or(0))
            }
            _ => false,
        };
        if !permitted {
            return Err(WirelessError::InvalidArgs);
        }
        Ok(Self {
            primary,
            width,
            ctrl_pos: ctrl_pos(primary_mhz, center),
        })
    }

    /// The chandef width in MHz.
    pub fn width_mhz(&self) -> u32 {
        20 << self.width
    }

    /// Every 20MHz subchannel number, ascending (2.4/5GHz only).
    pub fn subchannels(&self) -> alloc::vec::Vec<u8> {
        let primary = i32::from(self.primary.number);
        let pos = self.ctrl_pos;
        // iwl_mvm_get_ctrl_pos inverse (see ctrl_pos).
        let magnitude = i32::from((pos & 3) | ((pos >> 1) & 4)) * 20 + 10;
        let center = if self.width == 0 {
            primary
        } else if pos & 4 != 0 {
            primary - magnitude / 5
        } else {
            primary + magnitude / 5
        };
        let half = (self.width_mhz() as i32 / 2 - 10) / 5;
        (0..(1i32 << self.width))
            .filter_map(|i| u8::try_from(center - half + 4 * i).ok())
            .collect()
    }

    /// PHY_CONTEXT_CMD in the canonical MLD layout `station_api::phy`
    /// uses; runtime adapters convert it for API89 and API77.
    pub fn phy(&self, action: u32) -> [u8; 32] {
        let mut body = station_api::phy_channel(action, self.primary);
        body[13] = self.width;
        body[14] = self.ctrl_pos;
        body[28] = if self.width == 0 {
            4
        } else {
            self.ctrl_pos ^ 4
        };
        body
    }
}

/// `iwl_mvm_get_ctrl_pos`: 0..7 offset with bit2 moved to OFFS_EXT, plus
/// IWL_PHY_CTRL_POS_ABOVE when the control channel lies above the center.
pub(super) fn ctrl_pos(primary_mhz: u32, center_mhz: u32) -> u8 {
    let offset = primary_mhz as i64 - center_mhz as i64;
    if offset == 0 {
        return 0;
    }
    let value = ((offset.unsigned_abs() - 10) / 20) as u8;
    (value & 3) | ((value & 4) << 1) | if offset > 0 { 4 } else { 0 }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "monitor_wire_tests.rs"]
mod tests;
