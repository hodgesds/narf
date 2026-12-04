// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.
//! Pure AX-v0 monitor program metadata, not mode/RF/capture authority.
//! Linux7.3-rc4 mac80211 configure_filter, phy PHYSTS, fw role/join.
//! Unreferenced draft until the same-native role/capture owner is complete.
use narf_wireless::monitor::Channel;
pub(super) const IFTYPE: u32 = 6;
pub(super) const CMAC_TX: u32 = 1 << 29;
pub(super) const SNIFFER: u32 = 1;
pub(super) const RX_FILTER: u32 = 0xce20;
pub(super) const FORWARD: [u32; 3] = [0xce24, 0xce28, 0xce2c];
pub(super) const TO_HOST: u32 = 0x55555555;
/// Only receive-only CONTROL/OTHER_BSS requests. Bad FCS/PLCP, cooked,
/// active ACK generation and injection/skip-TX semantics are not promised.
pub(super) fn flags(value: u32) -> bool {
    value & !((1 << 3) | (1 << 4)) == 0
}
/// Typed 20MHz primary (2.4GHz 1..=13 or a 5GHz `operating_channel::GHZ5`
/// primary) of an exact NOHT/HT20 monitor chandef. Wider channels/other
/// bands have their separate native/qualification rows; never narrow a
/// request. The caller still requires the primary to be signed-admitted
/// (`Native::admitted_channels`).
pub(super) fn channel(value: Channel) -> Option<u8> {
    let (base, primaries) = match value.frequency_mhz {
        2412..=2472 => (2407, 1..=13),
        5180..=5885 => (5000, 36..=177),
        _ => return None,
    };
    let offset = value.frequency_mhz - base;
    let primary = u8::try_from(offset / 5).ok()?;
    (offset % 5 == 0
        && primaries.contains(&primary)
        && (primary <= 13 || super::operating_channel::GHZ5.contains(&primary))
        && matches!(value.width, 0 | 1)
        && value.center1_mhz == value.frequency_mhz
        && value.center2_mhz == 0)
        .then_some(primary)
}
/// Center frequency of a typed 2.4GHz (1..=13) or 5GHz primary (cfg80211
/// `ieee80211_channel_to_freq_khz`).
pub(super) const fn frequency(primary: u8) -> u32 {
    if primary <= 14 {
        2407 + 5 * primary as u32
    } else {
        5000 + 5 * primary as u32
    }
}
/// Actual firmware role MONITOR7, SELF_ROLE_NONE0, MACID0/MAC0/port0.
/// This is an exact payload; no enum can install a native role by itself.
pub(super) fn role(remove: bool) -> [u8; 4] {
    (7u32 << 13 | u32::from(remove) << 10).to_le_bytes()
}
/// Source monitor mapping retains NoLink/no trigger, explicit disconnect.
pub(super) fn join() -> [u8; 4] {
    (7u32 << 26 | 1 << 8).to_le_bytes()
}
/// Source receive filter: preserve its actual max-MPDU/UID settings while
/// disabling address/BSSID/CAM gating and refusing error/unsupported frames.
/// Native must read/write/readback under the exact current monitor program.
pub(super) fn receive_filter(old: u32) -> Option<u32> {
    if old == u32::MAX {
        return None;
    }
    let reject = (1 << 1)
        | (1 << 2)
        | (1 << 3)
        | (1 << 4)
        | (1 << 5)
        | (1 << 6)
        | (1 << 7)
        | (1 << 11)
        | (1 << 12)
        | (1 << 13);
    Some(old & !reject | SNIFFER)
}
/// NoLink port0: no beacon/prohibit/BSSID-fit/TSF synchronization/force TX.
/// CMAC TX is separately and continuously disabled by the native owner.
pub(super) fn port(old: u32) -> Option<u32> {
    if old == u32::MAX {
        return None;
    }
    let clear = (3 << 10) | (1 << 16) | (1 << 13) | (1 << 12) | (1 << 9) | (1 << 4) | (1 << 3);
    Some(old & !clear | 1 << 2)
}
/// Source AX PHYSTS pages. Reserved9 is skipped; monitor adds actual IE09
/// and MU IE10, without inventing signal/rate metadata for other packets.
pub(super) fn physts(page: u8, old: u32) -> Option<u32> {
    if old == u32::MAX || page >= 16 || page == 9 {
        return None;
    }
    Some(match page {
        6 | 7 => old | 1 << 13 | 1 << 9 | 1 << 10,
        10 => old | 1 << 13 | 1 << 1,
        11 => old & !0xf0 | 1 << 1,
        12 => old & !0xf0,
        13 => old & !0xf0 | 1 << 20,
        14 | 15 => old & !0xf0 | 1 << 20 | 1 << 9,
        _ => old,
    })
}
/// Validate four ACTUAL captured RF channel readbacks (pathA/B legacy and
/// direct), not a requested/configured channel. A future opaque same-native
/// receipt may be constructed only after these reads and current PHY/MAC
/// source proof; this pure predicate itself grants no capture/retune/RF.
/// Expected value is rtw8852b_rfk.c `_ch_setting`/`_bw_setting` for this
/// actual primary: CFGCH CH=primary, BW=20M(3), BW2, and on 5GHz
/// `CFGCH_BAND1_5G` (bit16) | `CFGCH_BAND0_5G` (bit8); 2.4GHz band bits 0.
pub(super) fn observed_channel(words: [u32; 4], primary: u8) -> bool {
    let band = if (1..=13).contains(&primary) {
        0
    } else if super::operating_channel::GHZ5.contains(&primary) {
        0x10100
    } else {
        return false;
    };
    words
        .into_iter()
        .all(|word| word <= 0xfffff && word & 0x3ffff == 0x1c00 | band | u32::from(primary))
}
