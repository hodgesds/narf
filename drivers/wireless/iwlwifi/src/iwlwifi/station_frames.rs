// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Userspace management frames of a station interface, shared by the
//! Gen3 (device.rs + connection_frames.rs) and Gen2 (mvm_device.rs +
//! mvm_station_frames.rs) netdevs.
//!
//! RX: which received Action frames mac80211's station handlers consume
//! (rx.c `ieee80211_rx_h_action`) and which reach
//! `ieee80211_rx_h_userspace_mgmt` -> `cfg80211_rx_mgmt_ext`; nl80211 owns
//! the registrations (`narf_wireless::nl80211::rx_mgmt`).
//!
//! TX: `ieee80211_mgmt_tx` (offchannel.c) for a station vif without a
//! remain-on-channel: the frame goes out through the AP station on the
//! operating channel (`iwl_mvm_mac_tx` "If there is no sta, and it's not
//! offchannel - send through AP"; mld only through the AP's own TXQ), with
//! the sequence number, PMF protection and management rate the driver
//! owns.
// The module build delivers no userspace management frames.
#![cfg_attr(not(feature = "builtin"), allow(dead_code))]
use super::rates::Rates;
use alloc::{collections::VecDeque, vec::Vec};

/// mac80211 `ieee80211_default_mgmt_stypes[NL80211_IFTYPE_STATION].rx`:
/// Action, Authentication (PASN) and Probe Request.
pub(super) const RX_STYPES: u16 = (1 << (0xd0 >> 4)) | (1 << (0xb0 >> 4)) | (1 << (0x40 >> 4));

/// `WLAN_CATEGORY_*`.
const SPECTRUM_MGMT: u8 = 0;
const BACK: u8 = 3;
const PUBLIC: u8 = 4;
const HT: u8 = 7;
const SA_QUERY: u8 = 8;
const PROTECTED_DUAL: u8 = 9;
const WNM_UNPROTECTED: u8 = 11;
const SELF_PROTECTED: u8 = 15;
const UNPROT_DMG: u8 = 20;
const VHT: u8 = 21;
const S1G: u8 = 22;
const PROTECTED_EHT: u8 = 37;
const VENDOR_SPECIFIC: u8 = 127;

/// One frame for `cfg80211_rx_mgmt_ext`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Received {
    pub frame: Vec<u8>,
    pub frequency_mhz: u32,
    pub signal_dbm: i8,
    pub link_id: Option<u8>,
    /// A Timing Measurement / FTM frame's GP2 RX (t2) and ACK TX (t3)
    /// times in 10 ns units (time_sync.rs).
    pub times: Option<(u64, u64)>,
}

/// The frames a station owner collected for userspace in one receive pass
/// (bounded; a full inbox drops the newest frame, as an RX ring would).
#[derive(Default)]
pub(super) struct Inbox {
    frames: VecDeque<Received>,
    /// The time-sync peer and its TM/FTM frames held for their
    /// notification (`iwl_mvm_time_sync_frame`).
    time_sync: Option<[u8; 6]>,
    held: super::time_sync::Held,
}
impl Inbox {
    const DEPTH: usize = 16;
    pub fn push(&mut self, frame: Received) {
        let peer = frame.frame.get(10..16);
        if self.time_sync.is_some_and(|sync| peer == Some(&sync[..]))
            && super::time_sync::measurement_token(&frame.frame).is_some()
        {
            self.held.hold(frame);
            return;
        }
        self.queue(frame);
    }
    fn queue(&mut self, frame: Received) {
        if self.frames.len() < Self::DEPTH {
            self.frames.push_back(frame);
        }
    }
    /// The configured peer; another (or none) drops the held frames
    /// (`skb_queue_purge`).
    pub fn set_time_sync(&mut self, peer: Option<[u8; 6]>) {
        if self.time_sync != peer {
            self.held.clear();
        }
        self.time_sync = peer;
    }
    /// A measurement notification releases its frame with the times.
    pub fn measured(&mut self, times: &super::time_sync::Times) {
        if let Some(frame) = self.held.release(times) {
            self.queue(frame);
        }
    }
    pub fn time_sync_peer(&self) -> Option<[u8; 6]> {
        self.time_sync
    }
    pub fn take(&mut self) -> Vec<Received> {
        self.frames.drain(..).collect()
    }
}

/// `_ieee80211_is_robust_mgmt_frame` for an unprotected Action frame.
pub(super) fn robust(category: u8) -> bool {
    !matches!(
        category,
        PUBLIC | HT | WNM_UNPROTECTED | SELF_PROTECTED | UNPROT_DMG | VHT | S1G | VENDOR_SPECIFIC
    )
}

/// The Action frames mac80211's station handlers consume (queue, handle or
/// mark malformed) in `ieee80211_rx_h_action`, so that they never reach
/// userspace: every Block Ack and HT action, SA Query Request, spectrum
/// measurement request and channel switch, (protected dual of) public
/// extended channel switch from the AP, VHT operating-mode and group-ID
/// notifications, and the station's Protected EHT actions (TTLM request,
/// response and teardown, EPCS enable response and teardown, link
/// reconfiguration response).
pub(super) fn kernel_action(body: &[u8], from_ap: bool) -> bool {
    // A frame without an action code is runt or malformed for every
    // category a station receives (IEEE80211_MIN_ACTION_SIZE).
    let [category, action, ..] = *body else {
        return true;
    };
    match category {
        BACK | HT => true,
        SA_QUERY => action == 0,
        SPECTRUM_MGMT => matches!(action, 0 | 4),
        PUBLIC | PROTECTED_DUAL => from_ap && action == 4,
        VHT => matches!(action, 1 | 2),
        PROTECTED_EHT => matches!(action, 0 | 1 | 2 | 4 | 5 | 12),
        _ => false,
    }
}

/// A frame from a transmitter other than the AP reaches userspace only as
/// a Public, Self-Protected or Spectrum Management Action frame
/// (`ieee80211_rx_h_action`: no `rx->sta`), or as a PASN Authentication
/// frame; it is never protected.
pub(super) fn foreign_eligible(frame: &[u8]) -> bool {
    if frame.len() < 26 || frame[1] & 0x40 != 0 {
        return false;
    }
    match frame[0] {
        0xd0 => {
            matches!(frame[24], PUBLIC | SELF_PROTECTED | SPECTRUM_MGMT)
                && !kernel_action(&frame[24..], false)
        }
        0xb0 => true,
        _ => false,
    }
}

/// The frame as cfg80211 passes it up: the received 24-octet header (its
/// Protected bit kept) with the decrypted body.
pub(super) fn reassemble(header: &[u8], body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(24 + body.len());
    frame.extend_from_slice(&header[..24]);
    frame.extend_from_slice(body);
    frame
}

/// Where `ieee80211_mgmt_tx` sends a station frame when this interface has
/// no remain-on-channel. `associated` is the AP address and the operating
/// frequencies (every link of an MLO association).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Route {
    /// `ieee80211_tx_skb_tid`: on-channel through the AP station.
    Ap,
    /// mld `iwl_mld_get_tx_queue_id`: a station vif's frame without a
    /// station TXQ and not off-channel is dropped (no ACK).
    Drop,
}

/// `-EINVAL` / `-EBUSY` of `ieee80211_mgmt_tx` (the caller has run
/// cfg80211's checks; off-channel is never requested: the station
/// interface advertises no WIPHY_FLAG_OFFCHAN_TX).
pub(super) const EINVAL: i32 = 22;
pub(super) const EBUSY: i32 = 16;

pub(super) fn route(
    frame: &[u8],
    frequency_mhz: u32,
    ap: Option<[u8; 6]>,
    frequencies: &[u32],
    mlo: bool,
    mvm: bool,
) -> Result<Route, i32> {
    let Some(ap) = ap else {
        // !associated: need_offchan, which needs a channel and then
        // the off-channel flag.
        return Err(if frequency_mhz == 0 { EINVAL } else { EBUSY });
    };
    let to_ap = frame.get(4..10) == Some(&ap[..]);
    let on_channel = frequency_mhz == 0 || frequencies.contains(&frequency_mhz);
    // An MLO frame to a peer other than the AP MLD finds no link whose
    // address is the MLD source address: no chanctx, need_offchan.
    if !on_channel || mlo && !to_ap {
        return Err(EBUSY);
    }
    Ok(if to_ap || mvm { Route::Ap } else { Route::Drop })
}

/// The user frame as the AP station's queue sends it: the driver's
/// sequence number (`ieee80211_tx_h_sequence`) and, for a robust frame
/// under PMF with a pairwise key, the Protected bit the firmware encrypts
/// on (`ieee80211_tx_h_select_key` -> `ieee80211_use_mfp`).
pub(super) fn prepare(frame: &[u8], sequence: u16, protect: bool) -> Vec<u8> {
    let mut out = frame.to_vec();
    out[22..24].copy_from_slice(&((sequence & 4095) << 4).to_le_bytes());
    let robust = match out[0] {
        0xa0 | 0xc0 => true,
        0xd0 => out[1] & 0x40 != 0 || robust(out[24]),
        _ => false,
    };
    if protect && robust {
        out[1] |= 0x40;
    }
    out
}

/// The management rate (`rates::Rates::management_rate`), or with
/// NL80211_ATTR_TX_NO_CCK_RATE the lowest basic OFDM rate (6 Mb/s if the
/// BSS has none), as `rate_control_send_low` skips CCK.
pub(super) fn rate(rates: Rates, antenna: u32, no_cck: bool) -> u32 {
    if !no_cck || rates.basic & 0xf == 0 {
        return rates.management_rate(antenna);
    }
    // RATES[4..] are 6, 9, 12, 18, 24, 36, 48 and 54 Mb/s, ascending.
    let ofdm = (4..12).find(|i| rates.basic & (1 << i) != 0).unwrap_or(4);
    (antenna << 14) | 0x100 | (ofdm as u32 - 4)
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "station_frames_tests.rs"]
mod tests;
