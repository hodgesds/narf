// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Peer measurement (cfg80211 `net/wireless/pmsr.c`, the
//! `cfg80211_pmsr_*` structures of `include/net/cfg80211.h`): the FTM
//! request a driver's `start_pmsr` receives, the results it reports and
//! the capability a wiphy advertises in `NL80211_ATTR_PEER_MEASUREMENTS`.
//!
//! The nl80211 side (NL80211_CMD_PEER_MEASUREMENT_START parsing, the
//! per-wdev request list, PEER_MEASUREMENT_RESULT / _COMPLETE unicast to
//! the requesting socket, abort on socket release and on wdev down) is in
//! `nl80211/pmsr.rs`. A driver reports through
//! [`crate::nl80211::pmsr_report`] and [`crate::nl80211::pmsr_complete`].
//!
//! Proximity detection (`NL80211_PMSR_FTM_REQ_TYPE_PD`), responder-role
//! (RSTA) ranging and per-role peer limits are parsed as cfg80211 does,
//! but no capability for them is modelled, so a request asking for them is
//! refused exactly as cfg80211 refuses it on a wiphy without the bits.
use alloc::vec::Vec;

/// `enum nl80211_peer_measurement_type`.
pub const TYPE_FTM: u16 = 1;

/// `enum nl80211_peer_measurement_status`.
pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_REFUSED: u32 = 1;
pub const STATUS_TIMEOUT: u32 = 2;
pub const STATUS_FAILURE: u32 = 3;

/// `enum nl80211_peer_measurement_ftm_failure_reasons`.
pub const FAILURE_UNSPECIFIED: u32 = 0;
pub const FAILURE_NO_RESPONSE: u32 = 1;
pub const FAILURE_REJECTED: u32 = 2;
pub const FAILURE_WRONG_CHANNEL: u32 = 3;
pub const FAILURE_PEER_NOT_CAPABLE: u32 = 4;
pub const FAILURE_INVALID_TIMESTAMP: u32 = 5;
pub const FAILURE_PEER_BUSY: u32 = 6;
pub const FAILURE_BAD_CHANGED_PARAMS: u32 = 7;

/// `enum nl80211_preamble`.
pub const PREAMBLE_LEGACY: u32 = 0;
pub const PREAMBLE_HT: u32 = 1;
pub const PREAMBLE_VHT: u32 = 2;
pub const PREAMBLE_DMG: u32 = 3;
pub const PREAMBLE_HE: u32 = 4;

/// `enum nl80211_chan_width` values a peer's chandef can carry.
pub const WIDTH_20_NOHT: u32 = 0;
pub const WIDTH_20: u32 = 1;
pub const WIDTH_40: u32 = 2;
pub const WIDTH_80: u32 = 3;
pub const WIDTH_80P80: u32 = 4;
pub const WIDTH_160: u32 = 5;
pub const WIDTH_5: u32 = 6;
pub const WIDTH_10: u32 = 7;
pub const WIDTH_320: u32 = 13;

/// `enum nl80211_band`.
pub const BAND_2GHZ: u8 = 0;
pub const BAND_5GHZ: u8 = 1;
pub const BAND_60GHZ: u8 = 2;
pub const BAND_6GHZ: u8 = 3;

/// The FTM part of `struct cfg80211_pmsr_capabilities`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FtmCapabilities {
    pub asap: bool,
    pub non_asap: bool,
    pub request_lci: bool,
    pub request_civicloc: bool,
    /// Bitmap of `NL80211_PREAMBLE_*`.
    pub preambles: u32,
    /// Bitmap of `NL80211_CHAN_WIDTH_*`.
    pub bandwidths: u32,
    /// `-1`: any exponent.
    pub max_bursts_exponent: i8,
    /// `0`: no limit.
    pub max_ftms_per_burst: u8,
    pub trigger_based: bool,
    pub non_trigger_based: bool,
}

/// `struct cfg80211_pmsr_capabilities` (FTM is the only measurement type).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub max_peers: u32,
    pub report_ap_tsf: bool,
    pub randomize_mac_addr: bool,
    pub ftm: FtmCapabilities,
}

/// The parsed peer chandef (`struct cfg80211_chan_def`), frequencies in MHz.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Chandef {
    pub center_freq: u32,
    pub width: u32,
    pub center_freq1: u32,
    pub center_freq2: u32,
}

impl Chandef {
    /// `chandef->chan->band`.
    pub fn band(&self) -> u8 {
        match self.center_freq {
            0..=2500 => BAND_2GHZ,
            5935 | 5950..=7125 => BAND_6GHZ,
            50000.. => BAND_60GHZ,
            _ => BAND_5GHZ,
        }
    }

    /// `ieee80211_frequency_to_channel`.
    pub fn channel(&self) -> u8 {
        let f = self.center_freq;
        (match f {
            2484 => 14,
            0..=2483 => f.saturating_sub(2407) / 5,
            5935 => 2,
            5950..=7125 => (f - 5950) / 5,
            4910..=4980 => (f - 4000) / 5,
            _ => f.saturating_sub(5000) / 5,
        }) as u8
    }

    /// The width in MHz of the whole channel (80+80 counts one segment).
    pub fn width_mhz(&self) -> u32 {
        match self.width {
            WIDTH_40 => 40,
            WIDTH_80 | WIDTH_80P80 => 80,
            WIDTH_160 => 160,
            WIDTH_320 => 320,
            WIDTH_5 => 5,
            WIDTH_10 => 10,
            _ => 20,
        }
    }
}

/// `struct cfg80211_pmsr_ftm_request_peer` (infrastructure requests).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FtmRequest {
    pub preamble: u32,
    pub burst_period: u16,
    pub asap: bool,
    pub num_bursts_exp: u8,
    pub burst_duration: u8,
    pub ftms_per_burst: u8,
    pub ftmr_retries: u8,
    pub request_lci: bool,
    pub request_civicloc: bool,
    pub trigger_based: bool,
    pub non_trigger_based: bool,
    pub lmr_feedback: bool,
    pub bss_color: u8,
}

/// `struct cfg80211_pmsr_request_peer`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Peer {
    pub addr: [u8; 6],
    pub chandef: Chandef,
    pub report_ap_tsf: bool,
    pub ftm: FtmRequest,
}

/// `struct cfg80211_pmsr_request`. `mac_addr` / `mac_addr_mask` are the
/// randomisation template (`nl80211_parse_random_mac`), or the wdev
/// address with an all-ones mask.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub cookie: u64,
    /// `NL80211_ATTR_TIMEOUT` in ms; 0 = none.
    pub timeout_ms: u32,
    pub mac_addr: [u8; 6],
    pub mac_addr_mask: [u8; 6],
    pub peers: Vec<Peer>,
}

/// The FTM part of `struct cfg80211_pmsr_result`. `None` is an invalid
/// (`*_valid = 0`) field.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FtmResult {
    pub failure_reason: u32,
    pub busy_retry_time: u32,
    /// Negative: not reported.
    pub burst_index: i32,
    pub num_ftmr_attempts: Option<u32>,
    pub num_ftmr_successes: Option<u32>,
    pub num_bursts_exp: u8,
    pub burst_duration: u8,
    pub ftms_per_burst: u8,
    pub burst_period: u16,
    pub rssi_avg: Option<i32>,
    pub rssi_spread: Option<i32>,
    /// Picoseconds.
    pub rtt_avg: Option<i64>,
    pub rtt_variance: Option<u64>,
    pub rtt_spread: Option<u64>,
    /// Millimetres.
    pub dist_avg: Option<i64>,
    pub dist_variance: Option<u64>,
    pub dist_spread: Option<u64>,
    /// The Measurement Report element bodies (`res->ftm.lci`,
    /// `res->ftm.civicloc`); empty = absent.
    pub lci: Vec<u8>,
    pub civicloc: Vec<u8>,
}

/// `struct cfg80211_pmsr_result` of an FTM measurement.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PmsrResult {
    pub addr: [u8; 6],
    pub status: u32,
    /// `CLOCK_BOOTTIME` ns when the measurement was made.
    pub host_time: u64,
    pub ap_tsf: Option<u64>,
    pub final_: bool,
    pub ftm: FtmResult,
}

impl PmsrResult {
    /// The failure a driver reports for every peer of a request it drops
    /// (`iwl_mvm_ftm_restart`: FAILURE, final, the peer's burst index).
    pub fn failed(addr: [u8; 6], burst_index: i32, host_time: u64) -> Self {
        Self {
            addr,
            status: STATUS_FAILURE,
            host_time,
            ap_tsf: None,
            final_: true,
            ftm: FtmResult {
                burst_index,
                ..FtmResult::default()
            },
        }
    }
}
