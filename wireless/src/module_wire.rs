// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `WIFI` family host extension records (version 2), kernel-free.
//!
//! The native host ([`crate::module_host`], built with `kernel`) and the
//! loadable drivers (`iwlwifi.ko`, built against this crate without
//! `kernel`) both compile this file, so the two ends of every extension
//! record share one encoder and one decoder.
//!
//! Every item here extends version 2 additively, the way `CONTROL_PORT_RX`
//! and the events `0x07`..`0x0b` did:
//!
//! - **Capabilities.** A module that sets [`FLAG_EXTENDED`] in
//!   `REGISTER_WIPHY`'s flag byte appends one `ext_flags u32` after its band
//!   list ([`ext`]). A module without the flag registers exactly as before.
//! - **Reports** (module → native) are new opcodes ([`OP_CQM`] ..).
//! - **Requests** (native → module) are new events ([`EVENT_SET_CQM_RSSI`]
//!   ..), sent only to a module whose `ext_flags` asked for them.
//!
//! All records are little-endian and exact-length; reserved bytes and the
//! fields of absent optionals must be zero.

use crate::{
    GtkRekeyMaterial, NetDetectConfig, NetDetectMatch, NetDetectScanPlan, RateInfo,
    SchedScanSupport, StationInfo, SurveyInfo, WowlanConfig, WowlanPattern, WowlanSupport,
};
use alloc::vec::Vec;

/// `REGISTER_WIPHY` flag: an `ext_flags u32` follows the band list.
pub const FLAG_EXTENDED: u8 = 0x80;

/// `ext_flags` bits.
pub mod ext {
    /// mac80211 `IEEE80211_VIF_SUPPORTS_CQM_RSSI`: the shell's
    /// `supports_cqm_rssi` (station iftype) and `set_cqm_rssi` (one
    /// threshold, as `VIF_BEACON_FILTER` drivers take it) become
    /// [`super::EVENT_SET_CQM_RSSI`]; crossings come back as
    /// [`super::OP_CQM`].
    pub const CQM_RSSI: u32 = 1 << 0;
    /// The module publishes its AP station record ([`super::OP_STATION_INFO`])
    /// and survey ([`super::OP_SURVEY`]); the shell answers GET_STATION and
    /// GET_SURVEY from them.
    pub const STATION_STATS: u32 = 1 << 1;
    /// `ieee80211_set_tx_power`: SET_WIPHY TX power becomes
    /// [`super::EVENT_SET_TX_POWER`]; the link power comes back as
    /// [`super::OP_TX_POWER`] (`ieee80211_get_tx_power`).
    pub const TX_POWER: u32 = 1 << 2;
    /// `wiphy->wowlan` from [`super::OP_WOWLAN_SUPPORT`]: SET_WOWLAN
    /// becomes [`super::EVENT_SET_WOWLAN`] and SET_REKEY_OFFLOAD
    /// [`super::EVENT_SET_REKEY_DATA`]; a firmware rekey in D3 comes back as
    /// [`super::OP_GTK_REKEY`]. Net-detect is not carried.
    pub const WOWLAN: u32 = 1 << 3;
    /// cfg80211 roaming (`supports_roam`): a CONNECT to another BSS of the
    /// associated ESS becomes [`super::EVENT_ROAM`] (the `CONNECT` record);
    /// the outcome is `CONNECT_RESULT`, followed by `DISCONNECTED` when a
    /// failed reassociation also lost the old link.
    pub const ROAM: u32 = 1 << 4;
    /// The module's monitor listener passes control frames and other BSSs'
    /// traffic whatever the mask (iwlwifi's fixed `MAC_CFG_FILTER_PROMISC |
    /// ACCEPT_CONTROL_AND_MGMT` listener), so the shell's
    /// `validate_monitor_flags` admits a MONITOR_FLAGS mask of only
    /// `NL80211_MNTR_FLAG_CONTROL` / `OTHER_BSS` (none included). Without
    /// the bit every explicit mask stays refused. Only meaningful with the
    /// MONITOR mode bit.
    pub const MONITOR_FLAGS: u32 = 1 << 5;
    /// cfg80211 scheduled scan (`wiphy->max_sched_scan_*`): the module
    /// reports its limits once as [`super::OP_SCHED_SCAN_SUPPORT`];
    /// START/STOP_SCHED_SCAN become [`super::EVENT_SCHED_SCAN_START`] /
    /// [`super::EVENT_SCHED_SCAN_STOP`]; matches come back as
    /// [`super::OP_SCHED_SCAN_RESULT`] records published by
    /// [`super::OP_SCHED_SCAN_RESULTS`], and a module-side end as
    /// [`super::OP_SCHED_SCAN_STOPPED`].
    pub const SCHED_SCAN: u32 = 1 << 6;
    /// Every bit this host knows.
    pub const KNOWN: u32 =
        CQM_RSSI | STATION_STATS | TX_POWER | WOWLAN | ROAM | MONITOR_FLAGS | SCHED_SCAN;

    /// The MONITOR_FLAGS mask [`MONITOR_FLAGS`] admits:
    /// `1 << NL80211_MNTR_FLAG_CONTROL | 1 << NL80211_MNTR_FLAG_OTHER_BSS`.
    pub const MONITOR_FLAGS_PASSIVE: u32 = (1 << 3) | (1 << 4);
}

/// CQM report: `kind u8 | high u8 | reserved u16 | level_dbm i32`. Kind
/// [`CQM_RSSI`] is a threshold crossing (`ieee80211_cqm_rssi_notify`, only
/// with [`ext::CQM_RSSI`]); kind [`CQM_BEACON_LOSS`]
/// (`ieee80211_cqm_beacon_loss_notify`) has `high` and the level zero.
pub const OP_CQM: u32 = 0x07;
/// `cfg80211_ch_switch_started_notify` / `cfg80211_ch_switch_notify` for
/// the associated station: [`ChannelSwitch`].
pub const OP_CHANNEL_SWITCH: u32 = 0x08;
/// `cfg80211_michael_mic_failure`: `source[6] | group u8 | key_idx u8`
/// (`0xff`: no key index).
pub const OP_MICHAEL_MIC_FAILURE: u32 = 0x09;
/// The AP station record ([`StationRecord`], only with
/// [`ext::STATION_STATS`]).
pub const OP_STATION_INFO: u32 = 0x0a;
/// The survey records (`count u8 | reserved u8[3] | count x 48-byte
/// entry`, only with [`ext::STATION_STATS`]).
pub const OP_SURVEY: u32 = 0x0b;
/// The associated link's TX power: `dbm i32`, `i32::MIN` for none (only
/// with [`ext::TX_POWER`]).
pub const OP_TX_POWER: u32 = 0x0c;
/// `wiphy->wowlan` ([`WowlanCapability`], only with [`ext::WOWLAN`]).
pub const OP_WOWLAN_SUPPORT: u32 = 0x0d;
/// `wiphy_rfkill_set_hw_state`: `blocked u8 | reserved u8[3]` — the
/// radio's hardware kill (RF-kill switch, thermal CT-kill) changed. Any
/// registered module may report it; no capability bit.
pub const OP_RFKILL: u32 = 0x0f;
/// `cfg80211_gtk_rekey_notify` after a resume: `bssid[6] | reserved u16 |
/// replay_counter[8]` (big-endian, as nl80211 carries it).
pub const OP_GTK_REKEY: u32 = 0x0e;
/// The scheduled-scan limits ([`encode_sched_scan_support`], only with
/// [`ext::SCHED_SCAN`]).
pub const OP_SCHED_SCAN_SUPPORT: u32 = 0x10;
/// One BSS the running scheduled scan found: the `SCAN_RESULT` record
/// (`module_host::decode_scan_result`). Kept until the next
/// [`OP_SCHED_SCAN_RESULTS`].
pub const OP_SCHED_SCAN_RESULT: u32 = 0x11;
/// `cfg80211_sched_scan_results`: publish the BSSs reported since the last
/// publication to GET_SCAN and notify (empty payload).
pub const OP_SCHED_SCAN_RESULTS: u32 = 0x12;
/// `cfg80211_sched_scan_stopped`: the module ended the running scheduled
/// scan (a firmware stop, or a start that failed after its acceptance);
/// empty payload.
pub const OP_SCHED_SCAN_STOPPED: u32 = 0x13;

/// `ieee80211_set_cqm_rssi_config`: `enabled u8 | reserved u8[3] |
/// threshold_dbm i32 | hysteresis_db u32` (disabled: both zero).
pub const EVENT_SET_CQM_RSSI: u32 = 0x0c;
/// `ieee80211_set_tx_power`'s user level: `limit_dbm i32`, `i32::MIN` for
/// `NL80211_TX_POWER_AUTOMATIC` (the host has already applied
/// [`crate::user_power_level`]).
pub const EVENT_SET_TX_POWER: u32 = 0x0d;
/// `nl80211_set_wowlan`: [`encode_set_wowlan`]. The callback's return is the
/// driver's validation (`-EINVAL` for a configuration it cannot program).
pub const EVENT_SET_WOWLAN: u32 = 0x0e;
/// `rdev_set_rekey_data`: [`encode_rekey_data`].
pub const EVENT_SET_REKEY_DATA: u32 = 0x0f;
/// `cfg80211_connect` while associated (a roam): the `CONNECT` record
/// (`module_host::encode_connect`), only with [`ext::ROAM`].
pub const EVENT_ROAM: u32 = 0x10;
/// `rdev_sched_scan_start`: [`encode_sched_scan_request`]. The callback's
/// return is the driver's validation; the firmware start runs afterwards and
/// a failure is reported as [`OP_SCHED_SCAN_STOPPED`].
pub const EVENT_SCHED_SCAN_START: u32 = 0x11;
/// `rdev_sched_scan_stop` (empty payload).
pub const EVENT_SCHED_SCAN_STOP: u32 = 0x12;

/// [`OP_CQM`] kinds.
pub const CQM_RSSI: u8 = 0;
pub const CQM_BEACON_LOSS: u8 = 1;

/// The largest survey a module may report.
pub const MAX_SURVEY: usize = 64;

const EINVAL: i32 = -22;

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut word = [0u8; 8];
    word.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(word)
}

/// One [`OP_CQM`] report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cqm {
    Rssi { high: bool, level_dbm: i32 },
    BeaconLoss,
}

pub fn encode_cqm(cqm: Cqm) -> [u8; 8] {
    let (kind, high, level) = match cqm {
        Cqm::Rssi { high, level_dbm } => (CQM_RSSI, u8::from(high), level_dbm),
        Cqm::BeaconLoss => (CQM_BEACON_LOSS, 0, 0),
    };
    let l = level.to_le_bytes();
    [kind, high, 0, 0, l[0], l[1], l[2], l[3]]
}

pub fn decode_cqm(b: &[u8]) -> Result<Cqm, i32> {
    if b.len() != 8 || b[1] > 1 || b[2..4] != [0, 0] {
        return Err(EINVAL);
    }
    let level = u32_at(b, 4) as i32;
    match b[0] {
        CQM_RSSI => Ok(Cqm::Rssi {
            high: b[1] == 1,
            level_dbm: level,
        }),
        CQM_BEACON_LOSS if b[1] == 0 && level == 0 => Ok(Cqm::BeaconLoss),
        _ => Err(EINVAL),
    }
}

/// One [`OP_CHANNEL_SWITCH`] report: `frequency_mhz u32 | width u32 |
/// center1_mhz u32 | center2_mhz u32 | count u8 | block_tx u8 | started u8
/// | reserved u8`. `width` is the nl80211 channel width; `started` selects
/// `CH_SWITCH_STARTED_NOTIFY` (the announcement) over `CH_SWITCH_NOTIFY`
/// (the switch done).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelSwitch {
    pub frequency_mhz: u32,
    pub width: u32,
    pub center1_mhz: u32,
    pub center2_mhz: u32,
    pub count: u8,
    pub block_tx: bool,
    pub started: bool,
}

pub fn encode_channel_switch(event: &ChannelSwitch) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&event.frequency_mhz.to_le_bytes());
    out[4..8].copy_from_slice(&event.width.to_le_bytes());
    out[8..12].copy_from_slice(&event.center1_mhz.to_le_bytes());
    out[12..16].copy_from_slice(&event.center2_mhz.to_le_bytes());
    out[16] = event.count;
    out[17] = u8::from(event.block_tx);
    out[18] = u8::from(event.started);
    out
}

/// nl80211 channel widths 0 (20 no-HT) ..= 13 (320 MHz) are the range
/// `enum nl80211_chan_width` defines.
pub fn decode_channel_switch(b: &[u8]) -> Result<ChannelSwitch, i32> {
    if b.len() != 20 || b[17] > 1 || b[18] > 1 || b[19] != 0 {
        return Err(EINVAL);
    }
    let event = ChannelSwitch {
        frequency_mhz: u32_at(b, 0),
        width: u32_at(b, 4),
        center1_mhz: u32_at(b, 8),
        center2_mhz: u32_at(b, 12),
        count: b[16],
        block_tx: b[17] == 1,
        started: b[18] == 1,
    };
    if event.frequency_mhz == 0 || event.width > 13 {
        return Err(EINVAL);
    }
    Ok(event)
}

/// One [`OP_MICHAEL_MIC_FAILURE`] report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MichaelFailure {
    pub source: [u8; 6],
    pub group: bool,
    pub key_idx: Option<u8>,
}

pub fn encode_michael_failure(failure: &MichaelFailure) -> [u8; 8] {
    let s = failure.source;
    [
        s[0],
        s[1],
        s[2],
        s[3],
        s[4],
        s[5],
        u8::from(failure.group),
        failure.key_idx.unwrap_or(0xff),
    ]
}

/// Key indices 0..=3 (`NL80211_KEY_IDX` for TKIP) or none.
pub fn decode_michael_failure(b: &[u8]) -> Result<MichaelFailure, i32> {
    if b.len() != 8 || b[6] > 1 || (b[7] > 3 && b[7] != 0xff) {
        return Err(EINVAL);
    }
    let mut source = [0u8; 6];
    source.copy_from_slice(&b[..6]);
    Ok(MichaelFailure {
        source,
        group: b[6] == 1,
        key_idx: (b[7] != 0xff).then_some(b[7]),
    })
}

/// [`EVENT_SET_CQM_RSSI`]'s payload: `Some((threshold_dbm, hysteresis_db))`
/// or `None` (disabled).
pub fn encode_set_cqm_rssi(config: Option<(i32, u32)>) -> [u8; 12] {
    let mut out = [0u8; 12];
    if let Some((threshold, hysteresis)) = config {
        out[0] = 1;
        out[4..8].copy_from_slice(&threshold.to_le_bytes());
        out[8..12].copy_from_slice(&hysteresis.to_le_bytes());
    }
    out
}

pub fn decode_set_cqm_rssi(b: &[u8]) -> Result<Option<(i32, u32)>, i32> {
    if b.len() != 12 || b[0] > 1 || b[1..4] != [0, 0, 0] {
        return Err(EINVAL);
    }
    let (threshold, hysteresis) = (u32_at(b, 4) as i32, u32_at(b, 8));
    match b[0] {
        1 => Ok(Some((threshold, hysteresis))),
        _ if threshold == 0 && hysteresis == 0 => Ok(None),
        _ => Err(EINVAL),
    }
}

/// [`EVENT_SET_TX_POWER`] / [`OP_TX_POWER`]: `dbm i32`, `i32::MIN` = none.
pub fn encode_power(dbm: Option<i32>) -> [u8; 4] {
    dbm.unwrap_or(i32::MIN).to_le_bytes()
}

/// The user limit is whole dBm, 0..=127 (`user_power_level` refuses a
/// negative level; i8 dBm bounds the radio); a reported link power is
/// -128..=127 dBm.
pub fn decode_power(b: &[u8], user_limit: bool) -> Result<Option<i32>, i32> {
    if b.len() != 4 {
        return Err(EINVAL);
    }
    match u32_at(b, 0) as i32 {
        i32::MIN => Ok(None),
        dbm if user_limit && (0..=i32::from(i8::MAX)).contains(&dbm) => Ok(Some(dbm)),
        dbm if !user_limit && (i32::from(i8::MIN)..=i32::from(i8::MAX)).contains(&dbm) => {
            Ok(Some(dbm))
        }
        _ => Err(EINVAL),
    }
}

/// The AP station record of [`OP_STATION_INFO`]. `connected_ms` is the
/// association's age at the report, so a reader adds the time since the
/// report to it and to `info.inactive_time_ms`, as `sta_set_sinfo` derives
/// both at query time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StationRecord {
    pub bssid: [u8; 6],
    pub info: StationInfo,
    pub connected_ms: Option<u32>,
}

impl StationRecord {
    /// The record `elapsed_ms` after its report.
    pub fn at(&self, elapsed_ms: u64) -> StationInfo {
        let mut info = self.info;
        let elapsed = elapsed_ms.min(u64::from(u32::MAX)) as u32;
        if let Some(connected) = self.connected_ms {
            info.connected_time_s = Some(connected.saturating_add(elapsed) / 1000);
        }
        if let Some(inactive) = info.inactive_time_ms.as_mut() {
            *inactive = inactive.saturating_add(elapsed);
        }
        info
    }
}

/// Wire size of [`OP_STATION_INFO`].
pub const STATION_RECORD_LEN: usize = 132;
const RATE_LEN: usize = 16;

/// `present` bits of [`OP_STATION_INFO`].
mod present {
    pub const SIGNAL: u32 = 1 << 0;
    pub const SIGNAL_AVG: u32 = 1 << 1;
    pub const ACK_SIGNAL: u32 = 1 << 2;
    pub const BEACON_SIGNAL_AVG: u32 = 1 << 3;
    pub const RX_PACKETS: u32 = 1 << 4;
    pub const TX_PACKETS: u32 = 1 << 5;
    pub const TX_RETRIES: u32 = 1 << 6;
    pub const TX_FAILED: u32 = 1 << 7;
    pub const CONNECTED: u32 = 1 << 8;
    pub const INACTIVE: u32 = 1 << 9;
    pub const BEACON_LOSS: u32 = 1 << 10;
    pub const EXPECTED_THROUGHPUT: u32 = 1 << 11;
    pub const TX_DURATION: u32 = 1 << 12;
    pub const RX_DURATION: u32 = 1 << 13;
    pub const RX_BYTES: u32 = 1 << 14;
    pub const TX_BYTES: u32 = 1 << 15;
    pub const BEACON_RX: u32 = 1 << 16;
    pub const TX_RATE: u32 = 1 << 17;
    pub const RX_RATE: u32 = 1 << 18;
    pub const KNOWN: u32 = (1 << 19) - 1;
}

/// A [`RateInfo`] in 16 bytes: `bitrate_100kbps u32 | flags u8 | ht_mcs u8
/// | vht_mcs u8 | vht_nss u8 | he_mcs u8 | he_nss u8 | he_gi u8 | he_ru u8 |
/// width_mhz u16 | reserved u16`; flags: HT 0x01, VHT 0x02, HE 0x04,
/// HE DCM 0x08, HE RU 0x10, short GI 0x20.
fn encode_rate(out: &mut [u8], rate: &RateInfo) {
    out[0..4].copy_from_slice(&rate.bitrate_100kbps.to_le_bytes());
    let mut flags = 0u8;
    if let Some(mcs) = rate.ht_mcs {
        flags |= 0x01;
        out[5] = mcs;
    }
    if let Some((mcs, nss)) = rate.vht_mcs {
        flags |= 0x02;
        out[6] = mcs;
        out[7] = nss;
    }
    if let Some((mcs, nss, gi)) = rate.he_mcs {
        flags |= 0x04;
        out[8] = mcs;
        out[9] = nss;
        out[10] = gi;
        if rate.he_dcm {
            flags |= 0x08;
        }
    }
    if let Some(ru) = rate.he_ru_alloc {
        flags |= 0x10;
        out[11] = ru;
    }
    if rate.short_gi {
        flags |= 0x20;
    }
    out[4] = flags;
    out[12..14].copy_from_slice(&rate.width_mhz.to_le_bytes());
}

fn decode_rate(b: &[u8]) -> Result<RateInfo, i32> {
    let flags = b[4];
    let fields_clear = |mask: u8, at: &[usize]| flags & mask != 0 || at.iter().all(|&i| b[i] == 0);
    if flags & !0x3f != 0
        || flags & 0x0c == 0x08
        || !fields_clear(0x01, &[5])
        || !fields_clear(0x02, &[6, 7])
        || !fields_clear(0x04, &[8, 9, 10])
        || !fields_clear(0x10, &[11])
        || b[14..16] != [0, 0]
    {
        return Err(EINVAL);
    }
    Ok(RateInfo {
        bitrate_100kbps: u32_at(b, 0),
        ht_mcs: (flags & 0x01 != 0).then_some(b[5]),
        vht_mcs: (flags & 0x02 != 0).then_some((b[6], b[7])),
        he_mcs: (flags & 0x04 != 0).then_some((b[8], b[9], b[10])),
        he_dcm: flags & 0x08 != 0,
        he_ru_alloc: (flags & 0x10 != 0).then_some(b[11]),
        width_mhz: u16_at(b, 12),
        short_gi: flags & 0x20 != 0,
    })
}

/// Encode [`OP_STATION_INFO`]:
///
/// ```text
/// bssid[6] | reserved u16 | present u32
/// | signal i8 | signal_avg i8 | ack_signal i8 | beacon_signal_avg i8
/// | chain_present u8 | reserved u8[3] | chain_signal i8[8]
/// | rx_packets u32 | tx_packets u32 | tx_retries u32 | tx_failed u32
/// | connected_ms u32 | inactive_ms u32 | beacon_loss u32 | expected_kbps u32
/// | tx_duration_us u64 | rx_duration_us u64 | rx_bytes u64 | tx_bytes u64
/// | beacon_rx u64 | tx_rate[16] | rx_rate[16]
/// ```
///
/// `info.connected_time_s` is not carried: `record.connected_ms` is.
pub fn encode_station_record(record: &StationRecord) -> Vec<u8> {
    use present::*;
    let info = &record.info;
    let mut out = alloc::vec![0u8; STATION_RECORD_LEN];
    out[0..6].copy_from_slice(&record.bssid);
    let mut bits = 0u32;
    let mut i8_field = |bit: u32, at: usize, value: Option<i8>, out: &mut Vec<u8>| {
        if let Some(value) = value {
            bits |= bit;
            out[at] = value as u8;
        }
    };
    i8_field(SIGNAL, 12, info.signal_dbm, &mut out);
    i8_field(SIGNAL_AVG, 13, info.signal_avg_dbm, &mut out);
    i8_field(ACK_SIGNAL, 14, info.ack_signal_dbm, &mut out);
    i8_field(BEACON_SIGNAL_AVG, 15, info.beacon_signal_avg_dbm, &mut out);
    let mut chains = 0u8;
    for (i, chain) in info.chain_signal_dbm.iter().enumerate() {
        if let Some(dbm) = chain {
            chains |= 1 << i;
            out[20 + i] = *dbm as u8;
        }
    }
    out[16] = chains;
    let words = [
        (RX_PACKETS, info.rx_packets),
        (TX_PACKETS, info.tx_packets),
        (TX_RETRIES, info.tx_retries),
        (TX_FAILED, info.tx_failed),
        (CONNECTED, record.connected_ms),
        (INACTIVE, info.inactive_time_ms),
        (BEACON_LOSS, info.beacon_loss_count),
        (EXPECTED_THROUGHPUT, info.expected_throughput_kbps),
    ];
    for (n, (bit, value)) in words.into_iter().enumerate() {
        if let Some(value) = value {
            bits |= bit;
            out[28 + 4 * n..32 + 4 * n].copy_from_slice(&value.to_le_bytes());
        }
    }
    let dwords = [
        (TX_DURATION, info.tx_duration_us),
        (RX_DURATION, info.rx_duration_us),
        (RX_BYTES, info.rx_bytes),
        (TX_BYTES, info.tx_bytes),
        (BEACON_RX, info.beacon_rx),
    ];
    for (n, (bit, value)) in dwords.into_iter().enumerate() {
        if let Some(value) = value {
            bits |= bit;
            out[60 + 8 * n..68 + 8 * n].copy_from_slice(&value.to_le_bytes());
        }
    }
    if let Some(rate) = &info.tx_bitrate {
        bits |= TX_RATE;
        encode_rate(&mut out[100..100 + RATE_LEN], rate);
    }
    if let Some(rate) = &info.rx_bitrate {
        bits |= RX_RATE;
        encode_rate(&mut out[116..116 + RATE_LEN], rate);
    }
    out[8..12].copy_from_slice(&bits.to_le_bytes());
    out
}

/// Decode [`OP_STATION_INFO`]: exact length, known `present` bits, and the
/// bytes of every absent field zero.
pub fn decode_station_record(b: &[u8]) -> Result<StationRecord, i32> {
    use present::*;
    if b.len() != STATION_RECORD_LEN || b[6..8] != [0, 0] || b[17..20] != [0, 0, 0] {
        return Err(EINVAL);
    }
    let bits = u32_at(b, 8);
    if bits & !KNOWN != 0 {
        return Err(EINVAL);
    }
    let has = |bit: u32| bits & bit != 0;
    // An absent field's bytes stay zero.
    let spans: [(u32, usize, usize); 19] = [
        (SIGNAL, 12, 1),
        (SIGNAL_AVG, 13, 1),
        (ACK_SIGNAL, 14, 1),
        (BEACON_SIGNAL_AVG, 15, 1),
        (RX_PACKETS, 28, 4),
        (TX_PACKETS, 32, 4),
        (TX_RETRIES, 36, 4),
        (TX_FAILED, 40, 4),
        (CONNECTED, 44, 4),
        (INACTIVE, 48, 4),
        (BEACON_LOSS, 52, 4),
        (EXPECTED_THROUGHPUT, 56, 4),
        (TX_DURATION, 60, 8),
        (RX_DURATION, 68, 8),
        (RX_BYTES, 76, 8),
        (TX_BYTES, 84, 8),
        (BEACON_RX, 92, 8),
        (TX_RATE, 100, RATE_LEN),
        (RX_RATE, 116, RATE_LEN),
    ];
    if spans
        .iter()
        .any(|&(bit, at, len)| !has(bit) && b[at..at + len].iter().any(|&x| x != 0))
    {
        return Err(EINVAL);
    }
    let chains = b[16];
    if (0..8).any(|i| chains & (1 << i) == 0 && b[20 + i] != 0) {
        return Err(EINVAL);
    }
    let i8_at = |bit: u32, at: usize| has(bit).then_some(b[at] as i8);
    let u32_field = |bit: u32, at: usize| has(bit).then(|| u32_at(b, at));
    let u64_field = |bit: u32, at: usize| has(bit).then(|| u64_at(b, at));
    let mut chain_signal_dbm = [None; 8];
    for (i, slot) in chain_signal_dbm.iter_mut().enumerate() {
        if chains & (1 << i) != 0 {
            *slot = Some(b[20 + i] as i8);
        }
    }
    let tx_bitrate = if has(TX_RATE) {
        Some(decode_rate(&b[100..100 + RATE_LEN])?)
    } else {
        None
    };
    let rx_bitrate = if has(RX_RATE) {
        Some(decode_rate(&b[116..116 + RATE_LEN])?)
    } else {
        None
    };
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&b[..6]);
    let connected_ms = u32_field(CONNECTED, 44);
    Ok(StationRecord {
        bssid,
        info: StationInfo {
            signal_dbm: i8_at(SIGNAL, 12),
            signal_avg_dbm: i8_at(SIGNAL_AVG, 13),
            chain_signal_dbm,
            ack_signal_dbm: i8_at(ACK_SIGNAL, 14),
            tx_bitrate,
            rx_bitrate,
            rx_packets: u32_field(RX_PACKETS, 28),
            tx_packets: u32_field(TX_PACKETS, 32),
            tx_retries: u32_field(TX_RETRIES, 36),
            tx_failed: u32_field(TX_FAILED, 40),
            tx_duration_us: u64_field(TX_DURATION, 60),
            rx_duration_us: u64_field(RX_DURATION, 68),
            rx_bytes: u64_field(RX_BYTES, 76),
            tx_bytes: u64_field(TX_BYTES, 84),
            connected_time_s: connected_ms.map(|ms| ms / 1000),
            inactive_time_ms: u32_field(INACTIVE, 48),
            beacon_loss_count: u32_field(BEACON_LOSS, 52),
            expected_throughput_kbps: u32_field(EXPECTED_THROUGHPUT, 56),
            beacon_rx: u64_field(BEACON_RX, 92),
            beacon_signal_avg_dbm: i8_at(BEACON_SIGNAL_AVG, 15),
        },
        connected_ms,
    })
}

const SURVEY_ENTRY_LEN: usize = 48;

/// Encode [`OP_SURVEY`]. One entry: `frequency_mhz u32 | present u8 (noise
/// 0x01, time 0x02, busy 0x04, rx 0x08, tx 0x10, scan 0x20) | in_use u8 |
/// noise_dbm i8 | reserved u8 | time_ms u64 | busy_ms u64 | rx_ms u64 |
/// tx_ms u64 | scan_ms u64`. At most [`MAX_SURVEY`] entries are carried.
pub fn encode_survey(survey: &[SurveyInfo]) -> Vec<u8> {
    let survey = &survey[..survey.len().min(MAX_SURVEY)];
    let mut out = alloc::vec![0u8; 4 + SURVEY_ENTRY_LEN * survey.len()];
    out[0] = survey.len() as u8;
    for (n, entry) in survey.iter().enumerate() {
        let e = &mut out[4 + SURVEY_ENTRY_LEN * n..4 + SURVEY_ENTRY_LEN * (n + 1)];
        e[0..4].copy_from_slice(&entry.frequency_mhz.to_le_bytes());
        let mut bits = 0u8;
        if let Some(noise) = entry.noise_dbm {
            bits |= 0x01;
            e[6] = noise as u8;
        }
        e[5] = u8::from(entry.in_use);
        let times = [
            entry.time_ms,
            entry.time_busy_ms,
            entry.time_rx_ms,
            entry.time_tx_ms,
            entry.time_scan_ms,
        ];
        for (i, time) in times.into_iter().enumerate() {
            if let Some(time) = time {
                bits |= 0x02 << i;
                e[8 + 8 * i..16 + 8 * i].copy_from_slice(&time.to_le_bytes());
            }
        }
        e[4] = bits;
    }
    out
}

pub fn decode_survey(b: &[u8]) -> Result<Vec<SurveyInfo>, i32> {
    if b.len() < 4 || b[1..4] != [0, 0, 0] {
        return Err(EINVAL);
    }
    let count = usize::from(b[0]);
    if count > MAX_SURVEY || b.len() != 4 + SURVEY_ENTRY_LEN * count {
        return Err(EINVAL);
    }
    let mut survey = Vec::with_capacity(count);
    for n in 0..count {
        let e = &b[4 + SURVEY_ENTRY_LEN * n..4 + SURVEY_ENTRY_LEN * (n + 1)];
        let bits = e[4];
        if bits & !0x3f != 0
            || e[5] > 1
            || e[7] != 0
            || (bits & 0x01 == 0 && e[6] != 0)
            || u32_at(e, 0) == 0
        {
            return Err(EINVAL);
        }
        let mut times = [None; 5];
        for (i, time) in times.iter_mut().enumerate() {
            let value = u64_at(e, 8 + 8 * i);
            if bits & (0x02 << i) != 0 {
                *time = Some(value);
            } else if value != 0 {
                return Err(EINVAL);
            }
        }
        survey.push(SurveyInfo {
            frequency_mhz: u32_at(e, 0),
            noise_dbm: (bits & 0x01 != 0).then_some(e[6] as i8),
            in_use: e[5] == 1,
            time_ms: times[0],
            time_busy_ms: times[1],
            time_rx_ms: times[2],
            time_tx_ms: times[3],
            time_scan_ms: times[4],
        });
    }
    Ok(survey)
}

/// A module's `wiphy->wowlan` and `WIPHY_FLAG_SUPPORTS_EXT_KEK_KCK`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WowlanCapability {
    pub support: WowlanSupport,
    pub ext_kek_kck: bool,
}

/// Encode [`OP_WOWLAN_SUPPORT`]: `flags u8 | max_patterns u8 |
/// min_pattern_len u8 | nd_match_sets u8 | max_pattern_len u16 |
/// max_packet_offset u16`; flags: disconnect 0x01, magic packet 0x02, GTK
/// rekey 0x04, GTK rekey failure 0x08, extended KEK/KCK 0x10, net-detect
/// random address 0x20 (`NL80211_FEATURE_ND_RANDOM_MAC_ADDR`).
/// `nd_match_sets` is `wowlan->max_nd_match_sets`: nonzero offers
/// `WIPHY_WOWLAN_NET_DETECT`. A module without net-detect sends zero there
/// (the byte was reserved zero before net-detect was carried).
pub fn encode_wowlan_support(capability: &WowlanCapability) -> [u8; 8] {
    let s = &capability.support;
    let flags = u8::from(s.disconnect)
        | u8::from(s.magic_packet) << 1
        | u8::from(s.gtk_rekey) << 2
        | u8::from(s.gtk_rekey_failure) << 3
        | u8::from(capability.ext_kek_kck) << 4
        | u8::from(s.net_detect_random_mac) << 5;
    let max = s.max_pattern_len.to_le_bytes();
    let offset = s.max_packet_offset.to_le_bytes();
    [
        flags,
        s.max_patterns,
        s.min_pattern_len,
        s.net_detect_max_match_sets,
        max[0],
        max[1],
        offset[0],
        offset[1],
    ]
}

/// Patterns need `1 <= min <= max` when any is offered; extended KEK/KCK
/// needs GTK rekeying; the net-detect random address needs net-detect.
pub fn decode_wowlan_support(b: &[u8]) -> Result<WowlanCapability, i32> {
    if b.len() != 8 || b[0] & !0x3f != 0 || (b[0] & 0x20 != 0 && b[3] == 0) {
        return Err(EINVAL);
    }
    let support = WowlanSupport {
        disconnect: b[0] & 0x01 != 0,
        magic_packet: b[0] & 0x02 != 0,
        gtk_rekey: b[0] & 0x04 != 0,
        gtk_rekey_failure: b[0] & 0x08 != 0,
        max_patterns: b[1],
        min_pattern_len: b[2],
        max_pattern_len: u16_at(b, 4),
        max_packet_offset: u16_at(b, 6),
        net_detect_max_match_sets: b[3],
        net_detect_random_mac: b[0] & 0x20 != 0,
    };
    let ext_kek_kck = b[0] & 0x10 != 0;
    let patterns_ok = if support.max_patterns == 0 {
        support.min_pattern_len == 0 && support.max_pattern_len == 0
    } else {
        support.min_pattern_len >= 1
            && u16::from(support.min_pattern_len) <= support.max_pattern_len
    };
    if !patterns_ok || (ext_kek_kck && !support.gtk_rekey) {
        return Err(EINVAL);
    }
    Ok(WowlanCapability {
        support,
        ext_kek_kck,
    })
}

/// Encode [`EVENT_SET_WOWLAN`]: `enabled u8 | triggers u8 (disconnect 0x01,
/// magic packet 0x02, GTK rekey failure 0x04, net-detect 0x08) |
/// pattern_count u8 | reserved u8`, then per pattern `offset u32 | len u16 |
/// reserved u16 | mask[(len + 7) / 8] | pattern[len]`, then with
/// net-detect its `nd_config` as [`encode_sched_scan_request`]'s record
/// (to the end). `None` (cleared) is four zero bytes. `None` back for a
/// configuration the record cannot carry: more than 255 patterns, a
/// pattern whose mask length is not `(len + 7) / 8`, or a net-detect
/// request the scheduled-scan record cannot carry.
pub fn encode_set_wowlan(config: Option<&WowlanConfig>) -> Option<Vec<u8>> {
    let Some(config) = config else {
        return Some(alloc::vec![0; 4]);
    };
    if config.patterns.len() > 255 {
        return None;
    }
    let triggers = u8::from(config.disconnect)
        | u8::from(config.magic_packet) << 1
        | u8::from(config.gtk_rekey_failure) << 2
        | u8::from(config.net_detect.is_some()) << 3;
    let mut out = alloc::vec![1, triggers, config.patterns.len() as u8, 0];
    for pattern in &config.patterns {
        let len = u16::try_from(pattern.pattern.len()).ok()?;
        if pattern.mask.len() != pattern.pattern.len().div_ceil(8) {
            return None;
        }
        out.extend_from_slice(&pattern.offset.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&pattern.mask);
        out.extend_from_slice(&pattern.pattern);
    }
    if let Some(request) = &config.net_detect {
        out.extend_from_slice(&encode_sched_scan_request(request)?);
    }
    Some(out)
}

pub fn decode_set_wowlan(b: &[u8]) -> Result<Option<WowlanConfig>, i32> {
    if b.len() < 4 || b[0] > 1 || b[1] & !0x0f != 0 || b[3] != 0 {
        return Err(EINVAL);
    }
    if b[0] == 0 {
        return if b == [0, 0, 0, 0] {
            Ok(None)
        } else {
            Err(EINVAL)
        };
    }
    let mut at = 4;
    let mut patterns = Vec::with_capacity(usize::from(b[2]));
    for _ in 0..b[2] {
        let header = b.get(at..at + 8).ok_or(EINVAL)?;
        let len = usize::from(u16_at(header, 4));
        if header[6..8] != [0, 0] || len == 0 {
            return Err(EINVAL);
        }
        let mask_len = len.div_ceil(8);
        let mask = b.get(at + 8..at + 8 + mask_len).ok_or(EINVAL)?;
        let pattern = b
            .get(at + 8 + mask_len..at + 8 + mask_len + len)
            .ok_or(EINVAL)?;
        patterns.push(WowlanPattern {
            mask: mask.to_vec(),
            pattern: pattern.to_vec(),
            offset: u32_at(header, 0),
        });
        at += 8 + mask_len + len;
    }
    let net_detect = if b[1] & 0x08 != 0 {
        Some(decode_sched_scan_request(&b[at..])?)
    } else if at != b.len() {
        return Err(EINVAL);
    } else {
        None
    };
    Ok(Some(WowlanConfig {
        disconnect: b[1] & 0x01 != 0,
        magic_packet: b[1] & 0x02 != 0,
        gtk_rekey_failure: b[1] & 0x04 != 0,
        patterns,
        net_detect,
    }))
}

/// Encode [`EVENT_SET_REKEY_DATA`]: `kek_len u8 | kck_len u8 | has_akm u8 |
/// reserved u8 | akm u32 | replay_counter[8] | kek | kck` (the material's
/// own lengths: KEK 16/32, KCK 16/24).
pub fn encode_rekey_data(data: &GtkRekeyMaterial) -> Vec<u8> {
    let (kek, kck) = (data.kek(), data.kck());
    let mut out = Vec::with_capacity(16 + kek.len() + kck.len());
    out.push(kek.len() as u8);
    out.push(kck.len() as u8);
    out.push(u8::from(data.akm.is_some()));
    out.push(0);
    out.extend_from_slice(&data.akm.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&data.replay_counter);
    out.extend_from_slice(kek);
    out.extend_from_slice(kck);
    out
}

pub fn decode_rekey_data(b: &[u8]) -> Result<GtkRekeyMaterial, i32> {
    if b.len() < 16 || b[2] > 1 || b[3] != 0 {
        return Err(EINVAL);
    }
    let (kek_len, kck_len) = (usize::from(b[0]), usize::from(b[1]));
    if b.len() != 16 + kek_len + kck_len || (b[2] == 0 && u32_at(b, 4) != 0) {
        return Err(EINVAL);
    }
    let mut replay = [0u8; 8];
    replay.copy_from_slice(&b[8..16]);
    GtkRekeyMaterial::new(
        &b[16..16 + kek_len],
        &b[16 + kek_len..],
        replay,
        (b[2] == 1).then(|| u32_at(b, 4)),
    )
    .ok_or(EINVAL)
}

/// Encode [`OP_RFKILL`].
pub fn encode_rfkill(blocked: bool) -> [u8; 4] {
    [u8::from(blocked), 0, 0, 0]
}

pub fn decode_rfkill(b: &[u8]) -> Result<bool, i32> {
    match b {
        [state, 0, 0, 0] if *state <= 1 => Ok(*state == 1),
        _ => Err(EINVAL),
    }
}

/// Encode [`OP_GTK_REKEY`].
pub fn encode_gtk_rekey(bssid: [u8; 6], replay_counter: [u8; 8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..6].copy_from_slice(&bssid);
    out[8..].copy_from_slice(&replay_counter);
    out
}

pub fn decode_gtk_rekey(b: &[u8]) -> Result<([u8; 6], [u8; 8]), i32> {
    if b.len() != 16 || b[6..8] != [0, 0] {
        return Err(EINVAL);
    }
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&b[..6]);
    let mut replay = [0u8; 8];
    replay.copy_from_slice(&b[8..]);
    Ok((bssid, replay))
}

#[cfg(feature = "kernel-test")]
#[path = "module_wire_tests.rs"]
mod tests;

/// Encode [`OP_SCHED_SCAN_SUPPORT`]: `max_match_sets u8 | max_ssids u8 |
/// max_ie_len u16 | max_scan_plans u32 | max_plan_interval_secs u32 |
/// max_plan_iterations u32 | max_frequencies u16 | flags u8 (0x01
/// `NL80211_FEATURE_SCHED_SCAN_RANDOM_MAC_ADDR`, 0x02 a request without
/// match sets reports every BSS) | reserved u8`.
pub fn encode_sched_scan_support(support: &SchedScanSupport, pass_all: bool) -> [u8; 20] {
    let mut b = [0u8; 20];
    b[0] = support.max_match_sets;
    b[1] = support.max_ssids;
    b[2..4].copy_from_slice(&support.max_ie_len.to_le_bytes());
    b[4..8].copy_from_slice(&support.max_scan_plans.to_le_bytes());
    b[8..12].copy_from_slice(&support.max_plan_interval_secs.to_le_bytes());
    b[12..16].copy_from_slice(&support.max_plan_iterations.to_le_bytes());
    b[16..18].copy_from_slice(&support.max_frequencies.to_le_bytes());
    b[18] = u8::from(support.random_mac) | u8::from(pass_all) << 1;
    b
}

/// Decode [`OP_SCHED_SCAN_SUPPORT`] into the limits and the pass-all flag:
/// match sets, one scan plan and one frequency at least, no unknown flag,
/// the reserved byte zero.
pub fn decode_sched_scan_support(b: &[u8]) -> Result<(SchedScanSupport, bool), i32> {
    if b.len() != 20 || b[18] & !3 != 0 || b[19] != 0 {
        return Err(EINVAL);
    }
    let support = SchedScanSupport {
        max_match_sets: b[0],
        max_ssids: b[1],
        max_ie_len: u16_at(b, 2),
        max_scan_plans: u32_at(b, 4),
        max_plan_interval_secs: u32_at(b, 8),
        max_plan_iterations: u32_at(b, 12),
        max_frequencies: u16_at(b, 16),
        random_mac: b[18] & 1 != 0,
    };
    if support.max_match_sets == 0
        || support.max_scan_plans == 0
        || support.max_plan_interval_secs == 0
        || support.max_frequencies == 0
    {
        return Err(EINVAL);
    }
    Ok((support, b[18] & 2 != 0))
}

/// The longest SSID a scheduled request carries.
const MAX_SSID_LEN: usize = 32;

/// Encode a scheduled-scan request ([`EVENT_SCHED_SCAN_START`]; the same
/// `nl80211_parse_sched_scan` result WoWLAN net-detect carries):
/// `delay_secs u32 | flags u8 (0x01 random address) | ssid_count u8 |
/// match_count u8 | plan_count u8 | frequency_count u16 | ie_len u16`, then
/// `addr[6] | mask[6]` with the random-address flag, per plan `interval u32 |
/// iterations u32` (0: the final, unbounded plan), per frequency `mhz u32`,
/// per probe SSID `len u8 | ssid`, per match set `len u8 | has_rssi u8 |
/// reserved u16 | rssi_dbm i32 | ssid`, then the probe IEs. `None` for a
/// request the record cannot carry (more than 255 SSIDs, match sets or
/// plans, an SSID over 32 octets, a plan with zero iterations).
pub fn encode_sched_scan_request(request: &NetDetectConfig) -> Option<Vec<u8>> {
    let count = |n: usize| u8::try_from(n).ok();
    let (ssids, matches, plans) = (
        count(request.probe_ssids.len())?,
        count(request.matches.len())?,
        count(request.plans.len())?,
    );
    let frequencies = u16::try_from(request.frequencies_mhz.len()).ok()?;
    let ie_len = u16::try_from(request.probe_ies.len()).ok()?;
    let mut out = Vec::new();
    out.extend_from_slice(&request.delay_secs.to_le_bytes());
    out.push(u8::from(request.random_mac.is_some()));
    out.extend_from_slice(&[ssids, matches, plans]);
    out.extend_from_slice(&frequencies.to_le_bytes());
    out.extend_from_slice(&ie_len.to_le_bytes());
    if let Some(random) = &request.random_mac {
        out.extend_from_slice(&random.addr);
        out.extend_from_slice(&random.mask);
    }
    for plan in &request.plans {
        if plan.iterations == Some(0) {
            return None;
        }
        out.extend_from_slice(&plan.interval_secs.to_le_bytes());
        out.extend_from_slice(&plan.iterations.unwrap_or(0).to_le_bytes());
    }
    for frequency in &request.frequencies_mhz {
        out.extend_from_slice(&frequency.to_le_bytes());
    }
    for ssid in &request.probe_ssids {
        if ssid.len() > MAX_SSID_LEN {
            return None;
        }
        out.push(ssid.len() as u8);
        out.extend_from_slice(ssid);
    }
    for set in &request.matches {
        if set.ssid.len() > MAX_SSID_LEN {
            return None;
        }
        out.push(set.ssid.len() as u8);
        out.push(u8::from(set.rssi_threshold_dbm.is_some()));
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&set.rssi_threshold_dbm.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&set.ssid);
    }
    out.extend_from_slice(&request.probe_ies);
    Some(out)
}

/// Decode [`encode_sched_scan_request`]'s record (exact length, reserved
/// bytes and absent RSSI thresholds zero).
pub fn decode_sched_scan_request(b: &[u8]) -> Result<NetDetectConfig, i32> {
    if b.len() < 12 || b[4] & !1 != 0 {
        return Err(EINVAL);
    }
    let random = b[4] & 1 != 0;
    let (ssids, matches, plans) = (b[5] as usize, b[6] as usize, b[7] as usize);
    let frequencies = u16_at(b, 8) as usize;
    let ie_len = u16_at(b, 10) as usize;
    let mut at = 12;
    let take = |at: &mut usize, n: usize| -> Result<usize, i32> {
        let start = *at;
        *at = start
            .checked_add(n)
            .filter(|&end| end <= b.len())
            .ok_or(EINVAL)?;
        Ok(start)
    };
    let random_mac = if random {
        let start = take(&mut at, 12)?;
        let mut addr = [0u8; 6];
        let mut mask = [0u8; 6];
        addr.copy_from_slice(&b[start..start + 6]);
        mask.copy_from_slice(&b[start + 6..start + 12]);
        Some(crate::scan::ScanRandomMac { addr, mask })
    } else {
        None
    };
    let mut scan_plans = Vec::with_capacity(plans);
    for _ in 0..plans {
        let start = take(&mut at, 8)?;
        let iterations = u32_at(b, start + 4);
        scan_plans.push(NetDetectScanPlan {
            interval_secs: u32_at(b, start),
            iterations: (iterations != 0).then_some(iterations),
        });
    }
    let mut frequencies_mhz = Vec::with_capacity(frequencies);
    for _ in 0..frequencies {
        let start = take(&mut at, 4)?;
        frequencies_mhz.push(u32_at(b, start));
    }
    let mut probe_ssids = Vec::with_capacity(ssids);
    for _ in 0..ssids {
        let len = b[take(&mut at, 1)?] as usize;
        if len > MAX_SSID_LEN {
            return Err(EINVAL);
        }
        let start = take(&mut at, len)?;
        probe_ssids.push(b[start..start + len].to_vec());
    }
    let mut match_sets = Vec::with_capacity(matches);
    for _ in 0..matches {
        let start = take(&mut at, 8)?;
        let (len, has_rssi) = (b[start] as usize, b[start + 1]);
        let rssi = u32_at(b, start + 4) as i32;
        if len > MAX_SSID_LEN || has_rssi > 1 || b[start + 2..start + 4] != [0, 0] {
            return Err(EINVAL);
        }
        if has_rssi == 0 && rssi != 0 {
            return Err(EINVAL);
        }
        let ssid = take(&mut at, len)?;
        match_sets.push(NetDetectMatch {
            ssid: b[ssid..ssid + len].to_vec(),
            rssi_threshold_dbm: (has_rssi == 1).then_some(rssi),
        });
    }
    let ies = take(&mut at, ie_len)?;
    if at != b.len() {
        return Err(EINVAL);
    }
    Ok(NetDetectConfig {
        probe_ssids,
        frequencies_mhz,
        probe_ies: b[ies..ies + ie_len].to_vec(),
        matches: match_sets,
        plans: scan_plans,
        delay_secs: u32_at(b, 0),
        random_mac,
    })
}
