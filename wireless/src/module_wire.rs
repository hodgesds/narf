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
    ApConfig, ApStartSettings, ControlPort, ControlPortTxRequest, FilsDiscoveryConfig,
    FtmResponderConfig, GtkRekeyMaterial, HeBssColorConfig, HeObssPdConfig, KeyParams,
    MbssidConfig, MgmtTxRequest, NetDetectConfig, NetDetectMatch, NetDetectScanPlan,
    P2pGoPowerSave, RateInfo, SchedScanSupport, StationConfig, StationInfo, StationTxPower,
    SurveyInfo, UnsolBcastProbeRespConfig, WowlanConfig, WowlanNetDetectMatch, WowlanPattern,
    WowlanSupport, WowlanWakeup,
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
    /// Native AP role (Linux `mt7921_start_ap` / `ieee80211_start_ap`):
    /// the module takes the AP control plane — START/STOP/BEACON, station
    /// add/set/del, keys, management/control TX and frame registration
    /// become [`super::EVENT_AP_START`] .. [`super::EVENT_AP_CONTROL_TX`];
    /// each completes as [`super::OP_AP_RESULT`] and native receive events
    /// arrive as [`super::OP_AP_EVENT`]. Only meaningful with the AP mode
    /// bit; the auth/assoc state machine stays userspace (hostapd).
    pub const AP: u32 = 1 << 7;
    /// Every bit this host knows.
    pub const KNOWN: u32 =
        CQM_RSSI | STATION_STATS | TX_POWER | WOWLAN | ROAM | MONITOR_FLAGS | SCHED_SCAN | AP;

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
/// One AP operation's terminal result (only with [`ext::AP`]):
/// [`encode_ap_result`] — `seq u64 | op u8 | status i32 | ack u8 |
/// reserved u8[2]`. `op` is the [`EVENT_AP_START`] .. [`EVENT_AP_CONTROL_TX`]
/// id it completes; `status` is 0 or a negative errno; `ack` is the native
/// peer ACK of a management/control TX (0 for every other op).
pub const OP_AP_RESULT: u32 = 0x14;
/// One native AP receive event (only with [`ext::AP`]):
/// [`encode_ap_event`] — a management frame for a registered frame type, or
/// a control-port PDU for the started AP's control port. The module reports
/// only events its own frame registrations / control-port admit, exactly as
/// the built-in AP delivery filters them.
pub const OP_AP_EVENT: u32 = 0x15;
/// `cfg80211_report_wowlan_wakeup` after a WoWLAN resume (only with
/// [`ext::WOWLAN`]): [`encode_wowlan_wakeup`]. A NULL report is the
/// four-byte all-zero record.
pub const OP_WOWLAN_WAKEUP: u32 = 0x16;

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
/// AP START (`start_ap_with_settings_async`): [`encode_ap_start`]. The
/// callback's return is the driver's synchronous admission; the native
/// start runs afterwards and completes as [`OP_AP_RESULT`].
pub const EVENT_AP_START: u32 = 0x13;
/// AP STOP (`stop_ap_async`): `seq u64`. Same admission/completion split as
/// [`EVENT_AP_START`].
pub const EVENT_AP_STOP: u32 = 0x14;
/// AP SET_BEACON (`set_beacon_async`): [`encode_ap_beacon`].
pub const EVENT_AP_SET_BEACON: u32 = 0x15;
/// AP NEW_STATION (`add_station_async`): [`encode_ap_station`].
pub const EVENT_AP_ADD_STA: u32 = 0x16;
/// AP SET_STATION (`set_station_async`): [`encode_ap_station`].
pub const EVENT_AP_SET_STA: u32 = 0x17;
/// AP DEL_STATION (`del_station_async`): `seq u64 | present u8 | reserved
/// u8 | reason u16 | reserved u16 | peer[6]` (`present` 0 deletes every
/// station).
pub const EVENT_AP_DEL_STA: u32 = 0x18;
/// AP NEW_KEY (`add_key_ap_async`): [`encode_ap_key`].
pub const EVENT_AP_ADD_KEY: u32 = 0x19;
/// AP DEL_KEY (`del_key_ap_async`): `seq u64 | idx u8 | pairwise u8 |
/// has_peer u8 | reserved u8 | peer[6]`.
pub const EVENT_AP_DEL_KEY: u32 = 0x1a;
/// AP SET_KEY default (`default_key_ap_async`): `seq u64 | idx u8 |
/// unicast u8 | multicast u8 | management u8 | beacon u8 | reserved u8[3]`.
pub const EVENT_AP_DEFAULT_KEY: u32 = 0x1b;
/// AP management TX (`mgmt_tx_ap_async`): [`encode_ap_mgmt_tx`].
pub const EVENT_AP_MGMT_TX: u32 = 0x1c;
/// AP REGISTER_FRAME (`register_mgmt_frame_ap_async`): `seq u64 |
/// frame_type u16 | prefix_len u16 | prefix` (prefix ≤ 256, as the
/// built-in registration refuses longer).
pub const EVENT_AP_REGISTER_FRAME: u32 = 0x1d;
/// AP control-port TX (`tx_control_port_ap_async`):
/// [`encode_ap_control_tx`].
pub const EVENT_AP_CONTROL_TX: u32 = 0x1e;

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

/// Encode [`OP_WOWLAN_WAKEUP`]: `present u8 | flags u8 | pattern_present
/// u8 | packet_80211 u8`, then for a present report `pattern_idx u32 |
/// packet_len u32 | packet | nd_present u8 | nd_count u16 | reserved u8`
/// and each net-detect match as `ssid_len u8 | reserved u8[3] |
/// freq_count u16 | reserved u16 | ssid | freq_count x u32`. Flags:
/// disconnect, magic packet, GTK rekey failure, EAP identity request,
/// four-way handshake, rfkill release (bits 0..=5). `None` (the NULL
/// report) is the four-byte all-zero record; an over-long packet, SSID,
/// match or frequency list is not encoded.
pub fn encode_wowlan_wakeup(wakeup: Option<&WowlanWakeup>) -> Option<Vec<u8>> {
    let Some(wakeup) = wakeup else {
        return Some(alloc::vec![0; 4]);
    };
    if wakeup.packet.len() > 4096
        || wakeup
            .net_detect
            .as_ref()
            .is_some_and(|matches| matches.len() > 16)
    {
        return None;
    }
    let flags = u8::from(wakeup.disconnect)
        | u8::from(wakeup.magic_packet) << 1
        | u8::from(wakeup.gtk_rekey_failure) << 2
        | u8::from(wakeup.eap_identity_request) << 3
        | u8::from(wakeup.four_way_handshake) << 4
        | u8::from(wakeup.rfkill_release) << 5;
    let mut out = alloc::vec![
        1,
        flags,
        u8::from(wakeup.pattern_idx.is_some()),
        u8::from(wakeup.packet_80211),
    ];
    out.extend_from_slice(&wakeup.pattern_idx.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&(wakeup.packet.len() as u32).to_le_bytes());
    out.extend_from_slice(&wakeup.packet);
    match &wakeup.net_detect {
        None => out.extend_from_slice(&[0, 0, 0, 0]),
        Some(matches) => {
            out.push(1);
            out.extend_from_slice(&(matches.len() as u16).to_le_bytes());
            out.push(0);
            for matched in matches {
                if matched.ssid.len() > 32 || matched.frequencies_mhz.len() > 64 {
                    return None;
                }
                out.push(matched.ssid.len() as u8);
                out.extend_from_slice(&[0, 0, 0]);
                out.extend_from_slice(&(matched.frequencies_mhz.len() as u16).to_le_bytes());
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&matched.ssid);
                for frequency in &matched.frequencies_mhz {
                    out.extend_from_slice(&frequency.to_le_bytes());
                }
            }
        }
    }
    Some(out)
}

/// Decode [`OP_WOWLAN_WAKEUP`], exact-length with every reserved byte
/// and absent-optional field zero.
pub fn decode_wowlan_wakeup(b: &[u8]) -> Result<Option<WowlanWakeup>, i32> {
    if b == [0, 0, 0, 0] {
        return Ok(None);
    }
    if b.len() < 16 || b[0] != 1 || b[1] & !0x3f != 0 || b[2] > 1 || b[3] > 1 {
        return Err(EINVAL);
    }
    let pattern_idx = (b[2] == 1).then(|| u32_at(b, 4));
    if pattern_idx.is_none() && u32_at(b, 4) != 0 {
        return Err(EINVAL);
    }
    let packet_len = u32_at(b, 8) as usize;
    if packet_len > 4096 || b.len() < 12 + packet_len + 4 {
        return Err(EINVAL);
    }
    let packet = b[12..12 + packet_len].to_vec();
    let mut at = 12 + packet_len;
    let nd_present = b[at];
    let nd_count = u16::from_le_bytes([b[at + 1], b[at + 2]]) as usize;
    if nd_present > 1 || b[at + 3] != 0 || (nd_present == 0 && nd_count != 0) || nd_count > 16 {
        return Err(EINVAL);
    }
    at += 4;
    let mut matches = Vec::new();
    for _ in 0..nd_count {
        if b.len() < at + 8 {
            return Err(EINVAL);
        }
        let ssid_len = b[at] as usize;
        let freq_count = u16::from_le_bytes([b[at + 4], b[at + 5]]) as usize;
        if ssid_len > 32
            || freq_count > 64
            || b[at + 1..at + 4] != [0, 0, 0]
            || b[at + 6..at + 8] != [0, 0]
            || b.len() < at + 8 + ssid_len + freq_count * 4
        {
            return Err(EINVAL);
        }
        let ssid = b[at + 8..at + 8 + ssid_len].to_vec();
        let mut frequencies_mhz = Vec::new();
        for index in 0..freq_count {
            frequencies_mhz.push(u32_at(b, at + 8 + ssid_len + index * 4));
        }
        matches.push(WowlanNetDetectMatch {
            ssid,
            frequencies_mhz,
        });
        at += 8 + ssid_len + freq_count * 4;
    }
    if at != b.len() {
        return Err(EINVAL);
    }
    Ok(Some(WowlanWakeup {
        disconnect: b[1] & 1 != 0,
        magic_packet: b[1] & 2 != 0,
        gtk_rekey_failure: b[1] & 4 != 0,
        eap_identity_request: b[1] & 8 != 0,
        four_way_handshake: b[1] & 16 != 0,
        rfkill_release: b[1] & 32 != 0,
        pattern_idx,
        packet,
        packet_80211: b[3] == 1,
        net_detect: (nd_present == 1).then_some(matches),
    }))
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

// ── AP control plane (ext::AP) ────────────────────────────────────────────
// Wire layouts, per event. Every AP event payload starts with the shell's
// `seq u64`; the module echoes it in OP_AP_RESULT so the shell can match a
// completion to the awaited operation. All integers are little-endian unless
// noted; reserved bytes must be zero and every record is exact-length.
// Caps are the native bounds from `mt7921/ap_plan.rs`, `ap_peer.rs` and
// `ap_crypto.rs` — a config the wire refuses is one the native owner would
// refuse too, and a config the wire carries is still refused by the module
// when the native owner refuses it.

/// AP beacon head/tail cap: the native owner assembles
/// head + 8-byte TIM + tail and refuses past 480 bytes
/// (`mt7921/ap_plan.rs:53-160`).
pub const AP_MAX_BEACON: usize = 480;
/// AP probe-response template cap, from the same native bound.
pub const AP_MAX_PROBE: usize = 4032;
/// Management frame cap for AP TX/RX (`wireless/src/ap_event.rs`).
pub const AP_MAX_MGMT_FRAME: usize = 4096;
/// Control-port PDU cap (`wireless/src/ap_event.rs`).
pub const AP_MAX_CONTROL_PDU: usize = 2304;
/// FILS/unsol-bcast template cap: the native owner refuses the feature at
/// any size, so any wire cap keeps the verdict identical.
pub const AP_MAX_TEMPLATE: usize = 2304;
/// FTM LCI/civic cap, same reasoning as [`AP_MAX_TEMPLATE`].
pub const AP_MAX_FTM_BLOB: usize = 512;
/// Pairwise-cipher / AKM-suite count cap: the native owner accepts exactly
/// one suite each; a longer list is refused either way.
pub const AP_MAX_CIPHER_SUITES: usize = 8;
/// AP key material cap: the native owner accepts CCMP (16 bytes) only.
pub const AP_MAX_KEY: usize = 32;
/// AP key-sequence (RSC) cap: the native owner accepts 0 or 6 bytes.
pub const AP_MAX_KEY_SEQ: usize = 8;
/// AP frame-registration prefix cap, as the built-in registration refuses
/// longer prefixes.
pub const AP_MAX_FRAME_PREFIX: usize = 256;
/// MBSSID/EMA element-list cap: the native owner refuses any non-empty list,
/// so any wire cap keeps the verdict identical.
pub const AP_MAX_MBSSID_ELEMS: usize = 8;

/// Take `n` bytes at `*at`, advancing it; `None` on overrun.
fn take(b: &[u8], at: &mut usize, n: usize) -> Option<usize> {
    let start = *at;
    let end = start.checked_add(n)?;
    if end > b.len() {
        return None;
    }
    *at = end;
    Some(start)
}

/// Take one byte.
fn take_u8(b: &[u8], at: &mut usize) -> Option<u8> {
    let start = take(b, at, 1)?;
    Some(b[start])
}

/// Take one boolean byte (0 or 1 only).
fn take_bool(b: &[u8], at: &mut usize) -> Option<bool> {
    match take_u8(b, at)? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Encode a boolean as one byte.
fn bool8(value: bool) -> u8 {
    u8::from(value)
}

fn i16_at(b: &[u8], at: usize) -> i16 {
    i16::from_le_bytes([b[at], b[at + 1]])
}

fn i32_at(b: &[u8], at: usize) -> i32 {
    i32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u16_at_be(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// Encode [`EVENT_AP_START`] (and the START half of
/// `start_ap_with_settings_async`).
///
/// Layout:
/// ```text
/// seq u64
/// ssid_len u8 | hidden_ssid u32 | privacy u8 | channel_width u32
/// beacon_interval u32 | dtim_period u32
/// frequency_mhz u32 | center1_present u8 | center2_present u8 | reserved u16
/// center1_mhz u32 | center2_mhz u32
/// head_len u16 | tail_len u16 | probe_present u8 | probe_len u16 | reserved u8
/// mbssid_elems_count u8 | ema_rnr_count u8 | reserved u8[2]
/// ssid | head | tail | probe? | mbssid_elems[] | ema_rnr_elems[]
/// sub-presence: mbssid u8 | fils u8 | unsol u8 | ftm u8 | twt u8 |
///   he_obss u8 | he_color u8 | reserved u8
/// mbssid?: index u8 | tx_ifindex_present u8 | tx_ifindex u32 | ema u8
/// fils?: min_interval_tu u32 | max_interval_tu u32 | template_len u16 | template
/// unsol?: interval_tu u32 | template_len u16 | template
/// ftm?: lci_len u16 | civic_len u16 | lci | civicloc
/// he_obss?: min u8 | max u8 | non_srg u8 | sr_ctrl u8 |
///   bss_color_bitmap[2] u32 | partial_bssid_bitmap[2] u32
/// he_color?: color u8 | disabled u8 | partial u8 | reserved u8
/// auth_present u8 | auth_type u32 | wpa_present u8 | wpa_versions u32 |
///   group_present u8 | group_cipher u32
/// pairwise_present u8 | pairwise_count u8 | akm_present u8 | akm_count u8
/// control: enabled u8 | ethertype u16 | no_encrypt u8 | over_nl80211 u8 |
///   no_preauth u8 | reserved u8
/// p2p_go_present u8 | ctwindow_present u8 | ctwindow u8 |
///   opp_present u8 | opp u8 | reserved u8[2]
/// pairwise_ciphers[] u32 | akms[] u32
/// ```
pub fn encode_ap_start(seq: u64, config: &ApConfig, settings: &ApStartSettings) -> Option<Vec<u8>> {
    if config.ssid.len() > 32 || config.ssid.is_empty() {
        return None;
    }
    if config.beacon_head.len() > AP_MAX_BEACON || config.beacon_tail.len() > AP_MAX_BEACON {
        return None;
    }
    if let Some(probe) = &config.probe_resp {
        if probe.len() > AP_MAX_PROBE {
            return None;
        }
    }
    if config.mbssid_elems.len() > AP_MAX_MBSSID_ELEMS
        || config.ema_rnr_elems.len() > AP_MAX_MBSSID_ELEMS
        || config
            .mbssid_elems
            .iter()
            .any(|e| e.len() > AP_MAX_TEMPLATE)
        || config
            .ema_rnr_elems
            .iter()
            .any(|e| e.len() > AP_MAX_TEMPLATE)
    {
        return None;
    }
    if let Some(fils) = &config.fils_discovery {
        if fils.template.len() > AP_MAX_TEMPLATE {
            return None;
        }
    }
    if let Some(unsol) = &config.unsol_bcast_probe_resp {
        if unsol.template.len() > AP_MAX_TEMPLATE {
            return None;
        }
    }
    if let Some(ftm) = &config.ftm_responder {
        if ftm.lci.len() > AP_MAX_FTM_BLOB || ftm.civicloc.len() > AP_MAX_FTM_BLOB {
            return None;
        }
    }
    if settings.pairwise_ciphers.as_ref().map_or(0, |c| c.len()) > AP_MAX_CIPHER_SUITES
        || settings.akms.as_ref().map_or(0, |a| a.len()) > AP_MAX_CIPHER_SUITES
    {
        return None;
    }
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&seq.to_le_bytes());
    out.push(config.ssid.len() as u8);
    out.extend_from_slice(&config.hidden_ssid.to_le_bytes());
    out.push(bool8(config.privacy));
    out.extend_from_slice(&config.channel_width.to_le_bytes());
    out.extend_from_slice(&config.beacon_interval.to_le_bytes());
    out.extend_from_slice(&config.dtim_period.to_le_bytes());
    out.extend_from_slice(&config.frequency_mhz.to_le_bytes());
    out.push(bool8(config.center_freq1_mhz.is_some()));
    out.push(bool8(config.center_freq2_mhz.is_some()));
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&config.center_freq1_mhz.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&config.center_freq2_mhz.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&(config.beacon_head.len() as u16).to_le_bytes());
    out.extend_from_slice(&(config.beacon_tail.len() as u16).to_le_bytes());
    out.push(bool8(config.probe_resp.is_some()));
    let probe_len = config.probe_resp.as_ref().map_or(0, |p| p.len());
    out.extend_from_slice(&(probe_len as u16).to_le_bytes());
    out.push(0);
    out.push(config.mbssid_elems.len() as u8);
    out.push(config.ema_rnr_elems.len() as u8);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&config.ssid);
    out.extend_from_slice(&config.beacon_head);
    out.extend_from_slice(&config.beacon_tail);
    if let Some(probe) = &config.probe_resp {
        out.extend_from_slice(probe);
    }
    for elem in &config.mbssid_elems {
        out.extend_from_slice(&(elem.len() as u16).to_le_bytes());
        out.extend_from_slice(elem);
    }
    for elem in &config.ema_rnr_elems {
        out.extend_from_slice(&(elem.len() as u16).to_le_bytes());
        out.extend_from_slice(elem);
    }
    out.push(bool8(config.mbssid.is_some()));
    out.push(bool8(config.fils_discovery.is_some()));
    out.push(bool8(config.unsol_bcast_probe_resp.is_some()));
    out.push(bool8(config.ftm_responder.is_some()));
    out.push(bool8(config.twt_responder));
    out.push(bool8(config.he_obss_pd.is_some()));
    out.push(bool8(config.he_bss_color.is_some()));
    out.push(0);
    if let Some(mbssid) = &config.mbssid {
        out.push(mbssid.index);
        out.push(bool8(mbssid.tx_ifindex.is_some()));
        out.extend_from_slice(&mbssid.tx_ifindex.unwrap_or(0).to_le_bytes());
        out.push(bool8(mbssid.ema));
    }
    if let Some(fils) = &config.fils_discovery {
        out.extend_from_slice(&fils.min_interval_tu.to_le_bytes());
        out.extend_from_slice(&fils.max_interval_tu.to_le_bytes());
        out.extend_from_slice(&(fils.template.len() as u16).to_le_bytes());
        out.extend_from_slice(&fils.template);
    }
    if let Some(unsol) = &config.unsol_bcast_probe_resp {
        out.extend_from_slice(&unsol.interval_tu.to_le_bytes());
        out.extend_from_slice(&(unsol.template.len() as u16).to_le_bytes());
        out.extend_from_slice(&unsol.template);
    }
    if let Some(ftm) = &config.ftm_responder {
        out.extend_from_slice(&(ftm.lci.len() as u16).to_le_bytes());
        out.extend_from_slice(&(ftm.civicloc.len() as u16).to_le_bytes());
        out.extend_from_slice(&ftm.lci);
        out.extend_from_slice(&ftm.civicloc);
    }
    if let Some(obss) = &config.he_obss_pd {
        out.push(obss.min_offset);
        out.push(obss.max_offset);
        out.push(obss.non_srg_max_offset);
        out.push(obss.sr_ctrl);
        for bitmap in &obss.bss_color_bitmap {
            out.extend_from_slice(&bitmap.to_le_bytes());
        }
        for bitmap in &obss.partial_bssid_bitmap {
            out.extend_from_slice(&bitmap.to_le_bytes());
        }
    }
    if let Some(color) = &config.he_bss_color {
        out.push(color.color);
        out.push(bool8(color.disabled));
        out.push(bool8(color.partial));
        out.push(0);
    }
    out.push(bool8(settings.auth_type.is_some()));
    out.extend_from_slice(&settings.auth_type.unwrap_or(0).to_le_bytes());
    out.push(bool8(settings.wpa_versions.is_some()));
    out.extend_from_slice(&settings.wpa_versions.unwrap_or(0).to_le_bytes());
    out.push(bool8(settings.group_cipher.is_some()));
    out.extend_from_slice(&settings.group_cipher.unwrap_or(0).to_le_bytes());
    out.push(bool8(settings.pairwise_ciphers.is_some()));
    let pairwise_count = settings.pairwise_ciphers.as_ref().map_or(0, |c| c.len());
    out.push(pairwise_count as u8);
    out.push(bool8(settings.akms.is_some()));
    let akm_count = settings.akms.as_ref().map_or(0, |a| a.len());
    out.push(akm_count as u8);
    out.push(bool8(settings.control_port.enabled));
    out.extend_from_slice(&settings.control_port.ethertype.to_le_bytes());
    out.push(bool8(settings.control_port.no_encrypt));
    out.push(bool8(settings.control_port.over_nl80211));
    out.push(bool8(settings.control_port.no_preauth));
    out.push(0);
    out.push(bool8(settings.p2p_go.is_some()));
    let go = settings.p2p_go.unwrap_or_default();
    out.push(bool8(go.ctwindow_tu.is_some()));
    out.push(go.ctwindow_tu.unwrap_or(0));
    out.push(bool8(go.opportunistic.is_some()));
    out.push(go.opportunistic.unwrap_or(false) as u8);
    out.extend_from_slice(&[0, 0]);
    if let Some(ciphers) = &settings.pairwise_ciphers {
        for cipher in ciphers {
            out.extend_from_slice(&cipher.to_le_bytes());
        }
    }
    if let Some(akms) = &settings.akms {
        for akm in akms {
            out.extend_from_slice(&akm.to_le_bytes());
        }
    }
    Some(out)
}

/// Decode [`encode_ap_start`]: `(seq, config, settings)`.
pub fn decode_ap_start(b: &[u8]) -> Option<(u64, ApConfig, ApStartSettings)> {
    let mut at = 0usize;
    let seq = u64_at(b, take(b, &mut at, 8)?);
    let ssid_len = take_u8(b, &mut at)? as usize;
    let hidden_ssid = u32_at(b, take(b, &mut at, 4)?);
    let privacy = take_bool(b, &mut at)?;
    let channel_width = u32_at(b, take(b, &mut at, 4)?);
    let beacon_interval = u32_at(b, take(b, &mut at, 4)?);
    let dtim_period = u32_at(b, take(b, &mut at, 4)?);
    let frequency_mhz = u32_at(b, take(b, &mut at, 4)?);
    let has_center1 = take_bool(b, &mut at)?;
    let has_center2 = take_bool(b, &mut at)?;
    let _reserved = take(b, &mut at, 2)?;
    let center1 = u32_at(b, take(b, &mut at, 4)?);
    let center2 = u32_at(b, take(b, &mut at, 4)?);
    let head_len = u16_at(b, take(b, &mut at, 2)?) as usize;
    let tail_len = u16_at(b, take(b, &mut at, 2)?) as usize;
    let has_probe = take_bool(b, &mut at)?;
    let probe_len = u16_at(b, take(b, &mut at, 2)?) as usize;
    let _reserved2 = take_u8(b, &mut at)?;
    let mbssid_elems_count = take_u8(b, &mut at)? as usize;
    let ema_rnr_count = take_u8(b, &mut at)? as usize;
    let _reserved3 = take(b, &mut at, 2)?;
    if ssid_len == 0 || ssid_len > 32 || head_len > AP_MAX_BEACON || tail_len > AP_MAX_BEACON {
        return None;
    }
    if !has_probe && probe_len != 0 || has_probe && probe_len > AP_MAX_PROBE {
        return None;
    }
    if mbssid_elems_count > AP_MAX_MBSSID_ELEMS || ema_rnr_count > AP_MAX_MBSSID_ELEMS {
        return None;
    }
    let ssid = take(b, &mut at, ssid_len)?;
    let head = take(b, &mut at, head_len)?;
    let tail = take(b, &mut at, tail_len)?;
    let probe = if has_probe {
        Some(take(b, &mut at, probe_len)?)
    } else {
        None
    };
    let mut mbssid_elems = Vec::with_capacity(mbssid_elems_count);
    for _ in 0..mbssid_elems_count {
        let len = u16_at(b, take(b, &mut at, 2)?) as usize;
        if len > AP_MAX_TEMPLATE {
            return None;
        }
        let elem = take(b, &mut at, len)?;
        mbssid_elems.push(b[elem..elem + len].to_vec());
    }
    let mut ema_rnr_elems = Vec::with_capacity(ema_rnr_count);
    for _ in 0..ema_rnr_count {
        let len = u16_at(b, take(b, &mut at, 2)?) as usize;
        if len > AP_MAX_TEMPLATE {
            return None;
        }
        let elem = take(b, &mut at, len)?;
        ema_rnr_elems.push(b[elem..elem + len].to_vec());
    }
    let has_mbssid = take_bool(b, &mut at)?;
    let has_fils = take_bool(b, &mut at)?;
    let has_unsol = take_bool(b, &mut at)?;
    let has_ftm = take_bool(b, &mut at)?;
    let twt = take_bool(b, &mut at)?;
    let has_obss = take_bool(b, &mut at)?;
    let has_color = take_bool(b, &mut at)?;
    let _reserved4 = take_u8(b, &mut at)?;
    let mbssid = if has_mbssid {
        let index = take_u8(b, &mut at)?;
        let has_tx = take_bool(b, &mut at)?;
        let tx_ifindex = u32_at(b, take(b, &mut at, 4)?);
        let ema = take_bool(b, &mut at)?;
        Some(MbssidConfig {
            index,
            tx_ifindex: has_tx.then_some(tx_ifindex),
            ema,
        })
    } else {
        None
    };
    let fils = if has_fils {
        let min_interval_tu = u32_at(b, take(b, &mut at, 4)?);
        let max_interval_tu = u32_at(b, take(b, &mut at, 4)?);
        let len = u16_at(b, take(b, &mut at, 2)?) as usize;
        if len > AP_MAX_TEMPLATE {
            return None;
        }
        let template = take(b, &mut at, len)?;
        Some(FilsDiscoveryConfig {
            min_interval_tu,
            max_interval_tu,
            template: b[template..template + len].to_vec(),
        })
    } else {
        None
    };
    let unsol = if has_unsol {
        let interval_tu = u32_at(b, take(b, &mut at, 4)?);
        let len = u16_at(b, take(b, &mut at, 2)?) as usize;
        if len > AP_MAX_TEMPLATE {
            return None;
        }
        let template = take(b, &mut at, len)?;
        Some(UnsolBcastProbeRespConfig {
            interval_tu,
            template: b[template..template + len].to_vec(),
        })
    } else {
        None
    };
    let ftm = if has_ftm {
        let lci_len = u16_at(b, take(b, &mut at, 2)?) as usize;
        let civic_len = u16_at(b, take(b, &mut at, 2)?) as usize;
        if lci_len > AP_MAX_FTM_BLOB || civic_len > AP_MAX_FTM_BLOB {
            return None;
        }
        let lci = take(b, &mut at, lci_len)?;
        let civic = take(b, &mut at, civic_len)?;
        Some(FtmResponderConfig {
            lci: b[lci..lci + lci_len].to_vec(),
            civicloc: b[civic..civic + civic_len].to_vec(),
        })
    } else {
        None
    };
    let he_obss_pd = if has_obss {
        let min_offset = take_u8(b, &mut at)?;
        let max_offset = take_u8(b, &mut at)?;
        let non_srg_max_offset = take_u8(b, &mut at)?;
        let sr_ctrl = take_u8(b, &mut at)?;
        let mut bss_color_bitmap = [0u32; 2];
        let mut partial_bssid_bitmap = [0u32; 2];
        for slot in &mut bss_color_bitmap {
            *slot = u32_at(b, take(b, &mut at, 4)?);
        }
        for slot in &mut partial_bssid_bitmap {
            *slot = u32_at(b, take(b, &mut at, 4)?);
        }
        Some(HeObssPdConfig {
            min_offset,
            max_offset,
            non_srg_max_offset,
            sr_ctrl,
            bss_color_bitmap,
            partial_bssid_bitmap,
        })
    } else {
        None
    };
    let he_bss_color = if has_color {
        let color = take_u8(b, &mut at)?;
        let disabled = take_bool(b, &mut at)?;
        let partial = take_bool(b, &mut at)?;
        let _reserved5 = take_u8(b, &mut at)?;
        Some(HeBssColorConfig {
            color,
            disabled,
            partial,
        })
    } else {
        None
    };
    let has_auth = take_bool(b, &mut at)?;
    let auth_type = u32_at(b, take(b, &mut at, 4)?);
    let has_wpa = take_bool(b, &mut at)?;
    let wpa_versions = u32_at(b, take(b, &mut at, 4)?);
    let has_group = take_bool(b, &mut at)?;
    let group_cipher = u32_at(b, take(b, &mut at, 4)?);
    let pairwise_present = take_bool(b, &mut at)?;
    let pairwise_count = take_u8(b, &mut at)? as usize;
    let akm_present = take_bool(b, &mut at)?;
    let akm_count = take_u8(b, &mut at)? as usize;
    if !pairwise_present && pairwise_count != 0 || pairwise_count > AP_MAX_CIPHER_SUITES {
        return None;
    }
    if !akm_present && akm_count != 0 || akm_count > AP_MAX_CIPHER_SUITES {
        return None;
    }
    let control_enabled = take_bool(b, &mut at)?;
    let control_ethertype = u16_at(b, take(b, &mut at, 2)?);
    let control_no_encrypt = take_bool(b, &mut at)?;
    let control_over_nl80211 = take_bool(b, &mut at)?;
    let control_no_preauth = take_bool(b, &mut at)?;
    let _reserved6 = take_u8(b, &mut at)?;
    let has_p2p_go = take_bool(b, &mut at)?;
    let ctwindow_present = take_bool(b, &mut at)?;
    let ctwindow = take_u8(b, &mut at)?;
    let opp_present = take_bool(b, &mut at)?;
    let opp_ps = take_bool(b, &mut at)?;
    let _reserved7 = take(b, &mut at, 2)?;
    let mut pairwise_ciphers = Vec::with_capacity(pairwise_count);
    for _ in 0..pairwise_count {
        pairwise_ciphers.push(u32_at(b, take(b, &mut at, 4)?));
    }
    let mut akms = Vec::with_capacity(akm_count);
    for _ in 0..akm_count {
        akms.push(u32_at(b, take(b, &mut at, 4)?));
    }
    if at != b.len() {
        return None;
    }
    Some((
        seq,
        ApConfig {
            ssid: b[ssid..ssid + ssid_len].to_vec(),
            beacon_head: b[head..head + head_len].to_vec(),
            beacon_tail: b[tail..tail + tail_len].to_vec(),
            probe_resp: probe.map(|p| b[p..p + probe_len].to_vec()),
            beacon_interval,
            dtim_period,
            frequency_mhz,
            channel_width,
            center_freq1_mhz: has_center1.then_some(center1),
            center_freq2_mhz: has_center2.then_some(center2),
            hidden_ssid,
            privacy,
            mbssid,
            mbssid_elems,
            ema_rnr_elems,
            fils_discovery: fils,
            unsol_bcast_probe_resp: unsol,
            ftm_responder: ftm,
            twt_responder: twt,
            he_obss_pd,
            he_bss_color,
        },
        ApStartSettings {
            auth_type: has_auth.then_some(auth_type),
            wpa_versions: has_wpa.then_some(wpa_versions),
            pairwise_ciphers: pairwise_present.then_some(pairwise_ciphers),
            group_cipher: has_group.then_some(group_cipher),
            akms: akm_present.then_some(akms),
            control_port: ControlPort {
                enabled: control_enabled,
                ethertype: control_ethertype,
                no_encrypt: control_no_encrypt,
                over_nl80211: control_over_nl80211,
                no_preauth: control_no_preauth,
            },
            p2p_go: has_p2p_go.then_some(P2pGoPowerSave {
                ctwindow_tu: ctwindow_present.then_some(ctwindow),
                opportunistic: opp_present.then_some(opp_ps),
            }),
        },
    ))
}

/// Encode [`EVENT_AP_SET_BEACON`]: `seq u64 | head_present u8 | head_len
/// u16 | tail_present u8 | tail_len u16 | probe_present u8 | probe_len u16 |
/// reserved u8 | head | tail | probe`. An absent part leaves the running
/// template piece unchanged, as the built-in `set_beacon` does.
pub fn encode_ap_beacon(
    seq: u64,
    head: Option<&[u8]>,
    tail: Option<&[u8]>,
    probe: Option<&[u8]>,
) -> Option<Vec<u8>> {
    if let Some(head) = head {
        if head.len() > AP_MAX_BEACON {
            return None;
        }
    }
    if let Some(tail) = tail {
        if tail.len() > AP_MAX_BEACON {
            return None;
        }
    }
    if let Some(probe) = probe {
        if probe.len() > AP_MAX_PROBE {
            return None;
        }
    }
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&seq.to_le_bytes());
    out.push(bool8(head.is_some()));
    out.extend_from_slice(&(head.map_or(0, |h| h.len()) as u16).to_le_bytes());
    out.push(bool8(tail.is_some()));
    out.extend_from_slice(&(tail.map_or(0, |t| t.len()) as u16).to_le_bytes());
    out.push(bool8(probe.is_some()));
    out.extend_from_slice(&(probe.map_or(0, |p| p.len()) as u16).to_le_bytes());
    out.push(0);
    if let Some(head) = head {
        out.extend_from_slice(head);
    }
    if let Some(tail) = tail {
        out.extend_from_slice(tail);
    }
    if let Some(probe) = probe {
        out.extend_from_slice(probe);
    }
    Some(out)
}

/// Decoded AP beacon: `(seq, head, tail, probe)`.
pub type ApBeaconParts = (u64, Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>);

/// Decode [`encode_ap_beacon`]: `(seq, head, tail, probe)`.
pub fn decode_ap_beacon(b: &[u8]) -> Option<ApBeaconParts> {
    let mut at = 0usize;
    let seq = u64_at(b, take(b, &mut at, 8)?);
    let has_head = take_bool(b, &mut at)?;
    let head_len = u16_at(b, take(b, &mut at, 2)?) as usize;
    let has_tail = take_bool(b, &mut at)?;
    let tail_len = u16_at(b, take(b, &mut at, 2)?) as usize;
    let has_probe = take_bool(b, &mut at)?;
    let probe_len = u16_at(b, take(b, &mut at, 2)?) as usize;
    let _reserved = take_u8(b, &mut at)?;
    if !has_head && head_len != 0 || has_head && head_len > AP_MAX_BEACON {
        return None;
    }
    if !has_tail && tail_len != 0 || has_tail && tail_len > AP_MAX_BEACON {
        return None;
    }
    if !has_probe && probe_len != 0 || has_probe && probe_len > AP_MAX_PROBE {
        return None;
    }
    let head = if has_head {
        Some(take(b, &mut at, head_len)?)
    } else {
        None
    };
    let tail = if has_tail {
        Some(take(b, &mut at, tail_len)?)
    } else {
        None
    };
    let probe = if has_probe {
        Some(take(b, &mut at, probe_len)?)
    } else {
        None
    };
    if at != b.len() {
        return None;
    }
    Some((
        seq,
        head.map(|h| b[h..h + head_len].to_vec()),
        tail.map(|t| b[t..t + tail_len].to_vec()),
        probe.map(|p| b[p..p + probe_len].to_vec()),
    ))
}

/// Encode [`EVENT_AP_ADD_STA`] / [`EVENT_AP_SET_STA`].
///
/// Layout:
/// ```text
/// seq u64
/// mac[6] | aid u16 | listen_interval u16
/// rates_len u8 | wme_present u8 | wme u8 | uapsd_q_present u8 | uapsd_q u8
/// uapsd_sp_present u8 | uapsd_sp u8 | mfp_present u8 | mfp u8
/// cap_present u8 | cap u16 | he6_present u8 | he6 u16
/// auth_present u8 | auth u8 | txp_present u8 | txp_kind u8 | txp_level i16
/// rates | ext_present u8 | ext_len u8 | ext | ht_present u8 | ht_len u8 | ht |
/// vht_present u8 | vht_len u8 | vht | he_present u8 | he_len u16 | he
/// ```
/// Caps: `ext_capability` ≤ 255, HT ≤ 26 (`ieee80211_ht_cap`), VHT ≤ 12
/// (`ieee80211_vht_cap`), HE ≤ 255. The wire carries any length within the
/// caps; the native owner refuses HT/VHT/HE outright, so a carried value is
/// refused by the module the same way the built-in refuses it.
pub fn encode_ap_station(seq: u64, station: &StationConfig) -> Option<Vec<u8>> {
    if station.ext_capability.as_ref().map_or(0, |e| e.len()) > 255
        || station.ht_capability.as_ref().map_or(0, |h| h.len()) > 26
        || station.vht_capability.as_ref().map_or(0, |v| v.len()) > 12
        || station.he_capability.as_ref().map_or(0, |h| h.len()) > 255
    {
        return None;
    }
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&station.mac);
    out.extend_from_slice(&station.aid.to_le_bytes());
    out.extend_from_slice(&station.listen_interval.to_le_bytes());
    out.push(station.supported_rates.len() as u8);
    out.push(bool8(station.wme.is_some()));
    out.push(station.wme.unwrap_or(false) as u8);
    out.push(bool8(station.uapsd_queues.is_some()));
    out.push(station.uapsd_queues.unwrap_or(0));
    out.push(bool8(station.uapsd_max_sp.is_some()));
    out.push(station.uapsd_max_sp.unwrap_or(0));
    out.push(bool8(station.mfp.is_some()));
    out.push(station.mfp.unwrap_or(false) as u8);
    out.push(bool8(station.capability.is_some()));
    out.extend_from_slice(&station.capability.unwrap_or(0).to_le_bytes());
    out.push(bool8(station.he_6ghz_capability.is_some()));
    out.extend_from_slice(&station.he_6ghz_capability.unwrap_or(0).to_le_bytes());
    out.push(bool8(station.authorized.is_some()));
    out.push(station.authorized.unwrap_or(false) as u8);
    out.push(bool8(station.station_tx_power.is_some()));
    match &station.station_tx_power {
        Some(StationTxPower::Automatic) => {
            out.push(0);
            out.extend_from_slice(&0i16.to_le_bytes());
        }
        Some(StationTxPower::Limited(level)) => {
            out.push(1);
            out.extend_from_slice(&level.to_le_bytes());
        }
        Some(StationTxPower::Fixed) => {
            out.push(2);
            out.extend_from_slice(&0i16.to_le_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&0i16.to_le_bytes());
        }
    }
    out.extend_from_slice(&station.supported_rates);
    out.push(bool8(station.ext_capability.is_some()));
    let ext_len = station.ext_capability.as_ref().map_or(0, |e| e.len());
    out.push(ext_len as u8);
    if let Some(ext) = &station.ext_capability {
        out.extend_from_slice(ext);
    }
    out.push(bool8(station.ht_capability.is_some()));
    let ht_len = station.ht_capability.as_ref().map_or(0, |h| h.len());
    out.push(ht_len as u8);
    if let Some(ht) = &station.ht_capability {
        out.extend_from_slice(ht);
    }
    out.push(bool8(station.vht_capability.is_some()));
    let vht_len = station.vht_capability.as_ref().map_or(0, |v| v.len());
    out.push(vht_len as u8);
    if let Some(vht) = &station.vht_capability {
        out.extend_from_slice(vht);
    }
    out.push(bool8(station.he_capability.is_some()));
    let he_len = station.he_capability.as_ref().map_or(0, |h| h.len());
    out.extend_from_slice(&(he_len as u16).to_le_bytes());
    if let Some(he) = &station.he_capability {
        out.extend_from_slice(he);
    }
    Some(out)
}

/// Decode [`encode_ap_station`]: `(seq, station)`.
pub fn decode_ap_station(b: &[u8]) -> Option<(u64, StationConfig)> {
    let mut at = 0usize;
    let seq = u64_at(b, take(b, &mut at, 8)?);
    let mac = take(b, &mut at, 6)?;
    let aid = u16_at(b, take(b, &mut at, 2)?);
    let listen_interval = u16_at(b, take(b, &mut at, 2)?);
    let rates_len = take_u8(b, &mut at)? as usize;
    let wme_present = take_bool(b, &mut at)?;
    let wme = take_bool(b, &mut at)?;
    let uapsd_q_present = take_bool(b, &mut at)?;
    let uapsd_queues = take_u8(b, &mut at)?;
    let uapsd_sp_present = take_bool(b, &mut at)?;
    let uapsd_max_sp = take_u8(b, &mut at)?;
    let mfp_present = take_bool(b, &mut at)?;
    let mfp = take_bool(b, &mut at)?;
    let cap_present = take_bool(b, &mut at)?;
    let capability = u16_at(b, take(b, &mut at, 2)?);
    let he6_present = take_bool(b, &mut at)?;
    let he_6ghz = u16_at(b, take(b, &mut at, 2)?);
    let auth_present = take_bool(b, &mut at)?;
    let authorized = take_bool(b, &mut at)?;
    let txp_present = take_bool(b, &mut at)?;
    let txp_kind = take_u8(b, &mut at)?;
    let txp_level = i16_at(b, take(b, &mut at, 2)?);
    if txp_kind > 2 || txp_kind != 1 && txp_level != 0 {
        return None;
    }
    let rates = take(b, &mut at, rates_len)?;
    let ext_present = take_bool(b, &mut at)?;
    let ext_len = take_u8(b, &mut at)? as usize;
    if !ext_present && ext_len != 0 || ext_present && ext_len > 255 {
        return None;
    }
    let ext = if ext_present {
        Some(take(b, &mut at, ext_len)?)
    } else {
        None
    };
    let ht_present = take_bool(b, &mut at)?;
    let ht_len = take_u8(b, &mut at)? as usize;
    if !ht_present && ht_len != 0 || ht_present && ht_len > 26 {
        return None;
    }
    let ht = if ht_present {
        Some(take(b, &mut at, ht_len)?)
    } else {
        None
    };
    let vht_present = take_bool(b, &mut at)?;
    let vht_len = take_u8(b, &mut at)? as usize;
    if !vht_present && vht_len != 0 || vht_present && vht_len > 12 {
        return None;
    }
    let vht = if vht_present {
        Some(take(b, &mut at, vht_len)?)
    } else {
        None
    };
    let he_present = take_bool(b, &mut at)?;
    let he_len = u16_at(b, take(b, &mut at, 2)?) as usize;
    if !he_present && he_len != 0 || he_present && he_len > 255 {
        return None;
    }
    let he = if he_present {
        Some(take(b, &mut at, he_len)?)
    } else {
        None
    };
    if at != b.len() {
        return None;
    }
    Some((
        seq,
        StationConfig {
            mac: b[mac..mac + 6].try_into().ok()?,
            aid,
            listen_interval,
            supported_rates: b[rates..rates + rates_len].to_vec(),
            wme: wme_present.then_some(wme),
            uapsd_queues: uapsd_q_present.then_some(uapsd_queues),
            uapsd_max_sp: uapsd_sp_present.then_some(uapsd_max_sp),
            mfp: mfp_present.then_some(mfp),
            capability: cap_present.then_some(capability),
            he_6ghz_capability: he6_present.then_some(he_6ghz),
            authorized: auth_present.then_some(authorized),
            station_tx_power: txp_present.then_some(match txp_kind {
                0 => StationTxPower::Automatic,
                1 => StationTxPower::Limited(txp_level),
                _ => StationTxPower::Fixed,
            }),
            ext_capability: ext.map(|e| b[e..e + ext_len].to_vec()),
            ht_capability: ht.map(|h| b[h..h + ht_len].to_vec()),
            vht_capability: vht.map(|v| b[v..v + vht_len].to_vec()),
            he_capability: he.map(|h| b[h..h + he_len].to_vec()),
        },
    ))
}

/// Encode [`EVENT_AP_ADD_KEY`]: `seq u64 | idx u8 | pairwise u8 |
/// has_peer u8 | default_mgmt u8 | cipher u32 | peer[6] | key_len u16 |
/// seq_len u16 | key | seq`. Caps: key ≤ [`AP_MAX_KEY`], seq ≤
/// [`AP_MAX_KEY_SEQ`].
pub fn encode_ap_key(seq: u64, params: &KeyParams) -> Option<Vec<u8>> {
    if params.key.len() > AP_MAX_KEY || params.seq.len() > AP_MAX_KEY_SEQ {
        return None;
    }
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&seq.to_le_bytes());
    out.push(params.idx);
    out.push(bool8(params.pairwise));
    out.push(bool8(params.peer.is_some()));
    out.push(bool8(params.default_mgmt));
    out.extend_from_slice(&params.cipher.to_le_bytes());
    out.extend_from_slice(&params.peer.unwrap_or([0; 6]));
    out.extend_from_slice(&(params.key.len() as u16).to_le_bytes());
    out.extend_from_slice(&(params.seq.len() as u16).to_le_bytes());
    out.extend_from_slice(&params.key);
    out.extend_from_slice(&params.seq);
    Some(out)
}

/// Decode [`encode_ap_key`]: `(seq, params)`.
pub fn decode_ap_key(b: &[u8]) -> Option<(u64, KeyParams)> {
    let mut at = 0usize;
    let seq = u64_at(b, take(b, &mut at, 8)?);
    let idx = take_u8(b, &mut at)?;
    let pairwise = take_bool(b, &mut at)?;
    let has_peer = take_bool(b, &mut at)?;
    let default_mgmt = take_bool(b, &mut at)?;
    let cipher = u32_at(b, take(b, &mut at, 4)?);
    let peer = take(b, &mut at, 6)?;
    let key_len = u16_at(b, take(b, &mut at, 2)?) as usize;
    let seq_len = u16_at(b, take(b, &mut at, 2)?) as usize;
    if key_len > AP_MAX_KEY || seq_len > AP_MAX_KEY_SEQ {
        return None;
    }
    let key = take(b, &mut at, key_len)?;
    let seq_bytes = take(b, &mut at, seq_len)?;
    if at != b.len() {
        return None;
    }
    Some((
        seq,
        KeyParams {
            idx,
            pairwise,
            peer: has_peer.then_some(b[peer..peer + 6].try_into().ok()?),
            cipher,
            key: b[key..key + key_len].to_vec(),
            seq: b[seq_bytes..seq_bytes + seq_len].to_vec(),
            default_mgmt,
        },
    ))
}

/// Encode [`EVENT_AP_MGMT_TX`]: `seq u64 | cookie u64 | frequency_mhz u32
/// | offchannel_ok u8 | no_cck u8 | reserved u8[2] | duration u32 |
/// frame_len u16 | frame`. The cookie is the nl80211 frame cookie the
/// shell minted for this TX (it is not part of [`MgmtTxRequest`]); the
/// module echoes it in the matching [`OP_AP_RESULT`] ack path. Frame cap
/// [`AP_MAX_MGMT_FRAME`].
pub fn encode_ap_mgmt_tx(seq: u64, cookie: u64, request: &MgmtTxRequest) -> Option<Vec<u8>> {
    if request.frame.len() > AP_MAX_MGMT_FRAME {
        return None;
    }
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&cookie.to_le_bytes());
    out.extend_from_slice(&request.frequency_mhz.to_le_bytes());
    out.push(bool8(request.offchannel_ok));
    out.push(bool8(request.no_cck));
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&request.duration.to_le_bytes());
    out.extend_from_slice(&(request.frame.len() as u16).to_le_bytes());
    out.extend_from_slice(&request.frame);
    Some(out)
}

/// Decode [`encode_ap_mgmt_tx`]: `(seq, cookie, request)`.
pub fn decode_ap_mgmt_tx(b: &[u8]) -> Option<(u64, u64, MgmtTxRequest)> {
    let mut at = 0usize;
    let seq = u64_at(b, take(b, &mut at, 8)?);
    let cookie = u64_at(b, take(b, &mut at, 8)?);
    let frequency_mhz = u32_at(b, take(b, &mut at, 4)?);
    let offchannel_ok = take_bool(b, &mut at)?;
    let no_cck = take_bool(b, &mut at)?;
    let _reserved = take(b, &mut at, 2)?;
    let duration = u32_at(b, take(b, &mut at, 4)?);
    let frame_len = u16_at(b, take(b, &mut at, 2)?) as usize;
    if frame_len > AP_MAX_MGMT_FRAME {
        return None;
    }
    let frame = take(b, &mut at, frame_len)?;
    if at != b.len() {
        return None;
    }
    Some((
        seq,
        cookie,
        MgmtTxRequest {
            frequency_mhz,
            offchannel_ok,
            duration,
            no_cck,
            frame: b[frame..frame + frame_len].to_vec(),
        },
    ))
}

/// Encode [`EVENT_AP_CONTROL_TX`]: `seq u64 | dest[6] | ethertype u16 (BE)
/// | no_encrypt u8 | wait_for_ack u8 | pdu_len u16 | reserved u16 | pdu`.
/// PDU cap [`AP_MAX_CONTROL_PDU`].
pub fn encode_ap_control_tx(seq: u64, request: &ControlPortTxRequest) -> Option<Vec<u8>> {
    if request.pdu().len() > AP_MAX_CONTROL_PDU {
        return None;
    }
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&request.dest);
    out.extend_from_slice(&request.ethertype.to_be_bytes());
    out.push(bool8(request.no_encrypt));
    out.push(bool8(request.wait_for_ack));
    out.extend_from_slice(&(request.pdu().len() as u16).to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(request.pdu());
    Some(out)
}

/// Decode [`encode_ap_control_tx`]: `(seq, request)`.
pub fn decode_ap_control_tx(b: &[u8]) -> Option<(u64, ControlPortTxRequest)> {
    let mut at = 0usize;
    let seq = u64_at(b, take(b, &mut at, 8)?);
    let dest = take(b, &mut at, 6)?;
    let ethertype = u16_at_be(b, take(b, &mut at, 2)?);
    let no_encrypt = take_bool(b, &mut at)?;
    let wait_for_ack = take_bool(b, &mut at)?;
    let pdu_len = u16_at(b, take(b, &mut at, 2)?) as usize;
    let _reserved = take(b, &mut at, 2)?;
    if pdu_len > AP_MAX_CONTROL_PDU {
        return None;
    }
    let pdu = take(b, &mut at, pdu_len)?;
    if at != b.len() {
        return None;
    }
    Some((
        seq,
        ControlPortTxRequest::new(
            b[dest..dest + 6].try_into().ok()?,
            ethertype,
            b[pdu..pdu + pdu_len].to_vec(),
            no_encrypt,
            wait_for_ack,
        ),
    ))
}

/// Encode [`OP_AP_RESULT`]: `seq u64 | op u8 | status i32 | ack u8 |
/// reserved u8[2]`. `op` must be an AP event id (`EVENT_AP_START` ..
/// `EVENT_AP_CONTROL_TX`); `ack` is 0 or 1.
pub fn encode_ap_result(seq: u64, op: u32, status: i32, ack: bool) -> Option<Vec<u8>> {
    if !(EVENT_AP_START..=EVENT_AP_CONTROL_TX).contains(&op) {
        return None;
    }
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&seq.to_le_bytes());
    out.push(op as u8);
    out.extend_from_slice(&status.to_le_bytes());
    out.push(bool8(ack));
    out.extend_from_slice(&[0, 0]);
    Some(out)
}

/// Decode [`encode_ap_result`]: `(seq, op, status, ack)`.
pub fn decode_ap_result(b: &[u8]) -> Option<(u64, u32, i32, bool)> {
    let mut at = 0usize;
    let seq = u64_at(b, take(b, &mut at, 8)?);
    let op = take_u8(b, &mut at)? as u32;
    let status = i32_at(b, take(b, &mut at, 4)?);
    let ack = take_bool(b, &mut at)?;
    let _reserved = take(b, &mut at, 2)?;
    if !(EVENT_AP_START..=EVENT_AP_CONTROL_TX).contains(&op) {
        return None;
    }
    if at != b.len() {
        return None;
    }
    Some((seq, op, status, ack))
}

/// One native AP receive event, as reported by [`OP_AP_EVENT`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApEvent {
    /// A management frame for a registered frame type.
    Management {
        /// Channel frequency the frame was received on.
        frequency_mhz: u32,
        /// Signal level, if the native path measured one.
        signal_dbm: Option<i8>,
        /// The full 802.11 management frame (24..=4096 bytes).
        frame: Vec<u8>,
    },
    /// A control-port PDU for the started AP's control port.
    Control {
        /// Peer MAC the PDU came from.
        peer: [u8; 6],
        /// EtherType, native-endian.
        ethertype: u16,
        /// True when the PDU arrived unencrypted.
        unencrypted: bool,
        /// The PDU (≤ 2304 bytes).
        pdu: Vec<u8>,
    },
    /// `cfg80211_cqm_pktloss_notify`: a station did not acknowledge the last
    /// `packets` frames.
    PacketLoss {
        /// The station.
        peer: [u8; 6],
        /// How many frames in a row were lost.
        packets: u32,
    },
}

/// Encode [`OP_AP_EVENT`]: `kind u8 | reserved u8[3]` then, for kind 0
/// (management), `frequency u32 | signal_present u8 | signal i8 | reserved
/// u8[2] | frame_len u16 | frame`; for kind 1 (control), `peer[6] |
/// ethertype u16 (BE) | unencrypted u8 | reserved u8 | pdu_len u16 | pdu`;
/// for kind 2 (packet loss), `peer[6] | reserved u8[2] | packets u32`.
pub fn encode_ap_event(event: &ApEvent) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    match event {
        ApEvent::Management {
            frequency_mhz,
            signal_dbm,
            frame,
        } => {
            if frame.len() > AP_MAX_MGMT_FRAME {
                return None;
            }
            out.push(0);
            out.extend_from_slice(&[0, 0, 0]);
            out.extend_from_slice(&frequency_mhz.to_le_bytes());
            out.push(bool8(signal_dbm.is_some()));
            out.push(signal_dbm.unwrap_or(0) as u8);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&(frame.len() as u16).to_le_bytes());
            out.extend_from_slice(frame);
        }
        ApEvent::Control {
            peer,
            ethertype,
            unencrypted,
            pdu,
        } => {
            if pdu.len() > AP_MAX_CONTROL_PDU {
                return None;
            }
            out.push(1);
            out.extend_from_slice(&[0, 0, 0]);
            out.extend_from_slice(peer);
            out.extend_from_slice(&ethertype.to_be_bytes());
            out.push(bool8(*unencrypted));
            out.push(0);
            out.extend_from_slice(&(pdu.len() as u16).to_le_bytes());
            out.extend_from_slice(pdu);
        }
        ApEvent::PacketLoss { peer, packets } => {
            out.push(2);
            out.extend_from_slice(&[0, 0, 0]);
            out.extend_from_slice(peer);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&packets.to_le_bytes());
        }
    }
    Some(out)
}

/// Decode [`encode_ap_event`].
pub fn decode_ap_event(b: &[u8]) -> Option<ApEvent> {
    let mut at = 0usize;
    let kind = take_u8(b, &mut at)?;
    let _reserved = take(b, &mut at, 3)?;
    match kind {
        0 => {
            let frequency_mhz = u32_at(b, take(b, &mut at, 4)?);
            let signal_present = take_bool(b, &mut at)?;
            let signal = take_u8(b, &mut at)? as i8;
            let _reserved2 = take(b, &mut at, 2)?;
            let frame_len = u16_at(b, take(b, &mut at, 2)?) as usize;
            if frame_len > AP_MAX_MGMT_FRAME {
                return None;
            }
            let frame = take(b, &mut at, frame_len)?;
            if at != b.len() {
                return None;
            }
            Some(ApEvent::Management {
                frequency_mhz,
                signal_dbm: signal_present.then_some(signal),
                frame: b[frame..frame + frame_len].to_vec(),
            })
        }
        1 => {
            let peer = take(b, &mut at, 6)?;
            let ethertype = u16_at_be(b, take(b, &mut at, 2)?);
            let unencrypted = take_bool(b, &mut at)?;
            let _reserved2 = take_u8(b, &mut at)?;
            let pdu_len = u16_at(b, take(b, &mut at, 2)?) as usize;
            if pdu_len > AP_MAX_CONTROL_PDU {
                return None;
            }
            let pdu = take(b, &mut at, pdu_len)?;
            if at != b.len() {
                return None;
            }
            Some(ApEvent::Control {
                peer: b[peer..peer + 6].try_into().ok()?,
                ethertype,
                unencrypted,
                pdu: b[pdu..pdu + pdu_len].to_vec(),
            })
        }
        2 => {
            let peer = take(b, &mut at, 6)?;
            let _reserved2 = take(b, &mut at, 2)?;
            let packets = u32_at(b, take(b, &mut at, 4)?);
            if at != b.len() {
                return None;
            }
            Some(ApEvent::PacketLoss {
                peer: b[peer..peer + 6].try_into().ok()?,
                packets,
            })
        }
        _ => None,
    }
}

/// Encode [`EVENT_AP_DEL_STA`]: `seq u64 | present u8 | reserved u8 |
/// reason u16 | reserved u16 | peer[6]`.
pub fn encode_ap_del_station(seq: u64, peer: Option<[u8; 6]>, reason: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&seq.to_le_bytes());
    out.push(bool8(peer.is_some()));
    out.push(0);
    out.extend_from_slice(&reason.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&peer.unwrap_or([0; 6]));
    out
}

/// Decode [`encode_ap_del_station`]: `(seq, peer, reason)`.
pub fn decode_ap_del_station(b: &[u8]) -> Option<(u64, Option<[u8; 6]>, u16)> {
    let mut at = 0usize;
    let seq = u64_at(b, take(b, &mut at, 8)?);
    let present = take_bool(b, &mut at)?;
    let _reserved = take_u8(b, &mut at)?;
    let reason = u16_at(b, take(b, &mut at, 2)?);
    let _reserved2 = take(b, &mut at, 2)?;
    let peer = take(b, &mut at, 6)?;
    if at != b.len() {
        return None;
    }
    Some((
        seq,
        present.then_some(b[peer..peer + 6].try_into().ok()?),
        reason,
    ))
}

/// Encode [`EVENT_AP_DEL_KEY`]: `seq u64 | idx u8 | pairwise u8 |
/// has_peer u8 | reserved u8 | peer[6]`.
pub fn encode_ap_del_key(seq: u64, index: u8, pairwise: bool, peer: Option<[u8; 6]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&seq.to_le_bytes());
    out.push(index);
    out.push(bool8(pairwise));
    out.push(bool8(peer.is_some()));
    out.push(0);
    out.extend_from_slice(&peer.unwrap_or([0; 6]));
    out
}

/// Decode [`encode_ap_del_key`]: `(seq, index, pairwise, peer)`.
pub fn decode_ap_del_key(b: &[u8]) -> Option<(u64, u8, bool, Option<[u8; 6]>)> {
    let mut at = 0usize;
    let seq = u64_at(b, take(b, &mut at, 8)?);
    let index = take_u8(b, &mut at)?;
    let pairwise = take_bool(b, &mut at)?;
    let has_peer = take_bool(b, &mut at)?;
    let _reserved = take_u8(b, &mut at)?;
    let peer = take(b, &mut at, 6)?;
    if at != b.len() {
        return None;
    }
    Some((
        seq,
        index,
        pairwise,
        has_peer.then_some(b[peer..peer + 6].try_into().ok()?),
    ))
}

/// Encode [`EVENT_AP_DEFAULT_KEY`]: `seq u64 | idx u8 | unicast u8 |
/// multicast u8 | management u8 | beacon u8 | reserved u8[3]`.
pub fn encode_ap_default_key(
    seq: u64,
    index: u8,
    unicast: bool,
    multicast: bool,
    management: bool,
    beacon: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&seq.to_le_bytes());
    out.push(index);
    out.push(bool8(unicast));
    out.push(bool8(multicast));
    out.push(bool8(management));
    out.push(bool8(beacon));
    out.extend_from_slice(&[0, 0, 0]);
    out
}

/// Decode [`encode_ap_default_key`]: `(seq, index, unicast, multicast,
/// management, beacon)`.
pub fn decode_ap_default_key(b: &[u8]) -> Option<(u64, u8, bool, bool, bool, bool)> {
    let mut at = 0usize;
    let seq = u64_at(b, take(b, &mut at, 8)?);
    let index = take_u8(b, &mut at)?;
    let unicast = take_bool(b, &mut at)?;
    let multicast = take_bool(b, &mut at)?;
    let management = take_bool(b, &mut at)?;
    let beacon = take_bool(b, &mut at)?;
    let _reserved = take(b, &mut at, 3)?;
    if at != b.len() {
        return None;
    }
    Some((seq, index, unicast, multicast, management, beacon))
}

/// Encode [`EVENT_AP_REGISTER_FRAME`]: `seq u64 | frame_type u16 |
/// prefix_len u16 | prefix`. Prefix cap [`AP_MAX_FRAME_PREFIX`].
pub fn encode_ap_register_frame(seq: u64, frame_type: u16, prefix: &[u8]) -> Option<Vec<u8>> {
    if prefix.len() > AP_MAX_FRAME_PREFIX {
        return None;
    }
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&frame_type.to_le_bytes());
    out.extend_from_slice(&(prefix.len() as u16).to_le_bytes());
    out.extend_from_slice(prefix);
    Some(out)
}

/// Decode [`encode_ap_register_frame`]: `(seq, frame_type, prefix)`.
pub fn decode_ap_register_frame(b: &[u8]) -> Option<(u64, u16, Vec<u8>)> {
    let mut at = 0usize;
    let seq = u64_at(b, take(b, &mut at, 8)?);
    let frame_type = u16_at(b, take(b, &mut at, 2)?);
    let prefix_len = u16_at(b, take(b, &mut at, 2)?) as usize;
    if prefix_len > AP_MAX_FRAME_PREFIX {
        return None;
    }
    let prefix = take(b, &mut at, prefix_len)?;
    if at != b.len() {
        return None;
    }
    Some((seq, frame_type, b[prefix..prefix + prefix_len].to_vec()))
}
