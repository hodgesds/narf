// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Station statistics for nl80211 GET_STATION and GET_SURVEY (B14).
//!
//! Linux splits the station record between mac80211 and the op-mode:
//! mac80211 `sta_set_sinfo` (sta_info.c) counts bytes/packets, the last
//! signal and chain signals, the last unicast data RX rate, TX status
//! retries/failures, connected/inactive time and estimates the expected
//! throughput; the op-mode's `sta_statistics` adds the firmware's average
//! energy, the TLC TX rate and the beacon statistics (mvm/mac80211.c
//! `iwl_mvm_mac_sta_statistics`, mld/stats.c
//! `iwl_mld_mac80211_sta_statistics`). The survey is mvm's radio-wide
//! record (`iwl_mvm_mac_get_survey`, index 0); mld only reports the ACS
//! channel survey of an AP scan.
//!
//! The firmware facts arrive on the receive path (TX_CMD responses,
//! compressed BA, TLC_MNG_UPDATE_NOTIF, the statistics notifications); the
//! owners publish a [`Snapshot`] that the synchronous nl80211 handlers read.
use narf_wireless::{RateInfo, StationInfo, SurveyInfo};

use super::ps::OpMode;

/// fw/file.h `IWL_UCODE_TLV_CAPA_RADIO_BEACON_STATS`.
pub(super) const CAPA_RADIO_BEACON_STATS: usize = 22;
/// fw/api/commands.h STATISTICS_OPER_PART1_NOTIF (STATISTICS_GROUP 0x10).
pub(super) const STATISTICS_OPER_PART1_NOTIF: (u8, u8) = (0x10, 1);
/// fw/api/stats.h `IWL_STATISTICS_REPLY_FLG_CLEAR`.
const REPLY_FLG_CLEAR: u32 = 1;

fn word(payload: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        payload.get(at..at + 4)?.try_into().ok()?,
    ))
}
fn dword(payload: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        payload.get(at..at + 8)?.try_into().ok()?,
    ))
}

/// `iwl_v3_rate_from_v2_v3`: the v2 NSS bit 4 moves to v3's bit 5. Only
/// the v2/v3 formats NARF admits (`sc_he::{rates_version,
/// mvm_rates_version}`) decode.
pub(super) fn rate_v3(raw: u32, version: Option<u8>) -> Option<u32> {
    match version? {
        3 => Some(raw),
        2 => Some((raw & !0x10) | ((raw & 0x10) << 1)),
        _ => None,
    }
}

/// mvm/mac80211.c `iwl_mvm_set_sta_rate` (= mld/stats.c
/// `iwl_mld_sta_stats_fill_txrate`) for a v3 `rate_n_flags`, with
/// cfg80211's calculated bitrate. EHT and 320 MHz rates, which
/// `narf_wireless::RateInfo` cannot carry, and unknown legacy indices give
/// `None`.
pub(super) fn rate_info(rate: u32) -> Option<RateInfo> {
    const LEGACY: [u32; 12] = [10, 20, 55, 110, 60, 90, 120, 180, 240, 360, 480, 540];
    let format = (rate >> 8) & 7;
    let width_mhz = match (rate >> 11) & 7 {
        0 => 20,
        1 => 40,
        2 => 80,
        3 => 160,
        _ => return None,
    };
    if format <= 1 {
        // RATE_LEGACY_RATE_MSK; OFDM indices follow IWL_FIRST_OFDM_RATE.
        let index = (rate & 7) as usize + if format == 1 { 4 } else { 0 };
        if format == 0 && index > 3 {
            return None;
        }
        return Some(RateInfo {
            bitrate_100kbps: LEGACY[index],
            width_mhz,
            ..RateInfo::default()
        });
    }
    let nss = (((rate >> 5) & 1) + 1) as u8;
    let short_gi = rate & (1 << 20) != 0;
    let mut info = RateInfo {
        width_mhz,
        short_gi,
        ..RateInfo::default()
    };
    match format {
        2 => {
            // RATE_HT_MCS_INDEX: NSS (bit 5) >> 2 | the 3-bit code.
            let mcs = (((rate & 0x20) >> 2) | (rate & 7)) as u8;
            info.ht_mcs = Some(mcs);
            info.bitrate_100kbps = narf_wireless::rate::ht_bitrate_100kbps(
                mcs & 7,
                (mcs >> 3) + 1,
                width_mhz,
                short_gi,
            )?;
        }
        3 => {
            let mcs = (rate & 0x1f) as u8;
            info.vht_mcs = Some((mcs, nss));
            info.bitrate_100kbps =
                narf_wireless::rate::vht_bitrate_100kbps(mcs, nss, width_mhz, short_gi)?;
        }
        4 => {
            let mcs = (rate & 0x1f) as u8;
            let gi_ltf = (rate >> 20) & 7;
            // NL80211_RATE_INFO_HE_GI_0_8 / _1_6 / _3_2.
            let gi = match (rate >> 23) & 3 {
                // RATE_MCS_HE_TYPE_SU / EXT_SU
                0 | 1 => match gi_ltf {
                    2 => 1,
                    3 => 2,
                    _ => 0,
                },
                // RATE_MCS_HE_TYPE_MU
                2 => match gi_ltf {
                    0 | 1 => 0,
                    2 => 1,
                    _ => 2,
                },
                // RATE_MCS_HE_TYPE_TRIG
                _ => {
                    if gi_ltf <= 1 {
                        1
                    } else {
                        2
                    }
                }
            };
            info.he_mcs = Some((mcs, nss, gi));
            info.he_dcm = rate & (1 << 18) != 0;
            // RATE_MCS_HE_106T_MSK -> RATE_INFO_BW_HE_RU, RU_ALLOC_106.
            if rate & (1 << 26) != 0 {
                info.he_ru_alloc = Some(2);
            }
            info.bitrate_100kbps =
                narf_wireless::rate::he_bitrate_100kbps(mcs, nss, gi, width_mhz, info.he_ru_alloc)?;
        }
        _ => return None,
    }
    Some(info)
}

/// mvm/rxmq.c `iwl_mvm_get_signal_strength` (mld/rx.c
/// `iwl_mld_fill_signal`): the frame signal and the chain signals the
/// rate's antenna bits name (`rx_status->chains`).
pub(super) fn rx_signal(energy: [u8; 2], rate_n_flags: u32) -> (i8, [Option<i8>; 2]) {
    let level = |e: u8| {
        if e == 0 {
            i8::MIN
        } else {
            -(i16::from(e.min(128))) as i8
        }
    };
    let (a, b) = (level(energy[0]), level(energy[1]));
    let chains = (rate_n_flags >> 14) & 3;
    (
        a.max(b),
        [
            (chains & 1 != 0).then_some(a),
            (chains & 2 != 0).then_some(b),
        ],
    )
}

/// Radio-wide firmware facts (`runtime::Hardware`): mac80211's TX status
/// counters over every TX_CMD response (`status_stats.retry_count`,
/// `retry_failed`, `last_ack`) and mvm's `radio_stats` /
/// `accu_radio_stats` (microseconds).
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::iwlwifi) struct Radio {
    tx_retries: u32,
    tx_failed: u32,
    last_ack_ms: u64,
    current: Times,
    accu: Times,
    /// The legacy statistics notification also reports the RF and scan
    /// on-times (`cmd_ver == IWL_FW_CMD_VER_UNKNOWN` in get_survey).
    legacy: bool,
    seen: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct Times {
    rx: u64,
    tx: u64,
    on_rf: u64,
    on_scan: u64,
}

impl Radio {
    /// mvm/tx.c `iwl_mvm_rx_tx_cmd_single` -> mac80211
    /// `ieee80211_tx_status_ext`: `status.rates[0].count = failure_frame +
    /// 1`, so the retry count is `failure_frame`; a frame without
    /// TX_STATUS_SUCCESS/DIRECT_DONE is a failure.
    pub(super) fn tx_response(&mut self, failure_frame: u8, acked: bool, now_ms: u64) {
        self.tx_retries = self.tx_retries.wrapping_add(u32::from(failure_frame));
        if acked {
            self.last_ack_ms = now_ms;
        } else {
            self.tx_failed = self.tx_failed.wrapping_add(1);
        }
    }
    /// `iwl_mvm_rx_ba_notif` / `iwl_mld_handle_compressed_ba_notif`: every
    /// reclaimed frame is reported acknowledged without retries.
    pub(super) fn block_ack(&mut self, now_ms: u64) {
        self.last_ack_ms = now_ms;
    }
    /// `iwl_mvm_accu_radio_stats`, run when mvm requests a clear.
    pub(super) fn accumulate(&mut self) {
        self.accu.rx += self.current.rx;
        self.accu.tx += self.current.tx;
        self.accu.on_rf += self.current.on_rf;
        self.accu.on_scan += self.current.on_scan;
    }
    /// mvm/rx.c `iwl_mvm_handle_rx_system_oper_part1_stats` (v4 only):
    /// the radio times are the sum over the four per-link entries.
    pub(super) fn part1(&mut self, payload: &[u8], version: Option<u8>) {
        if version != Some(4) || payload.len() != 4 + 4 * 32 + 12 {
            return;
        }
        let (mut rx, mut tx) = (0u64, 0u64);
        for link in 0..4 {
            let at = 4 + link * 32;
            rx = rx.wrapping_add(dword(payload, at).unwrap_or(0));
            tx = tx.wrapping_add(dword(payload, at + 8).unwrap_or(0));
        }
        self.current.rx = rx;
        self.current.tx = tx;
        self.seen = true;
    }
    fn legacy_times(&mut self, rx: u64, tx: u64, on_rf: u64, on_scan: u64) {
        self.current = Times {
            rx,
            tx,
            on_rf,
            on_scan,
        };
        self.legacy = true;
        self.seen = true;
    }
    pub(super) fn tx_counts(&self) -> (u32, u32) {
        (self.tx_retries, self.tx_failed)
    }
    /// `iwl_mvm_mac_get_survey` index 0: the radio-wide record without a
    /// channel. Without `RADIO_BEACON_STATS` (or before any statistics)
    /// there is none (-ENOENT).
    pub(super) fn survey(&self, radio_beacon_stats: bool) -> Option<SurveyInfo> {
        if !radio_beacon_stats || !self.seen {
            return None;
        }
        let ms = |accu: u64, current: u64| Some(accu.wrapping_add(current) / 1000);
        let mut survey = SurveyInfo {
            frequency_mhz: 0,
            time_rx_ms: ms(self.accu.rx, self.current.rx),
            time_tx_ms: ms(self.accu.tx, self.current.tx),
            ..SurveyInfo::default()
        };
        if self.legacy {
            survey.time_ms = ms(self.accu.on_rf, self.current.on_rf);
            survey.time_scan_ms = ms(self.accu.on_scan, self.current.on_scan);
        }
        Some(survey)
    }
}

/// One association's station record (mac80211 `sta_info` counters plus
/// the op-mode's `mvm_sta`/`mld_link_sta` facts). Owned boxed by the
/// Gen2 data owner and the Gen3 [`Connection`](super::connection).
#[derive(Clone, Debug)]
pub(in crate::iwlwifi) struct Counters {
    op: OpMode,
    rates_version: Option<u8>,
    two_ghz: bool,
    connected_ms: u64,
    last_rx_ms: u64,
    rx_packets: u32,
    rx_bytes: u64,
    tx_packets: u32,
    tx_bytes: u64,
    signal: Option<i8>,
    chains: [Option<i8>; 2],
    rx_rate: Option<u32>,
    tx_rate: Option<u32>,
    /// `mvm_sta->deflink.avg_energy` / `mld_link_sta->signal_avg` source.
    avg_energy: u8,
    /// mvm `beacon_stats.{num_beacons, accu_num_beacons}`; `None` until a
    /// statistics notification arrives.
    beacons: Option<(u32, u64)>,
    /// mvm `beacon_stats.avg_signal` / mld `link->avg_signal`.
    beacon_signal: i8,
    /// mvm `statistics_clear`: the last explicit request cleared.
    statistics_clear: bool,
    /// The radio's TX status counters when this station was added.
    tx_base: (u32, u32),
}

impl Counters {
    pub(super) fn new(
        op: OpMode,
        rates_version: Option<u8>,
        two_ghz: bool,
        radio: &Radio,
        now_ms: u64,
    ) -> Self {
        Self {
            op,
            rates_version,
            two_ghz,
            connected_ms: now_ms,
            last_rx_ms: now_ms,
            rx_packets: 0,
            rx_bytes: 0,
            tx_packets: 0,
            tx_bytes: 0,
            signal: None,
            chains: [None; 2],
            rx_rate: None,
            tx_rate: None,
            avg_energy: 0,
            beacons: None,
            beacon_signal: 0,
            statistics_clear: false,
            tx_base: radio.tx_counts(),
        }
    }

    /// mac80211 `ieee80211_rx_h_sta_process` + `ieee80211_rx_h_defragment`
    /// for one MPDU whose transmitter is the AP: bytes, packets, last
    /// signal and chains; `last_rx` unless group addressed; the last rate
    /// for unicast data with payload (`ieee80211_is_data_present`).
    pub(super) fn rx(&mut self, frame: &[u8], energy: [u8; 2], rate_n_flags: u32, now_ms: u64) {
        if frame.len() < 24 {
            return;
        }
        self.rx_bytes = self.rx_bytes.wrapping_add(frame.len() as u64);
        self.rx_packets = self.rx_packets.wrapping_add(1);
        let (signal, chains) = rx_signal(energy, rate_n_flags);
        self.signal = Some(signal);
        if chains.iter().any(Option::is_some) {
            self.chains = chains;
        }
        if frame[4] & 1 == 0 {
            self.last_rx_ms = now_ms;
            if frame[0] & 0x4c == 0x08 {
                if let Some(rate) = rate_v3(rate_n_flags, self.rates_version) {
                    self.rx_rate = Some(rate);
                }
            }
        }
    }

    /// mac80211 tx.c `ieee80211_tx_h_stats`: one 802.11 frame queued.
    pub(super) fn tx(&mut self, len: usize) {
        self.tx_bytes = self.tx_bytes.wrapping_add(len as u64);
        self.tx_packets = self.tx_packets.wrapping_add(1);
    }

    /// TLC_MNG_UPDATE_NOTIF (DATA_PATH_GROUP 0xf7) for the AP (station 0):
    /// mvm rs-fw.c `iwl_mvm_tlc_update_notif` / mld tlc.c keep
    /// `last_rate_n_flags` when IWL_TLC_NOTIF_FLAG_RATE is set.
    pub(super) fn tlc(&mut self, payload: &[u8]) {
        if payload.len() != 20 || payload[0] != 0 || payload[1..4] != [0; 3] {
            return;
        }
        let Some(flags) = word(payload, 4) else {
            return;
        };
        if flags & 1 != 0 {
            if let Some(rate) = word(payload, 8).and_then(|r| rate_v3(r, self.rates_version)) {
                self.tx_rate = Some(rate);
            }
        }
    }

    /// `iwl_mvm_request_statistics(mvm, true)` was sent (association).
    pub(super) fn statistics_cleared(&mut self) {
        self.statistics_clear = true;
    }

    /// STATISTICS_NOTIFICATION TLV v15 (`iwl_statistics_operational_ntfy`,
    /// 480 octets, mvm/rx.c `iwl_mvm_handle_rx_statistics_tlv`): MAC 0's
    /// beacon counter/energy (`iwl_mvm_stat_iterator_all_macs`), station
    /// 0's average energy (`iwl_mvm_stats_energy_iter`) and the radio
    /// times.
    pub(super) fn legacy_statistics(&mut self, radio: &mut Radio, payload: &[u8], version: u8) {
        const LEN: usize = 480;
        if version != 15
            || payload.len() != LEN
            || payload[0] & 0x7f != 0
            || payload[1] != version
            || usize::from(u16::from_le_bytes([payload[2], payload[3]])) != LEN
        {
            return;
        }
        let field = |at| word(payload, at).unwrap_or(0);
        let flags = field(4);
        // per_mac[0] at 8: {bf energy, air time, beacon counter, energy, ..}
        self.mvm_beacons(field(16), field(20), flags & REPLY_FLG_CLEAR != 0);
        // per_sta[0] at 8 + 4 * 28 + 3 * 88.
        self.station_energy(field(384));
        let time = |at| dword(payload, at).unwrap_or(0);
        radio.legacy_times(time(448), time(456), time(464), time(472));
    }

    /// STATISTICS_OPER_NOTIF for firmware link 0 and station 0: mvm (v3
    /// only) `iwl_mvm_stat_iterator_all_links` + energy iterator; mld
    /// (v3/v4) `iwl_mld_process_per_link_stats` and
    /// `iwl_mld_process_per_sta_stats`.
    pub(super) fn oper_statistics(&mut self, payload: &[u8]) {
        let per_sta = match (self.op, payload.len()) {
            (_, 444) => 4 + 4 * 28 + 3 * 88,
            (OpMode::Mld, 492) => 4 + 4 * 28 + 3 * 104,
            _ => return,
        };
        let field = |at| word(payload, at).unwrap_or(0);
        // per_link[0] at 4.
        let (counter, energy) = (field(12), field(16));
        match self.op {
            // statistics_clear stays set after the association's clear
            // request, so every later notification accumulates.
            OpMode::Mvm => self.mvm_beacons(counter, energy, self.statistics_clear),
            OpMode::Mld => {
                self.beacon_signal = (-(energy.min(128) as i32)).clamp(-128, 0) as i8;
            }
        }
        self.station_energy(field(per_sta));
    }

    fn mvm_beacons(&mut self, counter: u32, energy: u32, clear: bool) {
        let accu = self.beacons.map_or(0, |(_, accu)| accu);
        let accu = if clear {
            accu.wrapping_add(u64::from(counter))
        } else {
            accu
        };
        self.beacons = Some((counter, accu));
        // beacon_stats.avg_signal is a u8 holding -energy.
        self.beacon_signal = (energy as u8).wrapping_neg() as i8;
    }

    fn station_energy(&mut self, energy: u32) {
        let energy = energy as u8;
        if energy != 0 {
            self.avg_energy = energy;
        }
    }

    /// The `sta_set_sinfo` view. `driver_fields` is false while mld runs
    /// EMLSR (its `sta_statistics` returns early); `mlo` is a station with
    /// valid links (no top-level TX/RX bitrate fallback or estimate).
    pub(super) fn snapshot(
        &self,
        radio: &Radio,
        bssid: [u8; 6],
        driver_fields: bool,
        mlo: bool,
    ) -> Snapshot {
        let (retries, failed) = radio.tx_counts();
        let mut info = StationInfo {
            signal_dbm: self.signal,
            rx_packets: Some(self.rx_packets),
            tx_packets: Some(self.tx_packets),
            tx_retries: Some(retries.wrapping_sub(self.tx_base.0)),
            tx_failed: Some(failed.wrapping_sub(self.tx_base.1)),
            rx_bytes: Some(self.rx_bytes),
            tx_bytes: Some(self.tx_bytes),
            // CONNECTION_MONITOR: mac80211 never counts a beacon loss for
            // these op-modes, but always reports the counter.
            beacon_loss_count: Some(0),
            ..StationInfo::default()
        };
        info.chain_signal_dbm[..2].copy_from_slice(&self.chains);
        if driver_fields {
            if self.avg_energy != 0 {
                info.signal_avg_dbm = Some((self.avg_energy as i8).wrapping_neg());
            }
            info.tx_bitrate = self.tx_rate.and_then(rate_info);
            if self.beacon_signal != 0 {
                info.beacon_signal_avg_dbm = Some(self.beacon_signal);
            }
            // mvm: num_beacons + accu_num_beacons; mld leaves BEACON_RX
            // unset ("TODO") on a beacon-filtering vif.
            if self.op == OpMode::Mvm {
                info.beacon_rx = self
                    .beacons
                    .map(|(current, accu)| accu.wrapping_add(u64::from(current)));
            }
        }
        if !mlo {
            info.rx_bitrate = self.rx_rate.and_then(rate_info);
            info.expected_throughput_kbps = info
                .tx_bitrate
                .as_ref()
                .and_then(|rate| narf_wireless::rate::expected_throughput_kbps(rate, self.two_ghz));
        }
        Snapshot {
            bssid,
            info,
            connected_ms: self.connected_ms,
            last_active_ms: self.last_rx_ms.max(radio.last_ack_ms),
        }
    }
}

/// A published station record; [`Snapshot::at`] adds the times
/// `sta_set_sinfo` derives at query time.
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::iwlwifi) struct Snapshot {
    pub bssid: [u8; 6],
    info: StationInfo,
    connected_ms: u64,
    last_active_ms: u64,
}

impl Snapshot {
    /// `connected_time` (seconds since the station was added) and
    /// `inactive_time` (`ieee80211_sta_last_active`: the later of the last
    /// RX and the last acknowledged TX).
    pub(super) fn at(&self, now_ms: u64) -> StationInfo {
        let mut info = self.info;
        info.connected_time_s = Some((now_ms.saturating_sub(self.connected_ms) / 1000) as u32);
        info.inactive_time_ms = Some(
            now_ms
                .saturating_sub(self.last_active_ms)
                .min(u64::from(u32::MAX)) as u32,
        );
        info
    }

    /// The association's age at `now_ms` (the module build carries it, not
    /// whole seconds, so the host can advance it exactly).
    pub(super) fn connected_age_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.connected_ms)
    }
}

/// A device's synchronous view for the nl80211 handlers: the AP
/// station's last published record and the radio-wide survey record. The
/// worker publishes after each receive batch; GET_STATION/GET_SURVEY read
/// without waiting for the firmware.
#[cfg(feature = "builtin")]
pub(in crate::iwlwifi) struct Published {
    station: narf_lib::sync::IrqSafeSpinLock<Option<Snapshot>>,
    survey: narf_lib::sync::IrqSafeSpinLock<Option<SurveyInfo>>,
}

#[cfg(feature = "builtin")]
impl Published {
    pub(super) fn new() -> Self {
        Self {
            station: narf_lib::sync::IrqSafeSpinLock::new(None),
            survey: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }
    pub(super) fn publish(&self, station: Option<Snapshot>, survey: Option<SurveyInfo>) {
        if station.is_some() {
            *self.station.lock() = station;
        }
        if survey.is_some() {
            *self.survey.lock() = survey;
        }
    }
    /// The AP station's record while `bssid` is the current association.
    pub(super) fn station(&self, bssid: Option<[u8; 6]>, now_ms: u64) -> Option<StationInfo> {
        let bssid = bssid?;
        self.station
            .lock()
            .as_ref()
            .filter(|snapshot| snapshot.bssid == bssid)
            .map(|snapshot| snapshot.at(now_ms))
    }
    pub(super) fn survey(&self) -> alloc::vec::Vec<SurveyInfo> {
        self.survey.lock().iter().copied().collect()
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "station_stats_tests.rs"]
mod tests;
