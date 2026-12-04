// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! The station extensions of the `WIFI` v2 host, module build.
//!
//! Built in, the Gen3 `Device` and the Gen2 `mvm_device::Device` raise
//! these nl80211 events from their service step and answer these nl80211
//! requests directly. A module reaches nl80211 only through the family host,
//! so both radios here register `module_wire::FLAG_EXTENDED` with [`EXT`]
//! and carry, through the shared `narf_wireless::module_wire` records:
//!
//! - **CQM** — `ieee80211_set_cqm_rssi_config` arrives as
//!   `SET_CQM_RSSI` and becomes the station's beacon-filter threshold
//!   ([`Settings::cqm`], `set_station_power`/`station_set_power` as built
//!   in); crossings (mvm/rx.c `iwl_mvm_update_link_sig`, mld/stats.c
//!   `iwl_mld_update_link_sig`) and the Gen3 missed-beacon notification
//!   (`iwl_mld_handle_missed_beacon_notif`) go out as `CQM`;
//! - **channel switch** — the station's CSA owner (`connection_csa.rs`,
//!   `mvm_csa.rs`) reports `cfg80211_ch_switch_started_notify` /
//!   `cfg80211_ch_switch_notify` as `CHANNEL_SWITCH`;
//! - **Michael MIC failure** — wpa.c `ieee80211_rx_h_michael_mic_verify`
//!   (`cfg80211_michael_mic_failure`) as `MICHAEL_MIC_FAILURE`, which is
//!   what lets both radios list WEP-40/104 and TKIP as built in (§3.89);
//! - **station statistics and survey** — the built-in `Published` view
//!   (station_stats.rs) becomes `STATION_INFO` (at most every
//!   [`STATS_PERIOD_MS`], the host advancing the connected and inactive
//!   times to the query) and `SURVEY`;
//! - **hardware RF-kill** — the RF-kill switch / CT-kill change
//!   (`radio_kill_changed`, the built-in `platform_step`) goes out as
//!   `RFKILL` for `wiphy_rfkill_set_hw_state`, also while the radio is
//!   down;
//! - **user TX power** — `ieee80211_set_tx_power` arrives as `SET_TX_POWER`
//!   ([`Settings::user_tx_limit`], applied as built in); the link power
//!   (`ieee80211_get_tx_power`) goes out as `TX_POWER` when it changes.
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};

use narf_wireless::module_wire as wire;

use super::super::connection::channel_switch::SwitchEvent;
use super::super::frame_api::legacy::MichaelFailure;
use super::super::station_stats::Snapshot;
use super::kernel::narf_lib::sync::IrqSafeSpinLock;

/// The extension bits both radios register.
pub(super) const EXT: u32 = wire::ext::CQM_RSSI | wire::ext::STATION_STATS | wire::ext::TX_POWER;

/// The station record's publication period. The host advances the
/// connected and inactive times between reports; the counters are at most
/// this old.
pub(super) const STATS_PERIOD_MS: u64 = 250;

const EINVAL: i32 = -22;

/// One report for the host: opcode and record.
pub(super) type Report = (u32, Vec<u8>);

/// The host's requests, kept for the service step.
pub(super) struct Settings {
    /// `bss_conf.cqm_rssi_thold` / `cqm_rssi_hyst`.
    cqm: IrqSafeSpinLock<Option<(i32, u32)>>,
    /// `user_power_level` in dBm (`i32::MIN`: automatic).
    user_tx_power: AtomicI32,
    /// When the last station record went out (ms; 0 never).
    stats_ms: AtomicU64,
    /// The last link power reported (`i32::MIN`: none).
    reported_power: AtomicI32,
}

impl Settings {
    pub(super) fn new() -> Self {
        Self {
            cqm: IrqSafeSpinLock::new(None),
            user_tx_power: AtomicI32::new(i32::MIN),
            stats_ms: AtomicU64::new(0),
            reported_power: AtomicI32::new(i32::MIN),
        }
    }

    pub(super) fn cqm(&self) -> Option<(i32, u32)> {
        *self.cqm.lock()
    }

    /// The user TX power limit, clamped to the i8 dBm range the radio takes
    /// (the built-in `user_tx_limit`).
    pub(super) fn user_tx_limit(&self) -> Option<i8> {
        match self.user_tx_power.load(Ordering::Acquire) {
            i32::MIN => None,
            dbm => Some(dbm.clamp(0, 127) as i8),
        }
    }

    /// `SET_CQM_RSSI` / `SET_TX_POWER`: `Some(errno)` when `event` is one of
    /// them (0 accepted; the service step applies it).
    pub(super) fn event(&self, event: u32, bytes: &[u8]) -> Option<i32> {
        match event {
            wire::EVENT_SET_CQM_RSSI => Some(match wire::decode_set_cqm_rssi(bytes) {
                Ok(config) => {
                    *self.cqm.lock() = config;
                    0
                }
                Err(_) => EINVAL,
            }),
            wire::EVENT_SET_TX_POWER => Some(match wire::decode_power(bytes, true) {
                Ok(limit) => {
                    self.user_tx_power
                        .store(limit.unwrap_or(i32::MIN), Ordering::Release);
                    0
                }
                Err(_) => EINVAL,
            }),
            _ => None,
        }
    }

    /// Whether a station record is due at `now_ms`.
    pub(super) fn stats_due(&self, now_ms: u64) -> bool {
        let last = self.stats_ms.load(Ordering::Acquire);
        if last != 0 && now_ms.saturating_sub(last) < STATS_PERIOD_MS {
            return false;
        }
        self.stats_ms.store(now_ms.max(1), Ordering::Release);
        true
    }

    /// `TX_POWER` when the link power changed since the last report.
    pub(super) fn power_report(&self, dbm: Option<i32>) -> Option<Report> {
        let value = dbm.unwrap_or(i32::MIN);
        (self.reported_power.swap(value, Ordering::AcqRel) != value)
            .then(|| (wire::OP_TX_POWER, wire::encode_power(dbm).to_vec()))
    }

    /// The association ended: the host forgot the record and the power, so
    /// the next association reports both afresh.
    pub(super) fn link_down(&self) {
        self.stats_ms.store(0, Ordering::Release);
        self.reported_power.store(i32::MIN, Ordering::Release);
    }
}

pub(super) fn cqm_rssi(high: bool, level_dbm: i32) -> Report {
    (
        wire::OP_CQM,
        wire::encode_cqm(wire::Cqm::Rssi { high, level_dbm }).to_vec(),
    )
}

pub(super) fn beacon_loss() -> Report {
    (
        wire::OP_CQM,
        wire::encode_cqm(wire::Cqm::BeaconLoss).to_vec(),
    )
}

pub(super) fn michael_failure(source: [u8; 6], failure: &MichaelFailure) -> Report {
    (
        wire::OP_MICHAEL_MIC_FAILURE,
        wire::encode_michael_failure(&wire::MichaelFailure {
            source,
            group: failure.group,
            key_idx: Some(failure.key_idx),
        })
        .to_vec(),
    )
}

pub(super) fn channel_switch(event: &SwitchEvent) -> Report {
    let (frequency_mhz, width, center1_mhz) = event.chandef;
    (
        wire::OP_CHANNEL_SWITCH,
        wire::encode_channel_switch(&wire::ChannelSwitch {
            frequency_mhz,
            width,
            center1_mhz,
            center2_mhz: 0,
            count: event.count,
            block_tx: event.block_tx,
            started: event.started,
        })
        .to_vec(),
    )
}

/// `STATION_INFO` from a published snapshot (`Published::station`).
pub(super) fn station(snapshot: &Snapshot, now_ms: u64) -> Report {
    let record = wire::StationRecord {
        bssid: snapshot.bssid,
        info: snapshot.at(now_ms),
        connected_ms: Some(snapshot.connected_age_ms(now_ms).min(u64::from(u32::MAX)) as u32),
    };
    (wire::OP_STATION_INFO, wire::encode_station_record(&record))
}

/// `RFKILL` (`wiphy_rfkill_set_hw_state`, the built-in `platform_step`).
pub(super) fn rfkill(blocked: bool) -> Report {
    (wire::OP_RFKILL, wire::encode_rfkill(blocked).to_vec())
}

pub(super) fn survey(survey: narf_wireless::SurveyInfo) -> Report {
    (wire::OP_SURVEY, wire::encode_survey(&[survey]))
}
