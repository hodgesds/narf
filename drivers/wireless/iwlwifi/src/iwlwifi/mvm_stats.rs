// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen2 (AX200/AX201, API77 mvm op-mode) station statistics for the
//! native station's prepared data owner (station_stats.rs): mac80211's
//! accounting for the AP station, the TLC rate and the TLV statistics v15
//! notification (mvm/rx.c `iwl_mvm_handle_rx_statistics_tlv`).
use super::super::station_stats::{Counters, Snapshot};
use super::Owner;
use alloc::boxed::Box;

impl Owner {
    /// The association's station record (mac80211 `sta_info_alloc`).
    pub(super) fn station_counters(&self, channel: u8, now_ms: u64) -> Option<Box<Counters>> {
        Some(Box::new(Counters::new(
            super::super::ps::OpMode::Mvm,
            super::super::sc_he::mvm_rates_version(&self.hardware),
            channel <= 14,
            self.hardware.station_radio(),
            now_ms,
        )))
    }

    fn station_record(&mut self) -> Option<&mut Counters> {
        self.power
            .prepared
            .as_mut()?
            .mlme
            .data
            .as_mut()?
            .stats
            .as_deref_mut()
    }

    /// One MPDU from the AP on the association channel
    /// (`ieee80211_rx_h_sta_process`).
    pub(super) fn stats_rx(&mut self, mpdu: &super::super::scan_api::Mpdu<'_>, now_ms: u64) {
        if let Some(stats) = self.station_record() {
            stats.rx(mpdu.frame, mpdu.energy, mpdu.rate_n_flags, now_ms);
        }
    }

    /// One 802.11 frame queued to the AP (`ieee80211_tx_h_stats`).
    pub(super) fn stats_tx(&mut self, len: usize) {
        if let Some(stats) = self.station_record() {
            stats.tx(len);
        }
    }

    /// TLC_MNG_UPDATE_NOTIF for the AP station.
    pub(super) fn stats_tlc(&mut self, payload: &[u8]) {
        if let Some(stats) = self.station_record() {
            stats.tlc(payload);
        }
    }

    /// STATISTICS_NOTIFICATION (LEGACY 0x9d). mvm ignores it once
    /// `SYSTEM_STATISTICS_CMD` exists (`iwl_mvm_handle_rx_statistics`).
    pub(super) fn stats_legacy(&mut self, payload: &[u8]) {
        if self.hardware.version(2, 0xf).is_some() {
            return;
        }
        let Some(version) = self
            .hardware
            .version(0, super::super::ps::STATISTICS_NOTIFICATION)
            .map(|v| v.1)
        else {
            return;
        };
        let Some(data) = self
            .power
            .prepared
            .as_mut()
            .and_then(|prepared| prepared.mlme.data.as_mut())
        else {
            return;
        };
        if let Some(stats) = data.stats.as_deref_mut() {
            stats.legacy_statistics(self.hardware.station_radio_mut(), payload, version);
        }
    }

    /// The record GET_STATION publishes for the AP station.
    pub(in crate::iwlwifi) fn station_snapshot(&self) -> Option<Snapshot> {
        let data = self.power.prepared.as_ref()?.mlme.data.as_ref()?;
        Some(data.stats.as_ref()?.snapshot(
            self.hardware.station_radio(),
            data.status.bssid,
            true,
            false,
        ))
    }

    /// `iwl_mvm_mac_get_survey` index 0 (needs `RADIO_BEACON_STATS`).
    pub(in crate::iwlwifi) fn station_survey(&self) -> Option<narf_wireless::SurveyInfo> {
        self.hardware.station_radio().survey(
            self.hardware
                .firmware_capa(super::super::station_stats::CAPA_RADIO_BEACON_STATS),
        )
    }
}
