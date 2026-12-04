// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen3 (AX210 mvm / Bz-Sc mld) station statistics for the association
//! owned by [`Connection`] (station_stats.rs): the receive and transmit
//! accounting mac80211 does for the AP station, the TLC rate and the
//! STATISTICS_OPER(_PART1) facts the op-mode keeps.
use super::super::ps::OpMode;
use super::super::station_stats::{self, Counters, Snapshot};
use super::*;

impl Connection {
    /// The association's station record (mac80211 `sta_info_alloc`).
    pub(super) fn station_counters(hw: &Hardware, two_ghz: bool) -> Option<Box<Counters>> {
        let op = if hw.is_mvm89() {
            OpMode::Mvm
        } else {
            OpMode::Mld
        };
        Some(Box::new(Counters::new(
            op,
            super::super::sc_he::rates_version(hw),
            two_ghz,
            hw.station_radio(),
            now_ms(),
        )))
    }

    /// One MPDU accepted on the association's channel: account it when
    /// the AP (`peer`) transmitted it (`ieee80211_rx_h_sta_process`).
    pub(super) fn stats_rx(&mut self, mpdu: &scan_api::Mpdu<'_>, peer: [u8; 6]) {
        let Some(stats) = self.stats.as_mut() else {
            return;
        };
        if mpdu.frame.get(10..16) == Some(&peer[..]) {
            stats.rx(mpdu.frame, mpdu.energy, mpdu.rate_n_flags, now_ms());
        }
    }

    /// One 802.11 frame queued to the AP (`ieee80211_tx_h_stats`).
    pub(super) fn stats_tx(&mut self, frame: &[u8]) {
        if let Some(stats) = self.stats.as_mut() {
            stats.tx(frame.len());
        }
    }

    /// TLC_MNG_UPDATE_NOTIF, STATISTICS_OPER_NOTIF and (mvm) the PART1
    /// radio times on the default queue.
    pub(in crate::iwlwifi) fn stats_notification(
        &mut self,
        hw: &mut Hardware,
        packet: &super::super::runtime::Packet,
    ) {
        if packet.receive_queue != 0 {
            return;
        }
        let Some(stats) = self.stats.as_mut() else {
            return;
        };
        let key = (packet.header.group_id, packet.header.cmd);
        if key == (5, 0xf7) {
            stats.tlc(&packet.payload);
        } else if key == super::super::sc_emlsr::STATISTICS_OPER_NOTIF {
            // mvm admits only notification v3 (iwl_mvm_handle_rx_system_oper_stats).
            if !hw.is_mvm89() || hw.version(0x10, 0).map(|v| v.1) == Some(3) {
                stats.oper_statistics(&packet.payload);
            }
        } else if key == station_stats::STATISTICS_OPER_PART1_NOTIF && hw.is_mvm89() {
            let version = hw.version(0x10, 1).map(|v| v.1);
            hw.station_radio_mut().part1(&packet.payload, version);
        }
    }

    /// mvm `iwl_mvm_request_statistics(mvm, true)` at association: the
    /// radio times accumulate and later notifications count beacons into
    /// `accu_num_beacons`.
    pub(super) fn stats_cleared(&mut self, hw: &mut Hardware) {
        if !hw.is_mvm89() {
            return;
        }
        hw.station_radio_mut().accumulate();
        if let Some(stats) = self.stats.as_mut() {
            stats.statistics_cleared();
        }
    }

    /// The record GET_STATION publishes for the AP station. mld's
    /// `sta_statistics` adds nothing while EMLSR runs two links.
    pub(in crate::iwlwifi) fn station_snapshot(&self, hw: &Hardware) -> Option<Snapshot> {
        let stats = self.stats.as_ref()?;
        // hweight16(vif->active_links) > 1.
        let emlsr = !hw.is_mvm89() && self.mld_active_links().count_ones() > 1;
        Some(stats.snapshot(
            hw.station_radio(),
            self.beacon.bssid,
            !emlsr,
            self.mld.is_some(),
        ))
    }
}
