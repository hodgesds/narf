// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen3 (AX210 mvm / Bz-Sc mld) station power save and CQM RSSI for the
//! association owned by [`Connection`] (ps.rs). The station vif's MAC power
//! and beacon filter are reconciled on the ordered maintenance worker, one
//! firmware receipt at a time, after the 802.1X port opens.
use super::super::ps;
use super::*;

/// The association's power-save owner and its statistics consumer.
#[derive(Debug)]
pub(in crate::iwlwifi) struct PowerSave {
    station: ps::Station,
    op: ps::OpMode,
    /// Firmware RX rate format for the beacon-rate LPRX decision.
    rate_version: Option<u8>,
    /// `STATISTICS_OPER_NOTIF` version (mvm admits only v3).
    oper_stats_version: Option<u8>,
    /// Periodic statistics were requested for this association.
    statistics: bool,
    /// An `ieee80211_cqm_rssi_notify` event awaiting delivery.
    cqm_event: Option<(bool, i32)>,
    /// mac80211 SMPS toward the AP (mvm without RLC offload) and the RLC
    /// chain info firmware last accepted for the station PHY.
    smps: Option<super::super::smps::Smps>,
    rlc: u32,
    /// Traffic-driven low latency (low_latency.rs).
    low_latency: super::super::low_latency::Detector,
}

/// mac80211 `IEEE80211_AC_VO..BK` from the WMM parameter order
/// (`qos::TIDS`: BK, BE, VI, VO).
fn queues(qos: Option<&super::super::qos::Parameters>) -> [ps::Queue; 4] {
    let mut out = [ps::Queue::default(); 4];
    if let Some(qos) = qos {
        for (linux, queue) in out.iter_mut().enumerate() {
            // U-APSD is never requested while the module default
            // `uapsd_disable` holds (Station::associate masks it again).
            queue.acm = qos.ac[3 - linux].admission;
        }
    }
    out
}

impl Connection {
    /// The SMPS owner for an association on this firmware (smps.rs): AX210
    /// mvm with RLC v2; `None` for mld, where firmware does SMPS.
    pub(super) fn station_smps(&self, hw: &Hardware) -> Option<super::super::smps::Smps> {
        if !hw.is_mvm89()
            || self.client.is_some()
            || !super::super::smps::mvm_feature(hw.version(5, 8).map(|v| v.0))
            || hw.station_rx_chains() == 0
        {
            return None;
        }
        Some(super::super::smps::Smps::new(
            true,
            hw.station_rx_chains(),
            ps::POWER_SCHEME,
            hw.user_power_save(),
        ))
    }

    /// Install the vif's power-save owner once the association is complete
    /// and the port authorized (mac80211 BSS_CHANGED_ASSOC then
    /// `ieee80211_recalc_ps_vif`). A P2P client keeps its separate owner;
    /// a firmware without a supported power ABI keeps the firmware default.
    pub(super) fn start_power_save(&mut self, hw: &mut Hardware) {
        if self.client.is_some() {
            return;
        }
        let op = if hw.is_mvm89() {
            ps::OpMode::Mvm
        } else {
            ps::OpMode::Mld
        };
        let Ok(device) = hw.runtime_configuration().map(|runtime| runtime.power) else {
            return;
        };
        // WIPHY_FLAG_SUPPORTS_MLO needs an 11be SKU on the mld op-mode.
        let mlo_wiphy = op == ps::OpMode::Mld && self.local_phy.eht;
        let Ok(mut station) = ps::Station::new(
            op,
            hw.power_save_firmware(),
            ps::POWER_SCHEME,
            0,
            false,
            mlo_wiphy,
            device,
        ) else {
            return;
        };
        // `sdata->u.mgd.powersave` at association.
        station.set_user_ps(hw.user_power_save());
        // mlme.c ieee80211_assoc_success: `have_beacon` (and
        // BSS_CHANGED_BEACON_INFO with `bss->beacon_rate`) when the scan
        // already received a Beacon; otherwise the first one does it.
        let rate_version = ps::rx_rate_version(hw);
        let lprx = self
            .beacon
            .beacon_rate
            .zip(rate_version)
            .is_some_and(|(rate, version)| ps::beacon_rate_lprx(rate, version));
        station.associate(
            ps::Bss {
                ap: self.beacon.bssid,
                dtim_period: self.beacon.dtim,
                beacon_int: self.beacon.interval,
                // Only consulted by the D3 skip-over-DTIM rule.
                radar: false,
                queues: queues(self.qos.as_ref()),
            },
            self.beacon.beacon_rate.is_some(),
            lprx,
        );
        station.set_authorized(self.port_authorized());
        let mut smps = self.station_smps(hw);
        let rlc = smps
            .as_ref()
            .map_or(0, super::super::smps::Smps::rx_chain_info);
        if let Some(smps) = smps.as_mut() {
            use super::super::smps::ConnMode;
            let mode = if self.he.is_some() {
                ConnMode::He
            } else {
                match self.phy.mode {
                    1 => ConnMode::Ht,
                    2 => ConnMode::Vht,
                    _ => ConnMode::Legacy,
                }
            };
            let needed = super::super::smps::needed_rx_chains(
                &self.beacon.information_elements,
                mode,
                hw.station_rx_chains().count_ones() as u8,
            );
            smps.associate(mode >= ConnMode::Ht, needed);
        }
        self.ps = Some(alloc::boxed::Box::new(PowerSave {
            station,
            op,
            rate_version,
            oper_stats_version: hw.version(0x10, 0).map(|v| v.1),
            statistics: false,
            cqm_event: None,
            smps,
            rlc,
            low_latency: super::super::low_latency::Detector::new(
                match op {
                    ps::OpMode::Mvm => super::super::low_latency::OpMode::Mvm,
                    ps::OpMode::Mld => super::super::low_latency::OpMode::Mld,
                },
                op == ps::OpMode::Mld || hw.power_save_firmware().dynamic_quota,
                now_ms(),
            ),
        }));
    }

    /// `ieee80211_set_power_mgmt` and `bss_conf.cqm_rssi_thold/hyst`
    /// reached the association (the device's current `wdev->ps` and CQM
    /// configuration, synchronized by every worker step).
    pub(in crate::iwlwifi) fn set_station_power(&mut self, enabled: bool, cqm: Option<(i32, u32)>) {
        if let Some(ps) = self.ps.as_mut() {
            ps.station.set_user_ps(enabled);
            ps.station.set_cqm(cqm);
            if let Some(smps) = ps.smps.as_mut() {
                smps.set_powersave(enabled);
            }
            // TCM / mld low-latency evaluation in place; only a state the
            // firmware lacks is maintenance (LOW_LATENCY_CMD).
            ps.low_latency.tick(now_ms());
            if ps.low_latency.pending().is_none() {
                ps.station.set_low_latency(ps.low_latency.low_latency());
            }
        }
    }

    /// TDLS peers present (connection_tdls.rs): the MAC power update of
    /// the first/last peer and SMPS off.
    pub(super) fn set_power_tdls(&mut self, tdls: bool) {
        if let Some(ps) = self.ps.as_mut() {
            ps.station.set_tdls(tdls);
            if let Some(smps) = ps.smps.as_mut() {
                smps.set_tdls(tdls);
            }
        }
    }

    /// mvm `ps_disabled` across a channel switch (csa.rs) and, when the
    /// switch reassigned the channel context, the MAC power resend of
    /// `iwl_mvm_power_update_mac` plus the RLC the PHY ADD needs again
    /// (`iwl_mvm_phy_ctxt_apply` -> `iwl_mvm_phy_send_rlc`). mld keeps PS.
    pub(super) fn power_save_channel_switch(&mut self, disabled: Option<bool>, reassigned: bool) {
        let Some(ps) = self.ps.as_mut().filter(|ps| ps.op == ps::OpMode::Mvm) else {
            return;
        };
        if let Some(disabled) = disabled {
            ps.station.set_vif_ps_disabled(disabled);
        }
        if reassigned {
            ps.station.resend_mac();
            ps.rlc = 0;
        }
    }

    /// The thermal SMPS requesters (thermal.rs): mvm/tt.c
    /// `iwl_mvm_tt_smps_iterator` (`IWL_MVM_SMPS_REQ_TT`) and mvm/ops.c
    /// `iwl_mvm_update_link_smps` (`IWL_MVM_SMPS_REQ_FW`, STATIC only on a
    /// 160MHz HE link). mld has no driver SMPS owner.
    pub(in crate::iwlwifi) fn set_thermal_smps(
        &mut self,
        (thermal, fw_static): (super::super::smps::Mode, bool),
    ) {
        use super::super::smps::{Mode, Requester};
        let wide_he = self.he.is_some() && self.phy.width == 3;
        if let Some(smps) = self.ps.as_mut().and_then(|ps| ps.smps.as_mut()) {
            smps.request(Requester::Thermal, thermal);
            smps.request(
                Requester::Firmware,
                if fw_static && wide_he {
                    Mode::Static
                } else {
                    Mode::Automatic
                },
            );
        }
    }

    /// The station link mvm/coex.c `iwl_mvm_bt_notif_per_link` reads
    /// (PHY context 0; the AP station id only matters before AX210).
    pub(in crate::iwlwifi) fn coex_link(&self) -> super::super::coex::Link {
        let channel = self.beacon.channel;
        super::super::coex::Link {
            sta_id: 0,
            phy_id: 0,
            two_ghz: self.beacon.band == super::super::native_band::Band::Two,
            channel,
            width_mhz: 20 << self.phy.width.min(3),
            center: if self.phy.center == 0 {
                channel
            } else {
                self.phy.center
            },
            associated: true,
        }
    }

    /// The BT coexistence inputs (runtime_coex.rs): mvm's
    /// `IWL_MVM_SMPS_REQ_BT_COEX` request and mld's `bt_is_active` for EMLSR.
    pub(in crate::iwlwifi) fn set_bt_coex(
        &mut self,
        (mode, bt_active): (super::super::smps::Mode, bool),
    ) {
        let was_active = core::mem::replace(&mut self.bt_active, bt_active);
        if let Some(smps) = self.ps.as_mut().and_then(|ps| ps.smps.as_mut()) {
            smps.request(super::super::smps::Requester::BtCoex, mode);
        }
        // mld/coex.c: a BT activity change runs iwl_mld_emlsr_check_bt.
        if was_active != bt_active {
            self.emlsr_check_bt();
        }
    }

    /// The next `NL80211_CMD_NOTIFY_CQM` RSSI event `(high, level)`.
    /// The AP station moved to/from `IEEE80211_STA_AUTHORIZED` after
    /// association (external-supplicant SET_STATION, connection_external.rs).
    pub(super) fn set_power_authorized(&mut self, authorized: bool) {
        if let Some(ps) = self.ps.as_mut() {
            ps.station.set_authorized(authorized);
        }
    }

    pub(in crate::iwlwifi) fn take_cqm_rssi(&mut self) -> Option<(bool, i32)> {
        self.ps.as_mut()?.cqm_event.take()
    }

    /// mvm `iwl_mvm_power_uapsd_misbehaving_ap_notif` for the AP station
    /// (firmware station 0 of this owner), and the statistics consumer
    /// (mvm `iwl_mvm_handle_rx_system_oper_stats`, mld
    /// `iwl_mld_process_per_link_stats`) for the association link FW0.
    pub(super) fn power_save_notification(&mut self, packet: &super::super::runtime::Packet) {
        let Some(ps) = self.ps.as_mut() else {
            return;
        };
        if packet.receive_queue != 0 {
            return;
        }
        let key = (packet.header.group_id, packet.header.cmd);
        if key == (0, ps::UAPSD_MISBEHAVING_NOTIF) {
            ps.station.uapsd_misbehaving(&packet.payload, 0);
        } else if key == super::super::sc_emlsr::STATISTICS_OPER_NOTIF {
            if ps.op == ps::OpMode::Mvm && ps.oper_stats_version != Some(3) {
                return;
            }
            let Some(energy) = ps::oper_stats_filter_energy(ps.op, &packet.payload, 0) else {
                return;
            };
            let sig = -(energy.min(i32::MAX as u32) as i32);
            if let Some(event) = ps.station.cqm_signal(sig) {
                ps.cqm_event = Some(event);
            }
        }
    }

    /// `iwl_mld_vif_low_latency` for the traffic cause: an EMLSR
    /// link-selection input (mlo.c `iwl_mld_channel_load_allows_emlsr`).
    pub(super) fn traffic_low_latency(&self) -> bool {
        self.ps
            .as_ref()
            .is_some_and(|ps| ps.low_latency.low_latency())
    }

    /// One unicast data MPDU from the AP (mvm `iwl_mvm_rx_handle_tcm`,
    /// mld `iwl_mld_low_latency_update_counters`).
    pub(super) fn low_latency_rx(&mut self, frame: &[u8]) {
        if let Some(ps) = self.ps.as_mut() {
            ps.low_latency
                .count_rx(super::super::low_latency::qos_tid(frame), now_ms());
        }
    }

    /// One queued data MPDU (mvm `iwl_mvm_tx_pkt_queued`).
    pub(super) fn low_latency_tx(&mut self, frame: &[u8]) {
        if let Some(ps) = self.ps.as_mut() {
            ps.low_latency
                .count_tx(super::super::low_latency::qos_tid(frame), now_ms());
        }
    }

    /// Firmware work the power-save owner still needs; the low-latency
    /// period is evaluated in place by [`Self::set_station_power`].
    pub(super) fn power_save_pending(&self) -> bool {
        self.ps.as_ref().is_some_and(|ps| {
            ps.low_latency.pending().is_some()
                || !ps.statistics
                || ps.station.pending()
                || ps
                    .smps
                    .as_ref()
                    .is_some_and(|smps| smps.action().is_some() || smps.rx_chain_info() != ps.rlc)
        })
    }

    /// One beacon of the association link: the first one is mac80211's
    /// BSS_CHANGED_BEACON_INFO (DTIM period, beacon rate for LPRX).
    pub(super) fn power_save_beacon(&mut self, mpdu: &scan_api::Mpdu<'_>) {
        let Some(ps) = self.ps.as_mut() else {
            return;
        };
        let dtim = mpdu.body(24, 0).map(scan_api::dtim_period);
        let lprx = ps
            .rate_version
            .is_some_and(|version| ps::beacon_rate_lprx(mpdu.rate_n_flags, version));
        ps.station.observe_beacon(dtim, lprx);
    }

    /// Request the association's periodic statistics (BSS_CHANGED_ASSOC:
    /// mld `iwl_mld_clear_stats_in_fw` + `iwl_mld_request_periodic_fw_stats`,
    /// mvm `iwl_mvm_request_statistics(clear)` +
    /// `iwl_mvm_request_periodic_system_statistics`) unless the MLO link
    /// selection owner does it, then send whatever MAC power / beacon
    /// filter / device power command the current policy still needs (mvm
    /// `iwl_mvm_power_update_mac`, mld `iwl_mld_update_mac_power` +
    /// `iwl_mld_enable_beacon_filter`).
    pub(super) async fn service_power_save(
        &mut self,
        hw: &mut Hardware,
    ) -> Result<(), &'static str> {
        let mlo_statistics = self.multi_link() && !hw.is_mvm89();
        let Some(ps) = self.ps.as_mut() else {
            return Ok(());
        };
        if !ps.statistics {
            ps.statistics = true;
            if !mlo_statistics && !self.mlo_select.authorized_setup && hw.version(2, 0xf).is_some()
            {
                let (group, cmd) = super::super::sc_emlsr::SYSTEM_STATISTICS_CMD;
                let clear = super::super::sc_emlsr::stats_command(true, false);
                let periodic = super::super::sc_emlsr::stats_command(false, true);
                hw.command(group, cmd, &clear).await?;
                self.stats_cleared(hw);
                hw.command(group, cmd, &periodic).await?;
                self.mlo_select.authorized_setup = true;
            }
        }
        // ht.c ieee80211_send_smps_action; status.c applies the mode on ACK.
        if let Some(body) = self
            .ps
            .as_ref()
            .and_then(|ps| ps.smps.as_ref())
            .and_then(super::super::smps::Smps::action)
        {
            let frame = self.management(0xd0, &body);
            let sent = hw
                .transmit(self.management_queue, &frame, 24, self.rate())
                .await;
            if sent.is_err() && hw.is_failed() {
                return sent;
            }
            if let Some(smps) = self.ps.as_mut().and_then(|ps| ps.smps.as_mut()) {
                smps.action_complete(sent.is_ok());
            }
        }
        let Some(ps) = self.ps.as_mut() else {
            return Ok(());
        };
        // mvm iwl_mvm_tcm_work / mld iwl_mld_low_latency_wk, then
        // iwl_*_vif_update_low_latency: LOW_LATENCY_CMD and MAC power.
        let now = now_ms();
        if ps.low_latency.due(now) {
            ps.low_latency.evaluate(now);
        }
        if let Some(state) = ps.low_latency.pending() {
            let (group, command) = super::super::low_latency::LOW_LATENCY_CMD;
            let body = super::super::low_latency::command(0, state);
            let receipt = hw.command(group, command, &body).await;
            let Some(ps) = self.ps.as_mut() else {
                return Ok(());
            };
            ps.low_latency.complete(state, receipt.is_ok());
            if ps.op == ps::OpMode::Mld || receipt.is_err() && hw.is_failed() {
                receipt?;
            }
        }
        let Some(ps) = self.ps.as_mut() else {
            return Ok(());
        };
        ps.station.set_low_latency(ps.low_latency.low_latency());
        while let Some(command) = ps.station.next() {
            let receipt = hw
                .command(command.group, command.command, &command.body)
                .await;
            ps.station.complete(receipt.is_ok());
            receipt?;
        }
        // chan.c ieee80211_recalc_smps_chanctx -> iwl_mvm_phy_send_rlc.
        if let Some(info) = ps
            .smps
            .as_ref()
            .map(super::super::smps::Smps::rx_chain_info)
        {
            if info != ps.rlc {
                let body = super::super::smps::rlc_command(0, info);
                let receipt = hw.command_with_header_version(5, 8, &body, 2).await?;
                if !receipt.payload.is_empty() {
                    return Err("station RLC receipt payload unexpected");
                }
                ps.rlc = info;
            }
        }
        Ok(())
    }
}
