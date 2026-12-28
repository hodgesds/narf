// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen2 (AX200/AX201, API77 mvm op-mode) station power save and CQM RSSI
//! for the native station's prepared data owner (ps.rs). MAC power and the
//! beacon filter follow mvm/power.c `iwl_mvm_power_update_mac` on the
//! ordered maintenance operation; every command carries the link's
//! regulatory qualification.
use super::super::ps;
use super::Owner;
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::boxed::Box;
use narf_wireless::reg::RegulatoryDomain;

/// The data owner's power-save state and its statistics consumer.
#[derive(Debug)]
pub(super) struct PowerSave {
    station: ps::Station,
    /// Firmware RX rate format for the beacon-rate LPRX decision.
    rate_version: Option<u8>,
    /// `STATISTICS_NOTIFICATION` TLV version; mvm ignores the legacy
    /// notification once `SYSTEM_STATISTICS_CMD` exists.
    legacy_stats_version: Option<u8>,
    /// An `ieee80211_cqm_rssi_notify` event awaiting delivery.
    cqm_event: Option<(bool, i32)>,
    /// mac80211 SMPS toward the AP (smps.rs), the RLC chain info firmware
    /// last accepted, and an SM Power Save action already queued on the
    /// ordered action transmitter.
    smps: Option<super::super::smps::Smps>,
    rlc: u32,
    action_queued: bool,
    /// Traffic-driven low latency (low_latency.rs, mvm TCM).
    low_latency: super::super::low_latency::Detector,
}

impl Owner {
    /// The data owner's power-save state for the AP `bssid` (mac80211
    /// BSS_CHANGED_ASSOC). The scan beacon supplies the DTIM period and
    /// beacon interval; an unsupported MAC/device power ABI keeps the
    /// firmware's awake keep-alive profile.
    pub(super) fn power_save_station(&self, bssid: [u8; 6]) -> Option<Box<PowerSave>> {
        let beacon = self.beacons.iter().find(|beacon| beacon.bssid == bssid)?;
        let fw = self.hardware.power_save_firmware();
        let device = ps::device_power(
            ps::OpMode::Mvm,
            ps::POWER_SCHEME,
            false,
            false,
            fw.device_power_version,
            false,
        );
        let mut station = ps::Station::new(
            ps::OpMode::Mvm,
            fw,
            ps::POWER_SCHEME,
            0,
            false,
            false,
            device,
        )
        .ok()?;
        // `sdata->u.mgd.powersave` at association.
        station.set_user_ps(self.hardware.user_power_save());
        // mlme.c ieee80211_assoc_success: `have_beacon` (and
        // BSS_CHANGED_BEACON_INFO with `bss->beacon_rate`) when the scan
        // already received a Beacon; otherwise the first one does it.
        let rate_version = ps::rx_rate_version(&self.hardware);
        let lprx = beacon
            .beacon_rate
            .zip(rate_version)
            .is_some_and(|(rate, version)| ps::beacon_rate_lprx(rate, version));
        station.associate(
            ps::Bss {
                ap: bssid,
                dtim_period: beacon.dtim,
                beacon_int: beacon.interval,
                // Only consulted by the D3 skip-over-DTIM rule.
                radar: false,
                // U-APSD stays off under the default `uapsd_disable`.
                queues: [ps::Queue::default(); 4],
            },
            beacon.beacon_rate.is_some(),
            lprx,
        );
        let legacy_stats_version = if self.hardware.version(2, 0xf).is_some() {
            None
        } else {
            self.hardware
                .version(0, ps::STATISTICS_NOTIFICATION)
                .map(|v| v.1)
        };
        let mut smps = self.association_smps();
        let rlc = smps
            .as_ref()
            .map_or(0, super::super::smps::Smps::rx_chain_info);
        if let Some(smps) = smps.as_mut() {
            use super::super::smps::ConnMode;
            let negotiated = self.power.phy.negotiated.as_ref();
            let mode = match negotiated {
                Some(profile) if profile.he.is_some() => ConnMode::He,
                Some(profile) if profile.vht => ConnMode::Vht,
                Some(_) => ConnMode::Ht,
                None => ConnMode::Legacy,
            };
            let rx = self
                .nvm
                .as_ref()
                .map_or(1, |nvm| nvm.rx_chains.count_ones() as u8);
            smps.associate(
                mode >= ConnMode::Ht,
                super::super::smps::needed_rx_chains(&beacon.information_elements, mode, rx),
            );
        }
        Some(Box::new(PowerSave {
            station,
            rate_version,
            legacy_stats_version,
            cqm_event: None,
            smps,
            rlc,
            action_queued: false,
            low_latency: super::super::low_latency::Detector::new(
                super::super::low_latency::OpMode::Mvm,
                fw.dynamic_quota,
                low_latency_now(),
            ),
        }))
    }

    /// The SMPS owner for the next association (smps.rs): mvm with RLC v2
    /// and the current `sdata->u.mgd.powersave`.
    pub(super) fn association_smps(&self) -> Option<super::super::smps::Smps> {
        let rx_chains = self.nvm.as_ref()?.rx_chains;
        if !super::super::smps::mvm_feature(self.hardware.version(5, 8).map(|v| v.0))
            || rx_chains == 0
        {
            return None;
        }
        Some(super::super::smps::Smps::new(
            true,
            rx_chains,
            ps::POWER_SCHEME,
            self.hardware.user_power_save(),
        ))
    }

    /// `ieee80211_set_power_mgmt` before any association exists.
    pub(in crate::iwlwifi) fn set_user_power_save(&mut self, enabled: bool) {
        self.hardware.set_user_power_save(enabled);
    }

    fn power_save_owner(&mut self) -> Option<(&mut PowerSave, bool)> {
        let data = self.power.prepared.as_mut()?.mlme.data.as_mut()?;
        let port = data.port_open;
        Some((data.ps.as_deref_mut()?, port))
    }

    /// Synchronize `wdev->ps`, `bss_conf.cqm_rssi_thold/hyst` and the
    /// 802.1X port (`WLAN_STA_AUTHORIZED`) into mac80211's
    /// `ieee80211_recalc_ps_vif` / BSS_CHANGED_CQM inputs.
    pub(in crate::iwlwifi) fn station_set_power(&mut self, enabled: bool, cqm: Option<(i32, u32)>) {
        // mvm/power.c iwl_mvm_power_set_pm: no PM while a TDLS station
        // exists; mac80211 resolves automatic SMPS to off.
        #[cfg(feature = "builtin")]
        let tdls = self.station_tdls_present();
        if let Some((ps, port)) = self.power_save_owner() {
            #[cfg(feature = "builtin")]
            {
                ps.station.set_tdls(tdls);
                if let Some(smps) = ps.smps.as_mut() {
                    smps.set_tdls(tdls);
                }
            }
            ps.station.set_user_ps(enabled);
            ps.station.set_authorized(port);
            ps.station.set_cqm(cqm);
            if let Some(smps) = ps.smps.as_mut() {
                smps.set_powersave(enabled);
            }
            // TCM evaluation in place; a state the firmware already has (or
            // never receives without DYNAMIC_QUOTA) only changes MAC power.
            ps.low_latency.tick(low_latency_now());
            if ps.low_latency.pending().is_none() {
                ps.station.set_low_latency(ps.low_latency.low_latency());
            }
        }
        self.hardware.set_user_power_save(enabled);
    }

    /// The joined station's power state: mac80211 `ieee80211_sta_set_state`
    /// AUTHORIZED -> `ieee80211_recalc_ps` (MAC power) and mvm
    /// `iwl_mvm_sta_state_assoc_to_authorized` (beacon filter), with the
    /// RX chains `ieee80211_recalc_smps_chanctx` gave the channel context
    /// at assignment. Linux sends these inside the association, so the
    /// carrier comes up with no power-save command outstanding.
    pub(super) async fn authorize_power_save(
        &mut self,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        if let Some((ps, port)) = self.power_save_owner() {
            ps.station.set_authorized(port);
        }
        self.service_power_save(policy).await
    }

    /// The transport's per-step platform work: hardware-kill reporting and
    /// the radio LED (runtime_thermal.rs).
    #[cfg(feature = "builtin")]
    pub(in crate::iwlwifi) fn platform_step(&mut self, wiphy: u64) {
        self.hardware.platform_step(wiphy);
    }
    /// The hardware-kill change `wiphy_rfkill_set_hw_state` reports (the
    /// module build's `platform_step`).
    #[cfg(feature = "module")]
    pub(in crate::iwlwifi) fn radio_kill_changed(&mut self) -> Option<bool> {
        self.hardware.radio_kill_changed()
    }
    pub(in crate::iwlwifi) fn thermal_pending(&self) -> bool {
        self.hardware.thermal_pending()
    }
    pub(in crate::iwlwifi) async fn service_thermal(&mut self) -> Result<(), &'static str> {
        self.hardware.service_thermal().await
    }

    /// The thermal SMPS requesters for the station link (thermal.rs):
    /// mvm/tt.c `iwl_mvm_tt_smps_iterator` (`IWL_MVM_SMPS_REQ_TT`) and
    /// mvm/ops.c `iwl_mvm_update_link_smps` (`IWL_MVM_SMPS_REQ_FW`, STATIC
    /// only on a 160MHz HE link).
    pub(in crate::iwlwifi) fn station_thermal_smps(&mut self) {
        use super::super::smps::{Mode, Requester};
        let (thermal, fw_static) = self.hardware.thermal_smps();
        let features = self.power.phy.features;
        let wide_he = features & super::power::feature::HE != 0
            && features & super::power::feature::WIDTH_160 != 0;
        if let Some(smps) = self.power_save_owner().and_then(|(ps, _)| ps.smps.as_mut()) {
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

    /// mvm/coex.c for the station link (coex.rs): the link facts
    /// `iwl_mvm_bt_notif_per_link` reads, re-evaluated on a change as
    /// `iwl_mvm_bt_coex_vif_change` does, and the link's
    /// `IWL_MVM_SMPS_REQ_BT_COEX` request. The station uses PHY context 0.
    pub(in crate::iwlwifi) fn station_coex(&mut self) {
        use super::super::{coex, smps::Requester};
        let link = self.power_save_owner().is_some().then(|| {
            let primary = self.power.phy.primary;
            let span = self.power.phy.span();
            coex::Link {
                sta_id: super::data::STATION,
                phy_id: 0,
                two_ghz: (1..=14).contains(&primary),
                channel: primary,
                width_mhz: span.map_or(20, |span| span.mhz()),
                center: span.map_or(primary, |span| span.center),
                associated: true,
            }
        });
        let mode = self.hardware.coex_station(link);
        if let Some(smps) = self.power_save_owner().and_then(|(ps, _)| ps.smps.as_mut()) {
            smps.request(Requester::BtCoex, mode);
        }
    }

    /// mvm `ps_disabled` across a followed channel switch and the MAC
    /// power / RLC resend after its chanctx reassignment (mvm_csa.rs).
    pub(super) fn power_save_channel_switch(&mut self, disabled: Option<bool>, reassigned: bool) {
        let Some((owner, _)) = self.power_save_owner() else {
            return;
        };
        if let Some(disabled) = disabled {
            owner.station.set_vif_ps_disabled(disabled);
        }
        if reassigned {
            owner.station.resend_mac();
            owner.rlc = 0;
        }
    }

    /// The next `NL80211_CMD_NOTIFY_CQM` RSSI event `(high, level)`.
    pub(in crate::iwlwifi) fn station_take_cqm_rssi(&mut self) -> Option<(bool, i32)> {
        self.power_save_owner()?.0.cqm_event.take()
    }

    /// mvm `iwl_mvm_power_uapsd_misbehaving_ap_notif` for the AP station
    /// and the TLV statistics v15 consumer (`iwl_mvm_stats_ver_15` ->
    /// `iwl_mvm_stat_iterator_all_macs` -> `iwl_mvm_update_link_sig`).
    pub(super) fn power_save_notifications(&mut self) {
        while let Some(index) = self.hardware.notifications.iter().position(|p| {
            p.receive_queue == 0
                && p.header.group_id == 0
                && matches!(
                    p.header.cmd,
                    ps::UAPSD_MISBEHAVING_NOTIF | ps::STATISTICS_NOTIFICATION
                )
        }) {
            let packet = self.hardware.notifications.remove(index).unwrap();
            if packet.header.cmd == ps::STATISTICS_NOTIFICATION {
                self.stats_legacy(&packet.payload);
            }
            let Some((owner, _)) = self.power_save_owner() else {
                continue;
            };
            if packet.header.cmd == ps::UAPSD_MISBEHAVING_NOTIF {
                owner
                    .station
                    .uapsd_misbehaving(&packet.payload, u32::from(super::data::STATION));
                continue;
            }
            let Some(energy) = owner.legacy_stats_version.and_then(|version| {
                // The station MAC is firmware MAC id 0.
                ps::legacy_stats_filter_energy(&packet.payload, version, 0)
            }) else {
                continue;
            };
            let sig = -(energy.min(i32::MAX as u32) as i32);
            if let Some(event) = owner.station.cqm_signal(sig) {
                owner.cqm_event = Some(event);
            }
            self.hardware.coex_signal(sig);
        }
    }

    /// One unicast data MPDU from the AP (`iwl_mvm_rx_handle_tcm`).
    pub(super) fn low_latency_rx(&mut self, tid: Option<u8>) {
        if let Some((owner, _)) = self.power_save_owner() {
            owner.low_latency.count_rx(tid, low_latency_now());
        }
    }

    /// One queued data MPDU (`iwl_mvm_tx_pkt_queued`).
    pub(super) fn low_latency_tx(&mut self, tid: Option<u8>) {
        if let Some((owner, _)) = self.power_save_owner() {
            owner.low_latency.count_tx(tid, low_latency_now());
        }
    }

    /// Firmware work the power-save owner still needs. The TCM period itself
    /// is not work: `station_set_power` evaluates it in place.
    pub(super) fn power_save_pending(&self) -> bool {
        self.hardware.coex_pending()
            || self
                .power
                .prepared
                .as_ref()
                .and_then(|p| p.mlme.data.as_ref())
                .and_then(|data| data.ps.as_ref())
                .is_some_and(|ps| {
                    ps.low_latency.pending().is_some()
                        || ps.station.pending()
                        || ps.action_queued
                        || ps.smps.as_ref().is_some_and(|smps| {
                            smps.action().is_some() || smps.rx_chain_info() != ps.rlc
                        })
                })
    }

    /// One beacon from the current AP: the first is BSS_CHANGED_BEACON_INFO.
    pub(super) fn power_save_beacon(&mut self, body: Option<&[u8]>, rate_n_flags: u32) {
        let Some((owner, _)) = self.power_save_owner() else {
            return;
        };
        let lprx = owner
            .rate_version
            .is_some_and(|version| ps::beacon_rate_lprx(rate_n_flags, version));
        owner
            .station
            .observe_beacon(body.map(super::super::scan_api::dtim_period), lprx);
    }

    /// Send the device power / MAC power / beacon filter commands the
    /// current policy still needs, each under the link qualification.
    pub(super) async fn service_power_save(
        &mut self,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        self.service_smps_action()?;
        self.service_low_latency(policy).await?;
        // BT_COEX_CI / BT_COEX_UPDATE_REDUCED_TXP (runtime_coex.rs).
        self.hardware.service_coex().await?;
        loop {
            let Some(command) = self
                .power_save_owner()
                .and_then(|(owner, _)| owner.station.next())
            else {
                return self.service_smps_rlc(policy).await;
            };
            self.check_link_power(&policy()?)?;
            let receipt = self
                .qualified_link_command(command.group, command.command, &command.body, policy)
                .await;
            if let Some((owner, _)) = self.power_save_owner() {
                owner.station.complete(receipt.is_ok());
            }
            receipt?;
        }
    }

    /// mvm/utils.c `iwl_mvm_tcm_work` -> `iwl_mvm_update_low_latency`:
    /// LOW_LATENCY_CMD (DYNAMIC_QUOTA; failures only logged), then the MAC
    /// power update through the station's power owner.
    async fn service_low_latency(
        &mut self,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        let now = low_latency_now();
        let Some((owner, _)) = self.power_save_owner() else {
            return Ok(());
        };
        if owner.low_latency.due(now) {
            owner.low_latency.evaluate(now);
        }
        if let Some(state) = owner.low_latency.pending() {
            self.check_link_power(&policy()?)?;
            let (group, command) = super::super::low_latency::LOW_LATENCY_CMD;
            let body = super::super::low_latency::command(0, state);
            let receipt = self
                .qualified_link_command(group, command, &body, policy)
                .await;
            let accepted = receipt.is_ok();
            if !accepted && self.hardware.is_failed() {
                receipt?;
            }
            if let Some((owner, _)) = self.power_save_owner() {
                owner.low_latency.complete(state, accepted);
            }
        }
        if let Some((owner, _)) = self.power_save_owner() {
            let low_latency = owner.low_latency.low_latency();
            owner.station.set_low_latency(low_latency);
        }
        Ok(())
    }

    /// ht.c `ieee80211_send_smps_action` through the ordered PHY action
    /// transmitter; status.c applies the mode once that transmission
    /// completed (a failed transmission fails the station).
    fn service_smps_action(&mut self) -> Result<(), &'static str> {
        let actions_empty = self.power.phy.actions.is_empty();
        let local = self.mac.ok_or("MVM SMPS station MAC absent")?;
        let Some(data) = self
            .power
            .prepared
            .as_mut()
            .and_then(|p| p.mlme.data.as_mut())
        else {
            return Ok(());
        };
        let peer = data.status.bssid;
        let Some(owner) = data.ps.as_deref_mut() else {
            return Ok(());
        };
        let Some(smps) = owner.smps.as_mut() else {
            return Ok(());
        };
        if owner.action_queued {
            if actions_empty {
                owner.action_queued = false;
                smps.action_complete(true);
            }
            return Ok(());
        }
        let Some(body) = smps.action() else {
            return Ok(());
        };
        let frame = super::super::frame_api::management(0xd0, local, peer, data.sequence, &body);
        data.sequence = data.sequence.wrapping_add(1) & 4095;
        owner.action_queued = true;
        self.power.phy.actions.push_back(frame);
        Ok(())
    }

    /// chan.c `ieee80211_recalc_smps_chanctx` -> phy-ctxt.c
    /// `iwl_mvm_phy_send_rlc` for the station PHY.
    async fn service_smps_rlc(
        &mut self,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        // phy-ctxt.c iwl_mvm_phy_send_rlc: RLC_CONFIG_CMD below v2 is not
        // sent (and succeeds); the chains stay with the PHY context.
        let rlc_v2 = self.hardware.version(5, 8).map(|v| v.0) == Some(2);
        let Some((owner, _)) = self.power_save_owner() else {
            return Ok(());
        };
        if owner.action_queued {
            return Ok(());
        }
        let Some(info) = owner
            .smps
            .as_ref()
            .map(super::super::smps::Smps::rx_chain_info)
            .filter(|info| *info != owner.rlc)
        else {
            return Ok(());
        };
        if !rlc_v2 {
            owner.rlc = info;
            return Ok(());
        }
        self.check_link_power(&policy()?)?;
        let body = super::super::smps::rlc_command(0, info);
        let receipt = self
            .qualified_versioned_command(5, 8, &body, 2, policy)
            .await?;
        if !receipt.is_empty() {
            return Err("MVM station RLC receipt payload unexpected");
        }
        if let Some((owner, _)) = self.power_save_owner() {
            owner.rlc = info;
        }
        Ok(())
    }
}

/// Boot-time monotonic milliseconds for the TCM window.
fn low_latency_now() -> u64 {
    narf_time::wall::monotonic_ns() / 1_000_000
}
