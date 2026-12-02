// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//! Gen2 (AX200/AX201, API77 mvm op-mode) station power save and CQM RSSI
//! for the native station's prepared data owner (ps.rs). MAC power and the
//! beacon filter follow mvm/power.c `iwl_mvm_power_update_mac` on the
//! ordered maintenance operation; every command carries the link's
//! regulatory qualification.
use super::super::ps;
use super::Owner;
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
            false,
            false,
        );
        let legacy_stats_version = if self.hardware.version(2, 0xf).is_some() {
            None
        } else {
            self.hardware
                .version(0, ps::STATISTICS_NOTIFICATION)
                .map(|v| v.1)
        };
        Some(Box::new(PowerSave {
            station,
            rate_version: ps::rx_rate_version(&self.hardware),
            legacy_stats_version,
            cqm_event: None,
        }))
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
        if let Some((ps, port)) = self.power_save_owner() {
            ps.station.set_user_ps(enabled);
            ps.station.set_authorized(port);
            ps.station.set_cqm(cqm);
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
        }
    }

    pub(super) fn power_save_pending(&self) -> bool {
        self.power
            .prepared
            .as_ref()
            .and_then(|p| p.mlme.data.as_ref())
            .and_then(|data| data.ps.as_ref())
            .is_some_and(|ps| ps.station.pending())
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
        policy: &mut impl FnMut() -> Result<RegulatoryDomain, &'static str>,
    ) -> Result<(), &'static str> {
        loop {
            let Some(command) = self
                .power_save_owner()
                .and_then(|(owner, _)| owner.station.next())
            else {
                return Ok(());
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
}
