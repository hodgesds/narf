// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//! Gen2 (AX200/AX201, API77 mvm op-mode) station power save for the native
//! station's prepared data owner (ps.rs). MAC power and the beacon filter
//! follow mvm/power.c `iwl_mvm_power_update_mac` on the ordered maintenance
//! operation; every command carries the link's regulatory qualification.
use super::super::ps;
use super::Owner;
use narf_wireless::reg::RegulatoryDomain;

impl Owner {
    /// The data owner's power-save state for the AP `bssid` (mac80211
    /// BSS_CHANGED_ASSOC). The scan beacon supplies the DTIM period and
    /// beacon interval; an unsupported MAC/device power ABI keeps the
    /// firmware's awake keep-alive profile.
    pub(super) fn power_save_station(&self, bssid: [u8; 6]) -> Option<ps::Station> {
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
        Some(station)
    }

    fn power_save_owner(&mut self) -> Option<(&mut ps::Station, bool)> {
        let data = self.power.prepared.as_mut()?.mlme.data.as_mut()?;
        let port = data.port_open;
        Some((data.ps.as_mut()?, port))
    }

    /// Synchronize `wdev->ps` and the 802.1X port (`WLAN_STA_AUTHORIZED`)
    /// into mac80211's `ieee80211_recalc_ps_vif` inputs.
    pub(in crate::iwlwifi) fn station_set_power_save(&mut self, enabled: bool) {
        if let Some((ps, port)) = self.power_save_owner() {
            ps.set_user_ps(enabled);
            ps.set_authorized(port);
        }
    }

    /// mvm `iwl_mvm_power_uapsd_misbehaving_ap_notif` for the AP station.
    pub(super) fn power_save_notifications(&mut self) {
        while let Some(index) = self.hardware.notifications.iter().position(|p| {
            p.receive_queue == 0
                && p.header.group_id == 0
                && p.header.cmd == ps::UAPSD_MISBEHAVING_NOTIF
        }) {
            let packet = self.hardware.notifications.remove(index).unwrap();
            if let Some((ps, _)) = self.power_save_owner() {
                ps.uapsd_misbehaving(&packet.payload, u32::from(super::data::STATION));
            }
        }
    }

    pub(super) fn power_save_pending(&self) -> bool {
        self.power
            .prepared
            .as_ref()
            .and_then(|p| p.mlme.data.as_ref())
            .and_then(|data| data.ps.as_ref())
            .is_some_and(ps::Station::pending)
    }

    /// One beacon from the current AP: the first is BSS_CHANGED_BEACON_INFO.
    pub(super) fn power_save_beacon(&mut self, body: Option<&[u8]>, rate_n_flags: u32) {
        let Some(data) = self
            .power
            .prepared
            .as_mut()
            .and_then(|p| p.mlme.data.as_mut())
        else {
            return;
        };
        let lprx = data
            .ps_rate_version
            .is_some_and(|version| ps::beacon_rate_lprx(rate_n_flags, version));
        if let Some(ps) = data.ps.as_mut() {
            ps.observe_beacon(body.map(super::super::scan_api::dtim_period), lprx);
        }
    }

    /// Send the device power / MAC power / beacon filter commands the
    /// current policy still needs, each under the link qualification.
    pub(super) async fn service_power_save(
        &mut self,
        policy: &mut impl FnMut() -> Result<RegulatoryDomain, &'static str>,
    ) -> Result<(), &'static str> {
        loop {
            let Some(command) = self.power_save_owner().and_then(|(ps, _)| ps.next()) else {
                return Ok(());
            };
            self.check_link_power(&policy()?)?;
            let receipt = self
                .qualified_link_command(command.group, command.command, &command.body, policy)
                .await;
            if let Some((ps, _)) = self.power_save_owner() {
                ps.complete(receipt.is_ok());
            }
            receipt?;
        }
    }
}
