// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//! Gen3 (AX210 mvm / Bz-Sc mld) station power save for the association
//! owned by [`Connection`] (ps.rs). The station vif's MAC power and beacon
//! filter are reconciled on the ordered maintenance worker, one firmware
//! receipt at a time, after the 802.1X port opens.
use super::super::ps;
use super::*;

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
        station.associate(
            ps::Bss {
                ap: self.beacon.bssid,
                dtim_period: self.beacon.dtim,
                beacon_int: self.beacon.interval,
                // Only consulted by the D3 skip-over-DTIM rule.
                radar: false,
                queues: queues(self.qos.as_ref()),
            },
            false,
            false,
        );
        station.set_authorized(self.authorized);
        self.ps_rate_version = ps::rx_rate_version(hw);
        self.ps = Some(station);
    }

    /// `ieee80211_set_power_mgmt` reached the association (the device's
    /// current `wdev->ps`, synchronized by every worker step).
    pub(in crate::iwlwifi) fn set_user_power_save(&mut self, enabled: bool) {
        if let Some(ps) = self.ps.as_mut() {
            ps.set_user_ps(enabled);
        }
    }

    /// mvm `iwl_mvm_power_uapsd_misbehaving_ap_notif` for the AP station
    /// (firmware station 0 of this owner).
    pub(super) fn power_save_notification(&mut self, packet: &super::super::runtime::Packet) {
        if packet.receive_queue != 0
            || (packet.header.group_id, packet.header.cmd) != (0, ps::UAPSD_MISBEHAVING_NOTIF)
        {
            return;
        }
        if let Some(ps) = self.ps.as_mut() {
            ps.uapsd_misbehaving(&packet.payload, 0);
        }
    }

    pub(super) fn power_save_pending(&self) -> bool {
        self.ps.as_ref().is_some_and(ps::Station::pending)
    }

    /// One beacon of the association link: the first one is mac80211's
    /// BSS_CHANGED_BEACON_INFO (DTIM period, beacon rate for LPRX).
    pub(super) fn power_save_beacon(&mut self, mpdu: &scan_api::Mpdu<'_>) {
        let Some(ps) = self.ps.as_mut() else {
            return;
        };
        let dtim = mpdu.body(24, 0).map(scan_api::dtim_period);
        let lprx = self
            .ps_rate_version
            .is_some_and(|version| ps::beacon_rate_lprx(mpdu.rate_n_flags, version));
        ps.observe_beacon(dtim, lprx);
    }

    /// Send whatever MAC power / beacon filter / device power command the
    /// current policy still needs (mvm `iwl_mvm_power_update_mac`, mld
    /// `iwl_mld_update_mac_power` + `iwl_mld_enable_beacon_filter`).
    pub(super) async fn service_power_save(
        &mut self,
        hw: &mut Hardware,
    ) -> Result<(), &'static str> {
        let Some(ps) = self.ps.as_mut() else {
            return Ok(());
        };
        while let Some(command) = ps.next() {
            let receipt = hw
                .command(command.group, command.command, &command.body)
                .await;
            ps.complete(receipt.is_ok());
            receipt?;
        }
        Ok(())
    }
}
