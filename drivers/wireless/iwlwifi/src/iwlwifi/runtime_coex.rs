// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The transport's BT coexistence owner (coex.rs): `BT_CONFIG` at firmware
//! start, notification intake on the receive path, the station links'
//! inputs and, before AX210, the `BT_COEX_CI` / `BT_COEX_UPDATE_REDUCED_TXP`
//! commands. The state lives in the boxed platform owner (runtime_thermal.rs).
use super::super::coex::{self, Family};
use super::*;

impl Hardware {
    fn coex_family(&self) -> Family {
        match self.format {
            rx_rfh::CompletionFormat::Qu => Family::Mvm22000,
            rx_rfh::CompletionFormat::Ax210 => Family::MvmAx210,
            rx_rfh::CompletionFormat::Bz => Family::Mld,
        }
    }

    fn coex_owner(&mut self) -> &mut coex::Device {
        let family = self.coex_family();
        let schema2 = self.platform_facts.capa(coex::CAPA_COEX_SCHEMA_2);
        let platform = self.thermal.get_or_insert_with(Default::default);
        platform
            .coex
            .get_or_insert_with(|| alloc::boxed::Box::new(coex::Device::new(family, schema2)))
    }

    fn coex_state(&self) -> Option<&coex::Device> {
        self.thermal.as_ref()?.coex.as_deref()
    }

    /// `iwl_m{vm,ld}_send_bt_init_conf`: `BT_CONFIG`, then mvm forgets the
    /// last notification and channel-inhibition command.
    pub(in crate::iwlwifi) async fn send_bt_init_conf(&mut self) -> Result<(), &'static str> {
        let body = coex::init_conf(
            self.coex_family(),
            self.platform_facts.capa(coex::CAPA_BT_MPLUT_SUPPORT),
        );
        let (group, command) = coex::BT_CONFIG;
        self.command(group, command, &body).await?;
        let (family, schema2) = (
            self.coex_family(),
            self.platform_facts.capa(coex::CAPA_COEX_SCHEMA_2),
        );
        let owner = self.coex_owner();
        owner.family = family;
        owner.schema2 = schema2;
        owner.init_conf();
        Ok(())
    }

    /// The op-mode's BT notification, consumed on the receive path: mvm
    /// `BT_PROFILE_NOTIFICATION` (at least the 40-byte structure) and mld
    /// `BT_COEX_GROUP` `PROFILE_NOTIF` in the advertised version 1 only
    /// (`iwl_mld_notif_is_valid`). An invalid one is dropped, as Linux does.
    pub(super) fn coex_notification(&mut self, packet: &Packet) -> bool {
        let key = (packet.header.group_id, packet.header.cmd);
        if self.coex_family() == Family::Mld {
            if key != coex::PROFILE_NOTIF {
                return false;
            }
            let (group, command) = coex::PROFILE_NOTIF;
            if self.version(group, command).map(|v| v.1) == Some(1) {
                if let Some(active) = coex::mld_bt_active(&packet.payload) {
                    self.coex_owner().mld_notif(active);
                }
            }
            return true;
        }
        if key != coex::BT_PROFILE_NOTIFICATION {
            return false;
        }
        if let Some(profile) = coex::Profile::parse(&packet.payload) {
            self.coex_owner().old_notif(profile);
        }
        true
    }

    /// The station link (`None` without an association) for
    /// `iwl_mvm_bt_coex_vif_change`, and its `IWL_MVM_SMPS_REQ_BT_COEX`
    /// request.
    pub(in crate::iwlwifi) fn coex_station(
        &mut self,
        link: Option<coex::Link>,
    ) -> super::super::smps::Mode {
        let owner = self.coex_owner();
        owner.station(link);
        link.map_or(super::super::smps::Mode::Automatic, |link| {
            owner.smps(&link)
        })
    }

    /// The station link's averaged beacon signal (mvm/rx.c
    /// `iwl_mvm_update_link_sig`), the input of reduced TX power.
    pub(in crate::iwlwifi) fn coex_signal(&mut self, sig: i32) {
        if self.coex_state().is_some() {
            self.coex_owner().signal(sig);
        }
    }

    /// mld `bt_is_active`, the BT input of EMLSR link grading
    /// (`iwl_mld_emlsr_disallowed_with_link`) and exit.
    pub(in crate::iwlwifi) fn bt_active(&self) -> bool {
        self.coex_state().is_some_and(|coex| coex.bt_active)
    }

    /// A coexistence command waits for running firmware.
    pub(in crate::iwlwifi) fn coex_pending(&self) -> bool {
        self.armed && !self.failed && self.coex_state().is_some_and(coex::Device::pending)
    }

    /// The pending `BT_COEX_CI` (sync in Linux; a failure is only logged and
    /// still recorded as `last_bt_ci_cmd`), then the station's
    /// `BT_COEX_UPDATE_REDUCED_TXP` (`CMD_ASYNC`). Linux sends both in their
    /// only layout, without a version lookup.
    pub(in crate::iwlwifi) async fn service_coex(&mut self) -> Result<(), &'static str> {
        if !self.coex_pending() {
            return Ok(());
        }
        if let Some(ci) = self.coex_state().and_then(|coex| coex.pending_ci) {
            let (group, command) = coex::BT_COEX_CI;
            self.command(group, command, &ci.encode()).await?;
            self.coex_owner().ci_sent(ci);
        }
        let reduced = self.coex_state().and_then(|coex| {
            let link = coex.station?;
            Some((link.sta_id, coex.txp.pending?))
        });
        if let Some((sta_id, enable)) = reduced {
            let (group, command) = coex::BT_COEX_UPDATE_REDUCED_TXP;
            self.command(group, command, &coex::ReducedTxp::command(sta_id, enable))
                .await?;
            self.coex_owner().txp.sent(enable);
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "runtime_coex_tests.rs"]
mod tests;
