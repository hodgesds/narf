// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The nl80211 user TX power limit on the API77 station link (AX200/AX201):
//! mac80211 `ieee80211_set_tx_power` sets `user_power_level`,
//! `__ieee80211_recalc_txpower` makes `bss_conf.txpower` the minimum of the
//! channel, user and AP levels, and BSS_CHANGED_TXPOWER sends it through
//! mvm/mac80211.c `iwl_mvm_set_tx_power` (REDUCE_TX_POWER SET_LINK, 1/8 dBm,
//! `IWL_DEV_MAX_TX_POWER` at the NVM ceiling). Here the user level is a
//! further minimum on the station's link power (Linux or signed source
//! alike, whose maximum/gain semantics stay in `current_power`), applied at
//! preparation and re-sent by the maintenance worker when it changes.
use super::*;

impl Owner {
    /// Record the user limit (`None`: AUTOMATIC); a change is applied by
    /// [`Self::station_needs_security`]'s maintenance.
    pub(in crate::iwlwifi) fn station_set_tx_power_limit(&mut self, limit: Option<i8>) {
        self.hardware.set_user_tx_power(limit);
    }

    /// The link power to program for `planned` (1/8 dBm): bounded by the
    /// user level.
    pub(super) fn user_bounded_power(&self, planned: i16) -> i16 {
        user_bounded(planned, self.hardware.user_tx_power())
    }

    /// A user-limit change waits for the associated station link.
    pub(in crate::iwlwifi) fn user_tx_power_pending(&self) -> bool {
        self.phase == Phase::DataPrepared && self.hardware.user_tx_power_pending()
    }

    /// The station link's programmed power in dBm (`ieee80211_get_tx_power`).
    pub(in crate::iwlwifi) fn station_tx_power_dbm(&self) -> Option<i32> {
        if self.phase != Phase::DataPrepared {
            return None;
        }
        let applied = self.power.prepared.as_ref()?.applied?;
        Some(i32::from(applied.min(LINUX_MAX_EIGHTH_DBM)) / 8)
    }

    /// BSS_CHANGED_TXPOWER: re-send SET_LINK when the bounded power differs
    /// from the acknowledged one.
    pub(in crate::iwlwifi) async fn service_user_tx_power(
        &mut self,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        if !self.user_tx_power_pending() || !self.hardware.take_user_tx_power_pending() {
            return Ok(());
        }
        let domain = policy()?;
        let desired = self.user_bounded_power(self.current_power(&domain)?);
        let prepared = self
            .power
            .prepared
            .as_ref()
            .ok_or("MVM user TX power without a power owner")?;
        if prepared.applied == Some(desired) {
            return Ok(());
        }
        let link = prepared.link_command(desired);
        self.check_link_power(&domain)?;
        let reply = self
            .qualified_link_command(1, REDUCE_TX_POWER, &link, policy)
            .await?;
        if !reply.is_empty() {
            return Err("invalid MVM link power command receipt");
        }
        if let Some(prepared) = self.power.prepared.as_mut() {
            prepared.applied = Some(desired);
        }
        Ok(())
    }
}

impl Prepared {
    /// The AP/GO role's first SET_LINK power (mvm_ap_power.rs): `planned`
    /// bounded by the user level, as `bss_conf.txpower` for an AP.
    pub(in crate::iwlwifi) fn ap_user_power(planned: i16, user: Option<i8>) -> i16 {
        user_bounded(planned, user)
    }
    /// The AP/GO link's SET_LINK after a user-level change: its
    /// acknowledged (host-qualified) power bounded by the new level.
    pub(in crate::iwlwifi) fn ap_user_link(&self, user: Option<i8>) -> Option<[u8; 44]> {
        self.applied
            .map(|planned| self.link_command(user_bounded(planned, user)))
    }
}

/// `planned` (1/8 dBm) bounded by the user level in dBm.
pub(super) fn user_bounded(planned: i16, user: Option<i8>) -> i16 {
    user.map_or(planned, |dbm| planned.min(i16::from(dbm) * 8))
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "mvm_txpower_tests.rs"]
mod tests;
