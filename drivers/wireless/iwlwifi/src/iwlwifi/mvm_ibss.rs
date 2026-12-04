// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! API77 (AX200/AX201) NL80211_IFTYPE_ADHOC owner. Linux mvm drives an
//! IBSS through mvm/mld-mac80211.c `iwl_mvm_mld_start_ibss` ->
//! `iwl_mvm_mld_start_ap_ibss` (beacon template, link update, multicast and
//! broadcast stations), with the MAC from mvm/mld-mac.c
//! `iwl_mvm_mld_mac_ctxt_cmd_ibss`, the link `ibss_bssid_addr` from
//! mvm/link.c, the BSSID broadcast station of mvm/mld-sta.c
//! `iwl_mvm_mld_add_bcast_sta` and peers from mvm/sta.c `iwl_mvm_add_sta`.
//! The API77 tables speak the MLD-API MAC/LINK commands with the legacy
//! ADD_STA/PHY commands, exactly as the retained AP owner (mvm_ap.rs)
//! does, so the shared `ibss_session` owner runs over the API77 adapter.
//! What differs is emission: an IBSS beacons autonomously, so it needs its
//! own role-qualified power plan (§3.11, `Emission::Ibss`) and emission
//! program, prepared here as `ap_prepare` prepares the AP's. Teardown is
//! the AP owner's bounded transport stop.
use super::super::{
    ibss_session::{self, Session},
    mld_policy::{self, Authority, Program},
    native_band::{Band, Channel},
};
use super::{ap_power, power::TxPowerSource, Owner, Phase};
use alloc::boxed::Box;
use narf_wireless::ibss::{self, Bss, Frame, IbssParams};

impl Owner {
    /// The IBSS owner drives exactly the retained API77 AP consumers.
    pub(in crate::iwlwifi) fn ibss_capable(&self) -> bool {
        self.ap_capable()
    }

    /// The signed tag12 request for this owner's IBSS program.
    pub(in crate::iwlwifi) fn ibss_power_request(
        &mut self,
    ) -> Result<super::power::PowerRequest, &'static str> {
        if !self.ibss_capable() {
            return Err("MVM IBSS lacks its legacy AP command consumers");
        }
        self.transmit_power_request_for(super::power::Emission::Ibss)
    }

    /// `ieee80211_sta_find_ibss` over this owner's scan cache: the first
    /// selectable IBSS on an NVM legacy channel.
    pub(in crate::iwlwifi) fn ibss_find(&self, params: &IbssParams) -> Option<(Frame, u32)> {
        let nvm = self.nvm.as_ref()?;
        self.beacons.iter().find_map(|beacon| {
            let frequency = Channel::legacy(beacon.channel)
                .filter(|c| c.band == beacon.band && nvm.channels.contains(&c.number))?
                .frequency();
            let frame = ibss_session::cached_frame(beacon);
            ibss::selectable(params, &frame, frequency).then_some((frame, frequency))
        })
    }

    /// `drv_join_ibss` for the API77 owner: the IBSS power plan and
    /// emission program (host `cfg80211_reg_can_beacon`, then the firmware
    /// MCC VALID/ACTIVE without RADAR, plus NVM_CHANNEL_IBSS on a non-LAR
    /// map), the inactive MAC/link/DQA setup the shared owner replaces, then
    /// [`Session::start_native`]. A failure leaves the owner failed for the
    /// transport stop.
    pub(in crate::iwlwifi) async fn ibss_prepare(
        &mut self,
        params: IbssParams,
        bss: Bss,
        policy: &mld_policy::Source,
        source: TxPowerSource,
        now_ms: u64,
    ) -> Result<Box<Session>, &'static str> {
        if self.phase != Phase::Configured
            || self.hardware.is_failed()
            || !self.ibss_capable()
            || self.peer.is_some()
            || self.management_queue.is_some()
            || self.power.prepared.is_some()
            || self.channel.current.is_some()
        {
            return Err("MVM IBSS requires its original idle legacy20 owner");
        }
        let own = self.mac.ok_or("MVM IBSS original MAC unavailable")?;
        let nvm = self
            .nvm
            .as_ref()
            .ok_or("MVM IBSS original NVM unavailable")?;
        let number =
            ibss::channel_number(bss.frequency_mhz).ok_or("MVM IBSS frequency has no channel")?;
        if !nvm.channels.contains(&number)
            || Channel::legacy(number).is_none_or(|c| c.band == Band::Six)
        {
            return Err("MVM IBSS channel absent from actual NVM");
        }
        let chains = nvm.tx_chains;
        // BEACON_NOTIFICATION v6 with IWL_UCODE_TLV_API_SHORT_BEACON_NOTIF
        // (mvm `iwl_mvm_is_short_beacon_notif_supported`), else v5.
        let short_beacon_notif = super::super::parse_ucode(&self.firmware)
            .is_ok_and(|parsed| parsed.api.api_changes[1] & (1 << 16) != 0);
        let domain = policy.snapshot()?;
        if let Some(binding) = source.binding() {
            if self.ibss_power_request()?.binding != binding {
                return Err("MVM IBSS supplied qualification binding is stale");
            }
        }
        let power = Box::new(ap_power::Plan::new_ibss(source, own, number, &domain)?);
        self.validate_scan_profile()?;
        self.phase = Phase::PreparingIbss;
        let result = async {
            self.hardware.clear_rf_policy();
            let transaction = policy
                .transaction(&domain)?
                .with_mvm_ibss(power.fence.clone())?;
            self.hardware
                .install_rf_policy(Authority::Transaction(transaction))?;
            // Actual inactive MAC/link/DQA/awake setup, without SCAN_REQ.
            crate::future_heap::build(|| self.prepare_scan()).await?;
            let (mcc, non_lar) = self.monitor_mcc().await?;
            let validity = self.hardware.rf_policy_validity()?;
            let program = Program::new_mvm_ibss(
                &domain,
                mcc,
                number,
                power.fence.clone(),
                non_lar,
                validity,
            )?;
            self.hardware
                .install_rf_policy(Authority::Station(policy.bind(program.clone())?))?;
            crate::future_heap::build(|| {
                Session::start_native(
                    &mut self.hardware,
                    params,
                    bss,
                    own,
                    chains,
                    program,
                    Some(power),
                    short_beacon_notif,
                    now_ms,
                )
            })
            .await
            .map(Box::new)
        }
        .await;
        match result {
            Ok(session) => {
                self.phase = Phase::IbssActive;
                Ok(session)
            }
            Err(error) => {
                self.station_fail();
                Err(error)
            }
        }
    }

    /// `drv_leave_ibss`: the bounded transport stop that retires every IBSS
    /// context, as the AP owner's `ap_stop` does.
    pub(in crate::iwlwifi) async fn ibss_stop(&mut self) -> Result<(), &'static str> {
        self.hardware.clear_rf_policy();
        self.station_fail();
        self.suspend_transport().await
    }
}

#[cfg(feature = "kernel-test")]
#[path = "mvm_ibss_tests.rs"]
mod tests;
