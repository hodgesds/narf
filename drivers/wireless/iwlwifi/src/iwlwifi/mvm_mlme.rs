// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Userspace MLME of the Gen2 (AX200/AX201, API77) station owner
//! (`NL80211_CMD_AUTHENTICATE` / `ASSOCIATE`). mac80211 mlme.c drives mvm:
//! `ieee80211_mgd_auth` → `ieee80211_prep_connection` (PHY context, the AP
//! station added in NONE by `iwl_mvm_mac_sta_state`, `drv_mgd_prepare_tx`)
//! and `ieee80211_auth` → `ieee80211_send_auth`, `ieee80211_rx_mgmt_auth`
//! for the response, then `ieee80211_mgd_assoc` → `ieee80211_do_assoc` with
//! the supplicant's elements and `ieee80211_assoc_success`. Here
//! `Owner::station_prepare` (without a security check) is the prep and the
//! owner stays at `LinkActive` between calls; one AUTHENTICATE is
//! [`Owner::mlme_authenticate_using`]; ASSOCIATE is
//! [`Owner::mlme_associate_using`] through the shared plan, which skips its
//! own authentication (`JoinPlan::authenticated_externally`), then
//! [`Owner::mlme_complete_using`] (data owner, external RSNA). Frames and
//! response classification are the Gen3 ones (connection_mlme.rs).
use super::super::connection::userspace::{self, AuthFrame, AuthOutcome};
use super::super::frame_api;
use super::{Owner, Phase};
use crate::future_heap;
use alloc::vec::Vec;
use narf_wireless::{
    association::{Bss, SecurityMode},
    reg::RegulatoryDomain,
    ExternalSecurity,
};

impl Owner {
    /// The AP and channel of the prepared authentication state.
    pub(in crate::iwlwifi) fn mlme_target(&self) -> Option<([u8; 6], u8)> {
        self.prepared_active_link()
            .map(|link| (link.bssid, link.channel))
    }

    /// The prepared BSS and its beacon timing (interval, DTIM period).
    fn mlme_bss(&self) -> Result<(Bss, u16, u8), &'static str> {
        let (bssid, channel) = self
            .mlme_target()
            .ok_or("association requires active link")?;
        let beacon = self
            .beacons
            .iter()
            .find(|b| b.bssid == bssid && b.channel == channel)
            .ok_or("association BSS missing")?;
        if beacon.interval == 0 {
            return Err("association beacon interval missing");
        }
        let bss = Bss {
            bssid,
            ssid: beacon.ssid.clone(),
            channel,
            band: None,
            signal_dbm: None,
            capability: beacon.capabilities,
            beacon_interval: beacon.interval,
            information_elements: beacon.information_elements.clone(),
        };
        Ok((bss, beacon.interval, beacon.dtim.max(1)))
    }

    /// The ASSOCIATE's plan admission before any frame: an invalid request
    /// leaves the authentication state as it was.
    pub(in crate::iwlwifi) fn mlme_check(
        &self,
        ssid: &[u8],
        security: SecurityMode,
        elements: &[u8],
    ) -> Result<(), &'static str> {
        let (bss, _, _) = self.mlme_bss()?;
        self.station_plan(
            &bss,
            ssid,
            security,
            elements,
            self.power.phy.offered.is_some(),
        )
        .map(|_| ())
    }

    /// The prepared offer runs without HT/VHT/HE, so a TKIP/WEP ASSOCIATE
    /// can follow (mac80211 re-preps a WEP/TKIP connection in legacy mode,
    /// which this owner does not do after AUTHENTICATE).
    pub(in crate::iwlwifi) fn mlme_admits(&self, security: SecurityMode, elements: &[u8]) -> bool {
        self.power.phy.offered.is_none() || !self.external_legacy(security, elements)
    }

    fn mlme_sequence(&mut self) -> Result<u16, &'static str> {
        let mlme = &mut self
            .power
            .prepared
            .as_mut()
            .ok_or("MVM MLME power owner absent")?
            .mlme;
        let sequence = mlme.sequence;
        mlme.sequence = sequence.wrapping_add(1) & 4095;
        Ok(sequence)
    }

    /// One AUTHENTICATE (`ieee80211_auth`): `frame` up to
    /// `IEEE80211_AUTH_MAX_TRIES` times, each waiting for the response it
    /// expects (`ieee80211_rx_mgmt_auth`). The peer is TX-enabled only
    /// around the exchange, as for the in-driver open-system exchange
    /// (mvm_auth.rs). Returns the received frame and its meaning, or `None`
    /// when every try timed out (`cfg80211_auth_timeout`); the owner is
    /// back at `LinkActive` either way.
    pub(in crate::iwlwifi) async fn mlme_authenticate_using(
        &mut self,
        frame: &AuthFrame,
        mut policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
    ) -> Result<Option<(Vec<u8>, AuthOutcome)>, &'static str> {
        let body = frame.body();
        let result = self
            .mlme_exchange(0xb0, &body, Some(frame), &mut policy)
            .await;
        match result {
            Ok(received) => Ok(received),
            Err(error) => {
                self.hardware.fail();
                self.phase = Phase::Failed;
                Err(error)
            }
        }
    }

    /// A Deauthentication of the authenticating AP (`ieee80211_mgd_deauth`
    /// with `auth_data`, `tx = !local_state_change`), sent best effort
    /// before `station_close` releases the prepared owner. Without current
    /// emission authority it stays local.
    pub(in crate::iwlwifi) async fn mlme_send_leave(
        &mut self,
        reason: u16,
        mut policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
    ) -> Result<(), &'static str> {
        if policy()
            .and_then(|domain| self.check_link_power(&domain))
            .is_err()
        {
            return Ok(());
        }
        let result = self
            .mlme_exchange(
                super::assoc::DEAUTHENTICATION,
                &reason.to_le_bytes(),
                None,
                &mut policy,
            )
            .await;
        match result {
            Ok(_) => Ok(()),
            Err(error) => {
                self.hardware.fail();
                self.phase = Phase::Failed;
                Err(error)
            }
        }
    }

    /// The peer enable, `subtype`/`body` transmission(s) and peer disable
    /// of one MLME management exchange from `LinkActive`. `expect` waits
    /// for and classifies the Authentication response of that request.
    async fn mlme_exchange(
        &mut self,
        subtype: u8,
        body: &[u8],
        expect: Option<&AuthFrame>,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<Option<(Vec<u8>, AuthOutcome)>, &'static str> {
        let link = self
            .prepared_active_link()
            .ok_or("MVM MLME exchange requires an active link")?;
        let queue = self
            .prepared_management_queue()
            .ok_or("missing MLME management queue")?;
        let local = self.mac.ok_or("missing MLME MAC")?;
        if !self.hardware.idle_tx_binding(queue, 0, 15)
            || self.hardware.version(1, 0x18) != Some((12, 2))
        {
            return Err("MVM MLME peer/queue no longer matches");
        }
        let beacon = self
            .beacons
            .iter()
            .find(|b| b.bssid == link.bssid && b.channel == link.channel)
            .ok_or("missing original MLME BSS")?;
        let rate = self.authentication_rate(&beacon.information_elements, link.channel)?;
        self.check_link_power(&policy()?)?;
        // Reserved before any await (mvm_auth.rs): a cancelled exchange
        // never returns to `LinkActive` while TX may be enabled.
        self.phase = Phase::Authenticating;
        if let Some((version, request)) = self.mcc_request()? {
            let reply = self
                .qualified_link_command(1, 0xc8, &request, policy)
                .await?;
            self.accept_mcc(version, &reply)?;
        }
        self.check_link_power(&policy()?)?;
        self.hardware.discard_key_transition_rx()?;
        let reply = self
            .qualified_link_command(1, 0x18, &super::auth::disable_tx(false), policy)
            .await?;
        if reply.len() != 4 || u32::from_le_bytes(reply[..4].try_into().unwrap()) & 0xff != 1 {
            return Err("MVM MLME peer-enable status failed");
        }
        let tries = if expect.is_some() {
            userspace::MAX_TRIES
        } else {
            1
        };
        let mut received = None;
        for _ in 0..tries {
            self.check_link_power(&policy()?)?;
            let sequence = self.mlme_sequence()?;
            let request = frame_api::management(subtype, local, link.bssid, sequence, body);
            match self
                .qualified_management_transmit(queue, &request, rate, policy)
                .await
            {
                Ok(()) => {}
                // No ACK is a complete receipt; the response wait decides.
                Err(error) if error == super::super::runtime::TX_FAILED => {}
                Err(error) => return Err(error),
            }
            let Some(frame) = expect else {
                break;
            };
            match self
                .authentication_response(local, link.bssid, link.channel, frame.algorithm, policy)
                .await
            {
                Ok((_, response)) => {
                    if let Some(outcome) = response
                        .get(24..)
                        .and_then(|body| userspace::classify(frame, body))
                    {
                        received = Some((response, outcome));
                        break;
                    }
                }
                Err(super::auth::AUTH_TIMED_OUT) => {}
                Err(error) => return Err(error),
            }
        }
        let reply = self
            .hardware
            .command_with_header_version(1, 0x18, &super::auth::disable_tx(true), 0)
            .await?;
        if reply.payload.len() != 4
            || u32::from_le_bytes(reply.payload[..4].try_into().unwrap()) & 0xff != 1
            || !self.hardware.idle_tx_binding(queue, 0, 15)
        {
            return Err("MVM MLME peer-disable/queue receipt failed");
        }
        self.phase = Phase::LinkActive;
        Ok(received)
    }

    /// One ASSOCIATE (`ieee80211_mgd_assoc` / `ieee80211_do_assoc`) on the
    /// authenticated owner, up to `IEEE80211_ASSOC_MAX_TRIES` requests.
    /// Returns the received (Re)Association Response and whether it
    /// accepted (the owner is then `Associated`; a refusal leaves it at
    /// `LinkActive`), or `None` when every try timed out.
    pub(in crate::iwlwifi) async fn mlme_associate_using(
        &mut self,
        ssid: &[u8],
        security: SecurityMode,
        elements: &[u8],
        prev_bssid: Option<[u8; 6]>,
        mut policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
    ) -> Result<Option<(Vec<u8>, bool)>, &'static str> {
        for _ in 0..userspace::MAX_TRIES {
            let result = future_heap::build(|| {
                self.mlme_associate_once(ssid, security, elements, prev_bssid, &mut policy)
            })
            .await;
            let accepted = match result {
                Ok(_) => true,
                Err(super::assoc::ASSOC_REJECTED) => false,
                Err(super::assoc::ASSOC_TIMED_OUT) => continue,
                Err(error) => return Err(error),
            };
            let response = self
                .power
                .prepared
                .as_mut()
                .and_then(|prepared| prepared.mlme.response.take())
                .ok_or("MVM association response missing")?;
            return Ok(Some((response, accepted)));
        }
        Ok(None)
    }

    /// The (Re)Association Request of the shared plan for the supplicant's
    /// security and elements, as `associate_elements_using` builds the
    /// CONNECT one after its own authentication.
    async fn mlme_associate_once(
        &mut self,
        ssid: &[u8],
        security: SecurityMode,
        elements: &[u8],
        prev_bssid: Option<[u8; 6]>,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<super::AssociationStatus, &'static str> {
        let queue = self
            .prepared_management_queue()
            .ok_or("association queue missing")?;
        let local = self.mac.ok_or("association MAC missing")?;
        if !self.hardware.idle_tx_binding(queue, 0, 15)
            || self.hardware.version(1, 0x18) != Some((12, 2))
            || self.hardware.version(3, 8) != Some((1, 0))
        {
            return Err("unsupported association peer/MAC API");
        }
        let (bss, interval, dtim) = self.mlme_bss()?;
        let mut plan = self.station_plan(
            &bss,
            ssid,
            security,
            elements,
            self.power.phy.offered.is_some(),
        )?;
        if prev_bssid.is_some() {
            plan.expect_reassociation();
        }
        let request = plan
            .authenticated_externally()
            .map_err(|_| "MVM userspace association plan state")?;
        let mut frame = match prev_bssid {
            Some(current) => narf_wireless::association::reassociation_request(request, current)
                .ok_or("MVM reassociation request layout")?,
            None => request.to_vec(),
        };
        if self.power.phy.offered.is_some() {
            if frame.len() + narf_wireless::wmm::INFORMATION.len() > 4096 {
                return Err("MVM WMM request extent exceeded");
            }
            frame.extend_from_slice(&narf_wireless::wmm::INFORMATION);
        }
        let sequence = self.mlme_sequence()?;
        frame[22..24].copy_from_slice(&(sequence << 4).to_le_bytes());
        // mlme.c ieee80211_add_ht_ie with the link's SMPS mode (smps.rs).
        if let Some(smps) = self.association_smps() {
            let elements = if frame[0] == 0x20 { 34 } else { 28 };
            if let Some(ies) = frame.get_mut(elements..) {
                super::super::smps::set_ht_sm_power_save(ies, smps.association_mode());
            }
        }
        let rate = self.authentication_rate(&bss.information_elements, bss.channel)?;
        self.check_link_power(&policy()?)?;
        let mlme = &mut self.power.prepared.as_mut().unwrap().mlme;
        mlme.authenticated = None;
        mlme.plan = Some(plan);
        mlme.prepared = None;
        mlme.response = None;
        self.phase = Phase::Associating;
        self.finish_association(local, queue, &frame, rate, interval, dtim, policy)
            .await
    }

    /// `ieee80211_assoc_success` onwards, as a CONNECT join ends: the data
    /// owner, the external supplicant's RSNA (keys and the port from
    /// NEW_KEY / SET_STATION, mvm_external.rs) on a protected BSS, then the
    /// authorized station's power state.
    pub(in crate::iwlwifi) async fn mlme_complete_using(
        &mut self,
        security: Option<&ExternalSecurity>,
        mut policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
    ) -> Result<(), &'static str> {
        future_heap::build(|| self.prepare_data_using(&mut policy)).await?;
        if let Some(security) = security {
            future_heap::build(|| self.secure_external_using(security, &mut policy)).await?;
        }
        if !self.data_port_using(&mut policy) {
            return Err("MVM station native controlled port not completed");
        }
        future_heap::build(|| self.authorize_power_save(&mut policy)).await
    }

    /// The leave `station_close` sends for a userspace DEAUTHENTICATE or
    /// DISASSOCIATE of the current AP (`None`: a local state change).
    pub(in crate::iwlwifi) fn set_mlme_leave(&mut self, leave: Option<(u8, u16)>) {
        if let Some(prepared) = self.power.prepared.as_mut() {
            prepared.mlme.leave = Some(leave);
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "mvm_mlme_tests.rs"]
mod tests;
