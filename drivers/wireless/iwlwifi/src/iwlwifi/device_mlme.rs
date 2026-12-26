// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Userspace MLME of the Gen3 device (`supports_userspace_mlme`):
//! NL80211_CMD_AUTHENTICATE / ASSOCIATE / DEAUTHENTICATE / DISASSOCIATE as
//! mac80211 mlme.c runs them over mld/mvm. The authentication state
//! (`ifmgd->auth_data`) is a prepared native owner (connection_mlme.rs)
//! held between calls; ASSOCIATE completes it into the station Connection
//! with the supplicant's security (external_sme.rs), so keys, the port and
//! control-port frames follow the external-supplicant path.
use super::super::connection::{
    userspace::{self, AuthFrame, AuthOutcome},
    AuthMethod, Connection, Prepared,
};
use super::*;
use narf_wireless::{MlmeAssocRequest, MlmeAuthRequest};

/// `IEEE80211_AUTH_WAIT_ASSOC`: an authenticated state waits this long for
/// ASSOCIATE.
const WAIT_ASSOC_MS: u64 = 5000;
/// `IEEE80211_AUTH_WAIT_SAE_RETRY`: an SAE exchange waits this long for the
/// next AUTHENTICATE.
const WAIT_SAE_MS: u64 = 2000;
/// `prepare_links` arms 10.24 s of session protection; the authentication
/// state never outlives it.
const SESSION_MS: u64 = 10_000;
/// `WLAN_REASON_UNSPECIFIED`.
const REASON_UNSPECIFIED: u16 = 1;

/// `Device::mlme_link`: how the current carrier's loss is reported.
pub(super) const LINK_CONNECT: u8 = 0;
/// A userspace-SME association: a local deauthentication.
pub(super) const LINK_MLME: u8 = 1;
/// A userspace request is ending it and reports the frame itself.
pub(super) const LINK_LEAVING: u8 = 2;

/// `ifmgd->auth_data`.
pub(super) struct Pending {
    prepared: Box<Prepared>,
    frequency_mhz: u32,
    /// `auth_data->done` (`ieee80211_mark_sta_auth`).
    done: bool,
    /// `auth_data->timeout`.
    deadline: narf_time::Deadline,
    session: narf_time::Deadline,
    /// The device generation the state was prepared in.
    epoch: u64,
}

impl Pending {
    pub(super) fn expired(&self) -> bool {
        self.deadline.expired() || self.session.expired()
    }
    fn matches(&self, peer: [u8; 6], frequency_mhz: u32) -> bool {
        self.prepared.bssid() == peer && self.frequency_mhz == frequency_mhz && !self.expired()
    }
}

impl Device {
    /// The station supports userspace MLME: a non-MLO wiphy (nl80211 has no
    /// MLO AUTHENTICATE/ASSOCIATE here, so an MLO-capable wiphy keeps the
    /// in-driver CONNECT path that requests further links).
    pub(super) fn mlme_capable(&self) -> bool {
        !self.phy.eht
    }

    /// The carrier went down. A userspace-SME association reports a local
    /// deauthentication (`ieee80211_report_disconnect`: DEAUTHENTICATE then
    /// DISCONNECT) unless the userspace request ending it reports its own
    /// frame; a CONNECT association reports DISCONNECT.
    pub(super) fn report_link_down(&self, bssid: Option<[u8; 6]>) {
        match (self.mlme_link.swap(LINK_CONNECT, Ordering::AcqRel), bssid) {
            (LINK_LEAVING, _) => {}
            (LINK_MLME, Some(bssid)) => {
                let frame = userspace::leave_frame(0xc0, bssid, self.mac, REASON_UNSPECIFIED);
                narf_wireless::nl80211::notify_mlme_disconnect(self.name(), &frame, self.mac);
            }
            _ => narf_wireless::nl80211::notify_disconnect(self.name(), REASON_UNSPECIFIED, false),
        }
    }

    /// Destroy the authentication state (`ieee80211_destroy_auth_data`):
    /// the partially configured owner is stopped and repaired.
    pub(super) async fn drop_pending(&self, state: &mut State) {
        if state.mlme.take().is_some() {
            self.stop_locked(state).await;
        }
    }

    /// `ieee80211_mgd_auth`.
    pub(super) async fn mlme_auth(&self, req: MlmeAuthRequest) -> Result<Vec<u8>, WirelessError> {
        if self.current_iftype() != 2 || !self.mlme_capable() {
            return Err(WirelessError::NotSupported);
        }
        let frame = AuthFrame::from_request(req.auth_type, &req.auth_data, &req.ie)
            .ok_or(WirelessError::NotSupported)?;
        if req.ssid.len() > 32 || req.peer[0] & 1 != 0 || req.peer == [0; 6] {
            return Err(WirelessError::InvalidArgs);
        }
        // An association with another AP ends first, without a frame on air
        // (`ieee80211_set_disassoc(.., tx = false)`), reported as a local
        // deauthentication.
        if let Some(current) = self.connected_bssid() {
            self.mlme_leave(current, REASON_UNSPECIFIED, 0xc0, false)
                .await?;
        }
        let domain = self
            .policy
            .request_snapshot()
            .map_err(|_| WirelessError::HardwareError)?;
        self.finish_control().await;
        if self.closing.load(Ordering::Acquire) {
            return Err(WirelessError::Busy);
        }
        let mut state = self.state.lock().await;
        if state.hardware.p2p_started() || state.scheduled.is_some() || state.ap.is_some() {
            return Err(WirelessError::Busy);
        }
        // Another AP, or a state past its timeout, is destroyed; the same
        // AP continues (SAE confirm, a new attempt) on the prepared owner.
        let resume = state.mlme.as_ref().is_some_and(|pending| {
            pending.matches(req.peer, req.frequency_mhz)
                && pending.epoch == self.generation.load(Ordering::Acquire)
                && !state.needs_reset
        });
        if !resume {
            self.drop_pending(&mut state).await;
            self.prepare_pending(&mut state, &req, domain.as_ref())
                .await?;
        }
        let State { mlme, hardware, .. } = state.as_mut();
        let pending = mlme.as_mut().ok_or(WirelessError::HardwareError)?;
        pending.done = false;
        let result =
            crate::future_heap::build(|| pending.prepared.mlme_authenticate(hardware, &frame))
                .await;
        match result {
            Ok(Some((response, outcome))) => {
                match outcome {
                    AuthOutcome::Authenticated => {
                        pending.done = true;
                        pending.deadline = narf_time::Deadline::after_ms(WAIT_ASSOC_MS);
                    }
                    AuthOutcome::Continue => {
                        pending.deadline = narf_time::Deadline::after_ms(WAIT_SAE_MS);
                    }
                    AuthOutcome::Denied => self.drop_pending(&mut state).await,
                }
                Ok(response)
            }
            // cfg80211_auth_timeout.
            Ok(None) => {
                self.drop_pending(&mut state).await;
                Err(WirelessError::Timeout)
            }
            Err(error) => {
                log_mlme("authentication", error);
                self.drop_pending(&mut state).await;
                Err(WirelessError::HardwareError)
            }
        }
    }

    /// `ieee80211_prep_connection` for a new authentication state.
    async fn prepare_pending(
        &self,
        state: &mut State,
        req: &MlmeAuthRequest,
        domain: &narf_wireless::reg::RegulatoryDomain,
    ) -> Result<(), WirelessError> {
        if state.needs_reset
            || state.hardware.is_failed()
            || state
                .connection
                .as_ref()
                .is_some_and(|connection| !connection.authorized)
        {
            self.recover(state).await?;
            if self.closing.load(Ordering::Acquire) {
                return Err(WirelessError::Busy);
            }
        }
        if state.connection.is_some() || state.scheduled.is_some() {
            return Err(WirelessError::Busy);
        }
        let epoch = self.generation.load(Ordering::Acquire);
        self.source
            .invoke(|| Ok(()))
            .map_err(|_| WirelessError::HardwareError)?;
        let beacon = state
            .beacons
            .iter()
            .find(|b| {
                b.bssid == req.peer
                    && (req.ssid.is_empty() || b.ssid == req.ssid)
                    && super::super::native_band::Channel::from_frequency(
                        b.channel,
                        req.frequency_mhz,
                    ) == Some(super::super::native_band::Channel {
                        band: b.band,
                        number: b.channel,
                    })
            })
            .cloned()
            .ok_or(WirelessError::InvalidArgs)?;
        if beacon.band == super::super::native_band::Band::Six {
            // The 6 GHz owner admits SAE-H2E from the in-driver SME only.
            return Err(WirelessError::NotSupported);
        }
        // A cancelled exchange leaves this set: the pump repairs it.
        state.needs_reset = true;
        state.stop_completed = false;
        state
            .hardware
            .install_rf_policy(super::super::mld_policy::Authority::Transaction(
                self.policy
                    .transaction(domain)
                    .map_err(|_| WirelessError::HardwareError)?,
            ))
            .map_err(|_| WirelessError::HardwareError)?;
        state
            .hardware
            .set_user_power_save(self.power_save.load(Ordering::Acquire));
        state.hardware.set_user_tx_power(self.user_tx_limit());
        let auth = userspace::provisional_auth();
        let prepared = crate::future_heap::build(|| {
            Connection::prepare_links(
                &mut state.hardware,
                self.mac,
                beacon,
                &auth,
                self.tx_chains,
                self.phy,
                None,
                domain,
                None,
                &[],
            )
        })
        .await;
        match prepared {
            Ok(prepared) => {
                state.mlme = Some(Box::new(Pending {
                    prepared,
                    frequency_mhz: req.frequency_mhz,
                    done: false,
                    deadline: narf_time::Deadline::after_ms(SESSION_MS),
                    session: narf_time::Deadline::after_ms(SESSION_MS),
                    epoch,
                }));
                state.needs_reset = false;
                Ok(())
            }
            Err(error) => {
                log_mlme("preparation", error);
                self.stop_locked(state).await;
                Err(WirelessError::HardwareError)
            }
        }
    }

    /// `ieee80211_mgd_assoc` on the authenticated state.
    pub(super) async fn mlme_assoc(&self, req: MlmeAssocRequest) -> Result<Vec<u8>, WirelessError> {
        if self.current_iftype() != 2 || !self.mlme_capable() {
            return Err(WirelessError::NotSupported);
        }
        let security = narf_wireless::ExternalSecurity {
            use_mfp: req.use_mfp,
            privacy: req.privacy,
            control_port: req.control_port,
        };
        let (auth, extra) =
            userspace::assoc_auth(security, &req.ie).map_err(|_| WirelessError::InvalidArgs)?;
        // A current association ends first (`ieee80211_mgd_assoc`), without
        // a frame on air; a Reassociation Request still names it.
        if let Some(current) = self.connected_bssid() {
            self.mlme_leave(current, REASON_UNSPECIFIED, 0xc0, false)
                .await?;
        }
        let domain = self
            .policy
            .request_snapshot()
            .map_err(|_| WirelessError::HardwareError)?;
        self.finish_control().await;
        if self.closing.load(Ordering::Acquire) {
            return Err(WirelessError::Busy);
        }
        let mut state = self.state.lock().await;
        let current = state.mlme.as_ref().is_some_and(|pending| {
            pending.done
                && pending.matches(req.peer, req.frequency_mhz)
                && pending.epoch == self.generation.load(Ordering::Acquire)
                && !state.needs_reset
        });
        if !current {
            // mac80211 would prepare anew; userspace authenticates first.
            self.drop_pending(&mut state).await;
            return Err(WirelessError::InvalidArgs);
        }
        // A TKIP/WEP association needs the legacy PHY (ieee80211_mgd_assoc
        // re-preps; this owner prepared at AUTHENTICATE).
        if matches!(&auth, AuthMethod::External(join) if join.legacy())
            && !state.mlme.as_ref().unwrap().prepared.legacy_phy()
        {
            return Err(WirelessError::NotSupported);
        }
        let epoch = self.generation.load(Ordering::Acquire);
        let mut prepared = state.mlme.take().unwrap().prepared;
        let control_port = match &auth {
            AuthMethod::External(join) => Some(join.security.control_port),
            _ => None,
        };
        prepared.adopt_mlme(&auth);
        // Cancellation leaves this set: the pump repairs the owner.
        state.needs_reset = true;
        let (local, bssid) = (prepared.local(), prepared.bssid());
        let subtype = if req.prev_bssid.is_some() { 0x30 } else { 0x10 };
        let mut reply = None;
        for _ in 0..userspace::MAX_TRIES {
            let result = crate::future_heap::build(|| {
                prepared.request_association(&mut state.hardware, &auth, req.prev_bssid, &extra)
            })
            .await;
            match result {
                Ok(body) => {
                    reply = Some(body);
                    break;
                }
                Err(userspace::TIMED_OUT) => {}
                Err(error) => {
                    log_mlme("association", error);
                    self.stop_locked(&mut state).await;
                    return Err(WirelessError::HardwareError);
                }
            }
        }
        let Some(reply) = reply else {
            self.stop_locked(&mut state).await;
            return Err(WirelessError::Timeout);
        };
        let frame = userspace::received_frame(subtype, local, bssid, &reply);
        let aid = match super::super::mlme::AssocResponseFields::decode(&reply) {
            Some(response) if response.is_success() && (1..=2007).contains(&response.aid) => {
                response.aid
            }
            // Rejected (the status reaches userspace in the frame).
            _ => {
                self.stop_locked(&mut state).await;
                return Ok(frame);
            }
        };
        let result = crate::future_heap::build(|| {
            Connection::complete_association(
                prepared,
                &mut state.hardware,
                &reply,
                aid,
                &auth,
                domain.as_ref(),
                &[],
            )
        })
        .await;
        let connection = match result {
            Ok(connection) => connection,
            Err(error) => {
                log_mlme("association completion", error);
                self.stop_locked(&mut state).await;
                return Err(WirelessError::HardwareError);
            }
        };
        if let Some(port) = &control_port {
            self.external.begin(bssid, port);
        }
        state.connection = Some(*connection);
        if self.install_station_policy(&mut state).is_err() {
            self.stop_locked(&mut state).await;
            return Err(WirelessError::HardwareError);
        }
        state.needs_reset = false;
        self.mlme_link.store(LINK_MLME, Ordering::Release);
        let result = self
            .publish_link(bssid, epoch)
            .and_then(|()| self.refresh_receive_ipc(&mut state));
        if result.is_err() {
            if self.healthy_close_pending(&state) {
                state.connection.as_mut().unwrap().authorized = false;
            } else {
                self.stop_locked(&mut state).await;
            }
            return Err(WirelessError::HardwareError);
        }
        Ok(frame)
    }

    /// `ieee80211_mgd_deauth` / `ieee80211_mgd_disassoc`: `subtype` 0xc0 or
    /// 0xa0, sent unless `tx` is false (`local_state_change`, or the
    /// implicit leave of a new authentication). The frame is reported as
    /// `cfg80211_tx_mlme_mgmt` does: DEAUTHENTICATE/DISASSOCIATE, plus
    /// DISCONNECT for a current association.
    pub(super) async fn mlme_leave(
        &self,
        peer: [u8; 6],
        reason: u16,
        subtype: u8,
        tx: bool,
    ) -> Result<Vec<u8>, WirelessError> {
        let frame = userspace::leave_frame(subtype, peer, self.mac, reason);
        if self.connected_bssid() != Some(peer) {
            let mut state = self.state.lock().await;
            let pending = state
                .mlme
                .as_ref()
                .is_some_and(|pending| pending.prepared.bssid() == peer);
            if !pending || subtype != 0xc0 {
                return Err(WirelessError::InvalidArgs);
            }
            if tx {
                let State { mlme, hardware, .. } = state.as_mut();
                if let Some(pending) = mlme.as_mut() {
                    pending.prepared.send_leave(hardware, &frame).await;
                }
            }
            self.drop_pending(&mut state).await;
            drop(state);
            narf_wireless::nl80211::notify_mlme_frame(self.name(), &frame);
            return Ok(frame);
        }
        self.mlme_link.store(LINK_LEAVING, Ordering::Release);
        self.closing.store(true, Ordering::Release);
        self.set_link(false);
        self.finish_control().await;
        let mut state = self.state.lock().await;
        let result = if self.closing.load(Ordering::Acquire) {
            if let Some(connection) = state.connection.as_mut() {
                connection.set_leave(tx.then_some((subtype, reason)));
            }
            self.close_locked(&mut state).await
        } else {
            Ok(())
        };
        drop(state);
        narf_wireless::nl80211::notify_mlme_disconnect(self.name(), &frame, self.mac);
        result.map(|()| frame)
    }
}

fn log_mlme(step: &str, error: &str) {
    use core::fmt::Write;
    let _ = writeln!(
        narf_console::Writer,
        "iwlwifi: userspace MLME {step} failed: {error}"
    );
}
