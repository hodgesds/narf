// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Userspace MLME of the Gen2 (AX200/AX201, API77) device
//! (`supports_userspace_mlme`): NL80211_CMD_AUTHENTICATE / ASSOCIATE /
//! DEAUTHENTICATE / DISASSOCIATE as mac80211 mlme.c runs them over mvm. The
//! authentication state (`ifmgd->auth_data`) is the station owner prepared
//! up to its active link (mvm_mlme.rs) and held there between calls by the
//! retained worker; ASSOCIATE completes it with the supplicant's security,
//! so keys, the port and control-port frames follow the external-supplicant
//! path (mvm_external.rs, §3.82). Timeouts and reporting follow the Gen3
//! device (device_mlme.rs).
use super::super::connection::userspace::{self, AuthFrame, AuthOutcome};
use super::*;
use core::sync::atomic::AtomicU8;
use narf_wireless::{
    association::SecurityMode, ExternalSecurity, MlmeAssocRequest, MlmeAuthRequest,
};

/// `IEEE80211_AUTH_WAIT_ASSOC`.
const WAIT_ASSOC_MS: u64 = 5000;
/// `IEEE80211_AUTH_WAIT_SAE_RETRY`.
const WAIT_SAE_MS: u64 = 2000;
/// The 10.24 s session protection of the prepared link
/// (`iwl_mvm_protect_assoc`); the authentication state never outlives it.
const SESSION_MS: u64 = 10_000;
/// `WLAN_REASON_UNSPECIFIED`.
const REASON_UNSPECIFIED: u16 = 1;

/// How the current carrier's loss is reported: a CONNECT association.
const LINK_CONNECT: u8 = 0;
/// A userspace-SME association: a local deauthentication.
const LINK_MLME: u8 = 1;
/// A userspace request is ending it and reports the frame itself.
const LINK_LEAVING: u8 = 2;

/// `ifmgd->auth_data` of the owner held at `LinkActive`.
struct Pending {
    bssid: [u8; 6],
    channel: u8,
    /// `auth_data->done` (`ieee80211_mark_sta_auth`).
    done: bool,
    /// `auth_data->timeout`.
    deadline: narf_time::Deadline,
    session: narf_time::Deadline,
    /// The publication generation the owner was prepared in; a close,
    /// failure or restart since changes it.
    generation: u64,
}

/// The device's userspace-MLME state (boxed in `Device`).
pub(super) struct Host {
    pending: IrqSafeSpinLock<Option<Pending>>,
    link: AtomicU8,
    /// The leave of the next close of the current association: 0 is the
    /// CONNECT one; bit 31 set requests (subtype << 16 | reason), bit 30 a
    /// local state change.
    leave: AtomicU32,
}

impl Host {
    pub(super) fn new() -> Box<Self> {
        Box::new(Self {
            pending: IrqSafeSpinLock::new(None),
            link: AtomicU8::new(LINK_CONNECT),
            leave: AtomicU32::new(0),
        })
    }
    /// The requested leave for `Owner::set_mlme_leave`, once.
    pub(super) fn take_leave(&self) -> Option<Option<(u8, u16)>> {
        match self.leave.swap(0, Ordering::AcqRel) {
            0 => None,
            v if v & (1 << 30) != 0 => Some(None),
            v => Some(Some(((v >> 16) as u8, v as u16))),
        }
    }
}

/// One AUTHENTICATE for the worker.
pub(super) struct Auth {
    bssid: [u8; 6],
    ssid: Vec<u8>,
    pub(super) channel: u8,
    frame: AuthFrame,
    /// A new authentication state (`ieee80211_prep_connection`).
    pub(super) prepare: bool,
}

/// One ASSOCIATE for the worker.
pub(super) struct Assoc {
    bssid: [u8; 6],
    ssid: Vec<u8>,
    pub(super) channel: u8,
    ie: Vec<u8>,
    prev_bssid: Option<[u8; 6]>,
    /// The external-supplicant security; `None` for an unprotected BSS.
    security: Option<ExternalSecurity>,
}

/// What the worker reports for an MLME operation.
pub(super) enum Reply {
    /// The received Authentication frame and its meaning; a denial has
    /// released the owner.
    Auth(Vec<u8>, AuthOutcome),
    /// Every authentication try timed out; the owner is released.
    AuthTimedOut,
    /// The received (Re)Association Response of a completed association
    /// (its port is admitted).
    Associated(Vec<u8>),
    /// The AP refused the association; the owner is released.
    Rejected(Vec<u8>),
    /// Every association try timed out; the owner is released.
    AssocTimedOut,
    /// Refused before any frame; the state is unchanged.
    Refused(WirelessError),
    /// The authentication state is released.
    Released,
}

/// Whether `begin` admits an MLME `operation` in `phase` (`None`: not an
/// MLME operation).
pub(super) fn admits(operation: &Operation, phase: Phase) -> Option<bool> {
    Some(match operation {
        Operation::MlmeAuth(auth) if auth.prepare => phase == Phase::Configured,
        Operation::MlmeAuth(_) | Operation::MlmeAssoc(_) | Operation::MlmeRelease(_) => {
            phase == Phase::LinkActive
        }
        _ => return None,
    })
}

impl Device {
    /// The station supports userspace MLME where it has the external key
    /// path (`supports_external_supplicant`). The in-driver CONNECT owners
    /// (PSK, SAE) stay for CONNECT.
    pub(super) fn mlme_capable(&self) -> bool {
        self.wpa2
    }

    async fn mlme_run(&self, operation: Operation) -> Result<Outcome, WirelessError> {
        let reply = self.begin(operation).map_err(error)?;
        self.wait(reply).await.map_err(error)
    }

    fn pending_matches(&self, peer: [u8; 6], channel: u8, done: bool) -> bool {
        let generation = self.generation.load(Ordering::Acquire);
        self.mlme.pending.lock().as_ref().is_some_and(|pending| {
            pending.bssid == peer
                && pending.channel == channel
                && (pending.done || !done)
                && pending.generation == generation
                && !pending.deadline.expired()
                && !pending.session.expired()
        })
    }

    /// Destroy the authentication state (`ieee80211_destroy_auth_data`):
    /// the prepared owner is released back to `Configured`.
    async fn drop_pending(&self) {
        if self.mlme.pending.lock().take().is_some() {
            // A failed or restarted owner is no longer at `LinkActive`;
            // its own recovery owns it.
            let _ = self.mlme_run(Operation::MlmeRelease(None)).await;
        }
    }

    /// The pump's check of the authentication state: an expired one is
    /// released by the worker; one of an older generation is forgotten
    /// (its owner was closed or failed).
    pub(super) fn mlme_step(&self) -> bool {
        let generation = self.generation.load(Ordering::Acquire);
        let expired = {
            let mut pending = self.mlme.pending.lock();
            match pending.as_ref() {
                Some(state) if state.generation != generation => {
                    *pending = None;
                    false
                }
                Some(state) => state.deadline.expired() || state.session.expired(),
                None => false,
            }
        };
        if expired && self.begin(Operation::MlmeRelease(None)).is_ok() {
            *self.mlme.pending.lock() = None;
            return true;
        }
        false
    }

    /// The carrier went down: a userspace-SME association reports a local
    /// deauthentication (`ieee80211_report_disconnect`) unless the request
    /// ending it reports its own frame; a CONNECT one reports DISCONNECT.
    pub(super) fn report_link_down(&self, bssid: Option<[u8; 6]>) {
        match (self.mlme.link.swap(LINK_CONNECT, Ordering::AcqRel), bssid) {
            (LINK_LEAVING, _) => {}
            (LINK_MLME, Some(bssid)) => {
                let frame = userspace::leave_frame(0xc0, bssid, self.mac, REASON_UNSPECIFIED);
                narf_wireless::nl80211::notify_mlme_disconnect(self.name(), &frame, self.mac);
            }
            _ => narf_wireless::nl80211::notify_disconnect(self.name(), REASON_UNSPECIFIED, false),
        }
    }

    fn mlme_channel(&self, frequency_mhz: u32) -> Result<u8, WirelessError> {
        self.channels
            .iter()
            .copied()
            .find(|&channel| channel_frequency(channel) == frequency_mhz)
            .ok_or(WirelessError::InvalidArgs)
    }

    /// `ieee80211_mgd_auth`.
    pub(super) async fn mlme_auth(&self, req: MlmeAuthRequest) -> Result<Vec<u8>, WirelessError> {
        if self.current_iftype() != 2 || !self.mlme_capable() {
            return Err(WirelessError::NotSupported);
        }
        let frame = AuthFrame::from_request(req.auth_type, &req.auth_data, &req.ie)
            .ok_or(WirelessError::NotSupported)?;
        if req.ssid.is_empty() || req.ssid.len() > 32 || req.peer[0] & 1 != 0 || req.peer == [0; 6]
        {
            return Err(WirelessError::InvalidArgs);
        }
        let channel = self.mlme_channel(req.frequency_mhz)?;
        // An association ends first, without a frame on air
        // (`ieee80211_set_disassoc(.., tx = false)`), reported as a local
        // deauthentication.
        if let Some(current) = self.connected_bssid() {
            self.mlme_leave(current, REASON_UNSPECIFIED, 0xc0, false)
                .await?;
        }
        self.ensure_scheduled_stopped().await.map_err(error)?;
        // The same AP continues (SAE confirm, a new attempt) on the
        // prepared owner; another AP or an expired state is destroyed.
        let resume = self.pending_matches(req.peer, channel, false);
        if !resume {
            self.drop_pending().await;
            self.recover_failed().await.map_err(error)?;
        }
        let generation = self.generation.load(Ordering::Acquire);
        let operation = Operation::MlmeAuth(Box::new(Auth {
            bssid: req.peer,
            ssid: req.ssid,
            channel,
            frame,
            prepare: !resume,
        }));
        let result = self.mlme_run(operation).await;
        let mut pending = self.mlme.pending.lock();
        match result {
            Ok(Outcome::Mlme(Reply::Auth(response, outcome))) => {
                let wait = match outcome {
                    AuthOutcome::Authenticated => WAIT_ASSOC_MS,
                    AuthOutcome::Continue => WAIT_SAE_MS,
                    AuthOutcome::Denied => {
                        *pending = None;
                        return Ok(response);
                    }
                };
                let session = match pending.take() {
                    Some(state) if resume => state.session,
                    _ => narf_time::Deadline::after_ms(SESSION_MS),
                };
                *pending = Some(Pending {
                    bssid: req.peer,
                    channel,
                    done: outcome == AuthOutcome::Authenticated,
                    deadline: narf_time::Deadline::after_ms(wait),
                    session,
                    generation,
                });
                Ok(response)
            }
            // `cfg80211_auth_timeout`.
            Ok(Outcome::Mlme(Reply::AuthTimedOut)) => {
                *pending = None;
                Err(WirelessError::Timeout)
            }
            Ok(Outcome::Mlme(Reply::Refused(refusal))) => {
                if !resume {
                    *pending = None;
                }
                Err(refusal)
            }
            Ok(_) => {
                *pending = None;
                Err(WirelessError::Busy)
            }
            Err(failure) => {
                *pending = None;
                Err(failure)
            }
        }
    }

    /// `ieee80211_mgd_assoc` on the authenticated state.
    pub(super) async fn mlme_assoc(&self, req: MlmeAssocRequest) -> Result<Vec<u8>, WirelessError> {
        if self.current_iftype() != 2 || !self.mlme_capable() {
            return Err(WirelessError::NotSupported);
        }
        let channel = self.mlme_channel(req.frequency_mhz)?;
        // `nl80211_crypto_settings`: a supplicant RSNE or WPA element,
        // Privacy without either (WEP), or a WPS element on an
        // unprotected BSS (the enrollee association) is an
        // external-supplicant association; otherwise only an
        // unprotected BSS associates.
        let wpa = {
            let mut rest = req.ie.as_slice();
            let mut found = false;
            while let [id, len, tail @ ..] = rest {
                let Some(body) = tail.get(..usize::from(*len)) else {
                    break;
                };
                found |= *id == 221 && body.starts_with(&[0x00, 0x50, 0xf2, 1]);
                rest = &tail[body.len()..];
            }
            found
        };
        let security = if super::super::sc_security::rsn_element(&req.ie).is_some()
            || wpa
            || req.privacy
            || narf_wireless::wps_element(&req.ie)
        {
            Some(ExternalSecurity {
                use_mfp: req.use_mfp,
                privacy: req.privacy,
                control_port: req.control_port,
            })
        } else if req.use_mfp {
            return Err(WirelessError::InvalidArgs);
        } else {
            None
        };
        // A current association ends first, without a frame on air; a
        // Reassociation Request still names it.
        if let Some(current) = self.connected_bssid() {
            self.mlme_leave(current, REASON_UNSPECIFIED, 0xc0, false)
                .await?;
        }
        if !self.pending_matches(req.peer, channel, true) {
            // mac80211 would prepare anew; userspace authenticates first.
            self.drop_pending().await;
            return Err(WirelessError::InvalidArgs);
        }
        let held = self.mlme.pending.lock().take();
        self.external.end();
        let control_port = security.as_ref().map(|security| security.control_port);
        let operation = Operation::MlmeAssoc(Box::new(Assoc {
            bssid: req.peer,
            ssid: req.ssid,
            channel,
            ie: req.ie,
            prev_bssid: req.prev_bssid,
            security,
        }));
        match self.mlme_run(operation).await {
            Ok(Outcome::Mlme(Reply::Associated(frame))) => {
                if let Some(port) = &control_port {
                    if self.connected_bssid() == Some(req.peer) {
                        self.external.begin(req.peer, port);
                    }
                }
                self.mlme.link.store(LINK_MLME, Ordering::Release);
                Ok(frame)
            }
            // The status reaches userspace in the frame.
            Ok(Outcome::Mlme(Reply::Rejected(frame))) => Ok(frame),
            Ok(Outcome::Mlme(Reply::AssocTimedOut)) => Err(WirelessError::Timeout),
            Ok(Outcome::Mlme(Reply::Refused(refusal))) => {
                *self.mlme.pending.lock() = held;
                Err(refusal)
            }
            Ok(_) => Err(WirelessError::Busy),
            Err(failure) => Err(failure),
        }
    }

    /// `ieee80211_mgd_deauth` / `ieee80211_mgd_disassoc`: `subtype` 0xc0 or
    /// 0xa0, sent unless `tx` is false (`local_state_change`, or the
    /// implicit leave of a new request). The frame is reported as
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
            let pending = self
                .mlme
                .pending
                .lock()
                .as_ref()
                .is_some_and(|pending| pending.bssid == peer);
            if !pending || subtype != 0xc0 {
                return Err(WirelessError::InvalidArgs);
            }
            *self.mlme.pending.lock() = None;
            let _ = self
                .mlme_run(Operation::MlmeRelease(tx.then_some(reason)))
                .await;
            narf_wireless::nl80211::notify_mlme_frame(self.name(), &frame);
            return Ok(frame);
        }
        self.mlme.link.store(LINK_LEAVING, Ordering::Release);
        let leave = if tx {
            1 << 31 | u32::from(subtype) << 16 | u32::from(reason)
        } else {
            1 << 31 | 1 << 30
        };
        self.mlme.leave.store(leave, Ordering::Release);
        let result = WirelessNetIface::disassociate(self).await;
        self.mlme.leave.store(0, Ordering::Release);
        narf_wireless::nl80211::notify_mlme_disconnect(self.name(), &frame, self.mac);
        result.map(|()| frame)
    }

    /// The worker's MLME operations (`execute`).
    pub(super) async fn execute_mlme(
        &self,
        owner: &mut Owner,
        scan_time: Option<u64>,
        operation: Operation,
    ) -> Result<Outcome, &'static str> {
        let policy = || (self.environment.policy)();
        match operation {
            Operation::MlmeAuth(auth) => {
                if auth.prepare {
                    // cfg80211 authenticates to a BSS of its current scan
                    // results; the owner's are those of its last scan.
                    if scan_time.is_none_or(|time| {
                        (self.environment.observation_clock)().wrapping_sub(time)
                            > narf_time::wall::ns_to_cycles(10_000_000_000)
                    }) || owner
                        .select_mlme_offer(auth.bssid, &auth.ssid, auth.channel)
                        .is_err()
                    {
                        return Ok(Outcome::Mlme(Reply::Refused(WirelessError::InvalidArgs)));
                    }
                    owner.restrict_offer(&(self.environment.policy)()?);
                    let source = (self.environment.power)(owner)?;
                    crate::future_heap::build(|| {
                        owner.station_prepare(
                            auth.bssid,
                            &auth.ssid,
                            auth.channel,
                            None,
                            source,
                            self.stopping.clone(),
                            policy,
                        )
                    })
                    .await?;
                } else if owner.mlme_target() != Some((auth.bssid, auth.channel)) {
                    return Ok(Outcome::Mlme(Reply::Refused(WirelessError::Busy)));
                }
                let received = crate::future_heap::build(|| {
                    owner.mlme_authenticate_using(&auth.frame, policy)
                })
                .await?;
                let reply = match received {
                    Some((frame, outcome)) => Reply::Auth(frame, outcome),
                    None => Reply::AuthTimedOut,
                };
                if !matches!(
                    reply,
                    Reply::Auth(_, AuthOutcome::Authenticated | AuthOutcome::Continue)
                ) {
                    crate::future_heap::build(|| owner.station_close(policy)).await?;
                }
                Ok(Outcome::Mlme(reply))
            }
            Operation::MlmeAssoc(assoc) => {
                let mode = match &assoc.security {
                    Some(security) => SecurityMode::External {
                        mfp: security.use_mfp,
                        privacy: security.privacy,
                    },
                    None => SecurityMode::Open,
                };
                if owner.mlme_target() != Some((assoc.bssid, assoc.channel)) {
                    return Ok(Outcome::Mlme(Reply::Refused(WirelessError::InvalidArgs)));
                }
                // A TKIP/WEP association needs the legacy PHY
                // (ieee80211_mgd_assoc re-preps; this owner prepared at
                // AUTHENTICATE).
                if !owner.mlme_admits(mode, &assoc.ie) {
                    return Ok(Outcome::Mlme(Reply::Refused(WirelessError::NotSupported)));
                }
                if owner.mlme_check(&assoc.ssid, mode, &assoc.ie).is_err() {
                    return Ok(Outcome::Mlme(Reply::Refused(WirelessError::InvalidArgs)));
                }
                let received = crate::future_heap::build(|| {
                    owner.mlme_associate_using(
                        &assoc.ssid,
                        mode,
                        &assoc.ie,
                        assoc.prev_bssid,
                        policy,
                    )
                })
                .await?;
                match received {
                    Some((frame, true)) => {
                        crate::future_heap::build(|| {
                            owner.mlme_complete_using(assoc.security.as_ref(), policy)
                        })
                        .await?;
                        Ok(Outcome::Joined(assoc.bssid, Some(frame)))
                    }
                    received => {
                        crate::future_heap::build(|| owner.station_close(policy)).await?;
                        Ok(Outcome::Mlme(match received {
                            Some((frame, _)) => Reply::Rejected(frame),
                            None => Reply::AssocTimedOut,
                        }))
                    }
                }
            }
            Operation::MlmeRelease(reason) => {
                if let Some(reason) = reason {
                    crate::future_heap::build(|| owner.mlme_send_leave(reason, policy)).await?;
                }
                crate::future_heap::build(|| owner.station_close(policy)).await?;
                Ok(Outcome::Mlme(Reply::Released))
            }
            _ => Err("MVM MLME operation expected"),
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "mvm_mlme_device_tests.rs"]
mod tests;
