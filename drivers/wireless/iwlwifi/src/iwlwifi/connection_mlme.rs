// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Userspace MLME of the Gen3 station owner (`NL80211_CMD_AUTHENTICATE` /
//! `ASSOCIATE`, AX210 mvm API89 and Bz/Sc mld). mac80211 mlme.c drives the
//! exchange: `ieee80211_mgd_auth` → `ieee80211_prep_connection` (the AP STA
//! added in NONE: mld/sta.c `iwl_mld_add_sta`, mvm `iwl_mvm_mac_sta_state`)
//! and `ieee80211_auth` (`drv_mgd_prepare_tx`: session protection, then
//! `ieee80211_send_auth`), `ieee80211_rx_mgmt_auth` for the response, then
//! `ieee80211_mgd_assoc` → `ieee80211_do_assoc` with the supplicant's
//! elements and `ieee80211_assoc_success` (sta_state AUTH → ASSOC). Here
//! `Connection::prepare_links` is the prep, these helpers are the frames,
//! and `Connection::complete_association` is the success path.
use super::super::external_sme;
use super::*;

/// 802.11 authentication algorithm numbers (`WLAN_AUTH_*`).
pub(in crate::iwlwifi) const WLAN_AUTH_OPEN: u16 = 0;
pub(in crate::iwlwifi) const WLAN_AUTH_FT: u16 = 2;
pub(in crate::iwlwifi) const WLAN_AUTH_SAE: u16 = 3;
/// `IEEE80211_AUTH_MAX_TRIES` / `IEEE80211_ASSOC_MAX_TRIES`.
pub(in crate::iwlwifi) const MAX_TRIES: usize = 3;
/// `wait_management`'s per-try timeout.
pub(in crate::iwlwifi) const TIMED_OUT: &str = "AP management response timed out";

/// One Authentication frame of `ieee80211_send_auth`: algorithm,
/// transaction and status, then the SAE body and the userspace elements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::iwlwifi) struct AuthFrame {
    pub algorithm: u16,
    pub transaction: u16,
    pub status: u16,
    pub data: Vec<u8>,
}

impl AuthFrame {
    /// `ieee80211_mgd_auth`'s mapping of `enum nl80211_auth_type`
    /// (`NL80211_AUTHTYPE_SAE` = 4 carries `NL80211_ATTR_AUTH_DATA`:
    /// transaction and status, little-endian, then the SAE body). Shared key
    /// and Network-EAP need WEP/LEAP, which this driver does not run; FILS
    /// is not advertised (no `NL80211_EXT_FEATURE_FILS_STA`).
    pub fn from_request(auth_type: u32, auth_data: &[u8], ie: &[u8]) -> Option<Self> {
        let (algorithm, transaction, status, mut data) = match auth_type {
            0 if auth_data.is_empty() => (WLAN_AUTH_OPEN, 1, 0, Vec::new()),
            2 if auth_data.is_empty() => (WLAN_AUTH_FT, 1, 0, Vec::new()),
            4 if auth_data.len() >= 4 => (
                WLAN_AUTH_SAE,
                u16::from_le_bytes([auth_data[0], auth_data[1]]),
                u16::from_le_bytes([auth_data[2], auth_data[3]]),
                auth_data[4..].to_vec(),
            ),
            _ => return None,
        };
        if algorithm == WLAN_AUTH_SAE && !(1..=2).contains(&transaction) {
            return None;
        }
        data.extend_from_slice(ie);
        Some(Self {
            algorithm,
            transaction,
            status,
            data,
        })
    }

    /// The frame body (`mgmt->u.auth` plus `extra`).
    pub fn body(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(6 + self.data.len());
        body.extend_from_slice(&self.algorithm.to_le_bytes());
        body.extend_from_slice(&self.transaction.to_le_bytes());
        body.extend_from_slice(&self.status.to_le_bytes());
        body.extend_from_slice(&self.data);
        body
    }

    /// `auth_data->expected_transaction`: SAE expects the transaction it
    /// sent, the other algorithms transaction 2.
    fn expected(&self) -> u16 {
        if self.algorithm == WLAN_AUTH_SAE {
            self.transaction
        } else {
            2
        }
    }
}

/// What one received authentication frame means (`ieee80211_rx_mgmt_auth`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::iwlwifi) enum AuthOutcome {
    /// `ieee80211_mark_sta_auth`: ASSOCIATE may follow.
    Authenticated,
    /// SAE: the peer's commit (confirm still to send), the peer confirmed
    /// early, or a status that waits for userspace (anti-clogging token,
    /// H2E/PK): another AUTHENTICATE continues this state.
    Continue,
    /// Denied (`MLME_DENIED`): the authentication state is destroyed.
    Denied,
}

/// Classify a received Authentication body for `request`. `None` is the
/// "unexpected authentication state" mac80211 ignores.
pub(in crate::iwlwifi) fn classify(request: &AuthFrame, body: &[u8]) -> Option<AuthOutcome> {
    if body.len() < 6 {
        return None;
    }
    let algorithm = u16::from_le_bytes([body[0], body[1]]);
    let transaction = u16::from_le_bytes([body[2], body[3]]);
    let status = u16::from_le_bytes([body[4], body[5]]);
    let expected = request.expected();
    if algorithm != request.algorithm
        || algorithm != WLAN_AUTH_SAE && transaction != expected
        || algorithm == WLAN_AUTH_SAE && !(expected..=2).contains(&transaction)
    {
        return None;
    }
    if status != 0 {
        // WLAN_STATUS_ANTI_CLOG_REQUIRED (76); on the commit
        // WLAN_STATUS_SAE_HASH_TO_ELEMENT (126) / WLAN_STATUS_SAE_PK (127).
        let waits = algorithm == WLAN_AUTH_SAE
            && (status == 76 || transaction == 1 && matches!(status, 126 | 127));
        return Some(if waits {
            AuthOutcome::Continue
        } else {
            AuthOutcome::Denied
        });
    }
    if algorithm != WLAN_AUTH_SAE || transaction == 2 && expected == 2 {
        Some(AuthOutcome::Authenticated)
    } else {
        Some(AuthOutcome::Continue)
    }
}

/// The association for `ieee80211_prep_connection` before userspace named
/// its security: the beacon's offer negotiated without its security
/// elements (`Profile::negotiate_external`), no in-driver handshake.
/// `Prepared::adopt_mlme` installs the ASSOCIATE request's security.
pub(in crate::iwlwifi) fn provisional_auth() -> AuthMethod {
    AuthMethod::External(Box::new(external_sme::Join {
        security: narf_wireless::ExternalSecurity::default(),
        rsne: Some(Vec::new()),
        rsnxe: None,
        elements: Vec::new(),
        ciphers: Some(narf_wireless::rsn::Ciphers::LEGACY),
    }))
}

/// A received management frame for userspace (`cfg80211_rx_mlme_mgmt`):
/// the 24-octet header (`addr1` this station, `addr2`/`addr3` the AP) and
/// the body.
pub(in crate::iwlwifi) fn received_frame(
    subtype: u8,
    local: [u8; 6],
    bssid: [u8; 6],
    body: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(24 + body.len());
    frame.extend_from_slice(&[subtype, 0, 0, 0]);
    frame.extend_from_slice(&local);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(body);
    frame
}

/// A locally generated Deauthentication (0xc0) or Disassociation (0xa0)
/// frame (`ieee80211_send_deauth_disassoc`'s `frame_buf`).
pub(in crate::iwlwifi) fn leave_frame(
    subtype: u8,
    peer: [u8; 6],
    local: [u8; 6],
    reason: u16,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(26);
    frame.extend_from_slice(&[subtype, 0, 0, 0]);
    frame.extend_from_slice(&peer);
    frame.extend_from_slice(&local);
    frame.extend_from_slice(&peer);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&reason.to_le_bytes());
    frame
}

/// The ASSOCIATE request's security (`nl80211_crypto_settings`, USE_MFP):
/// a supplicant RSNE or WPA element, Privacy without either (WEP), or a
/// WPS element on an unprotected BSS (the enrollee association, whose
/// EAP-WSC needs the control port) makes an external-supplicant
/// association; otherwise only an unprotected BSS associates, with the
/// supplicant's other elements appended (`assoc_data->ie`).
pub(in crate::iwlwifi) fn assoc_auth(
    security: narf_wireless::ExternalSecurity,
    ie: &[u8],
) -> Result<(AuthMethod, Vec<u8>), &'static str> {
    let wpa = {
        let mut rest = ie;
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
    if super::super::sc_security::rsn_element(ie).is_some()
        || wpa
        || security.privacy
        || narf_wireless::wps_element(ie)
    {
        let join = external_sme::Join::new(
            security,
            ie,
            &super::super::sc_security::EXTERNAL_DATA_CIPHERS,
            &super::super::sc_security::MGMT_CIPHERS,
        )?;
        return Ok((AuthMethod::External(Box::new(join)), Vec::new()));
    }
    if security.use_mfp {
        return Err("protected userspace association without an RSNE");
    }
    Ok((AuthMethod::Open, external_sme::user_elements(ie)?))
}

impl Prepared {
    /// One authentication exchange (`ieee80211_auth`, up to
    /// `IEEE80211_AUTH_MAX_TRIES` frames): send `frame` and wait for the
    /// response it expects. Returns the received frame and its meaning, or
    /// `None` when every try timed out (`cfg80211_auth_timeout`).
    pub(in crate::iwlwifi) async fn mlme_authenticate(
        &mut self,
        hw: &mut Hardware,
        frame: &AuthFrame,
    ) -> Result<Option<(Vec<u8>, AuthOutcome)>, &'static str> {
        let this = &mut self.this;
        this.check_six_pending(hw)?;
        let body = frame.body();
        for _ in 0..MAX_TRIES {
            let request = this.management(0xb0, &body);
            hw.transmit(this.management_queue, &request, 24, this.rate())
                .await?;
            match this.wait_management(hw, 0xb0).await {
                Ok(response) => {
                    if let Some(outcome) = classify(frame, &response) {
                        let received =
                            received_frame(0xb0, this.local, this.beacon.bssid, &response);
                        return Ok(Some((received, outcome)));
                    }
                }
                Err(TIMED_OUT) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    /// The owner was prepared without HT/VHT/HE, so a TKIP/WEP association
    /// can follow (mac80211 re-preps the connection in legacy mode, which
    /// this owner does not: such an ASSOCIATE after a non-legacy prep is
    /// refused).
    pub(in crate::iwlwifi) fn legacy_phy(&self) -> bool {
        self.this.phy.mode == 0
    }

    /// `ieee80211_mgd_assoc`: the association runs with the request's
    /// security instead of the provisional prep profile; there is no
    /// in-driver handshake. The AP STA's MFP flag follows USE_MFP when the
    /// completion re-sends the STA command (`sta->mfp`).
    pub(in crate::iwlwifi) fn adopt_mlme(&mut self, auth: &AuthMethod) {
        match auth {
            AuthMethod::External(join) => {
                self.profile.pmf = join.security.use_mfp;
                self.profile.ciphers = join.ciphers.unwrap_or(narf_wireless::rsn::Ciphers::LEGACY);
                self.profile.rsne = join.rsne.clone();
                self.secure = join.security.privacy;
            }
            _ => {
                self.profile.pmf = false;
                self.profile.ciphers = narf_wireless::rsn::Ciphers::LEGACY;
                self.profile.rsne = None;
                self.secure = false;
            }
        }
        self.profile.akm = None;
        self.profile.sae = None;
        self.akm = None;
        self.snonce = None;
        self.handshake = false;
        self.this.pmf_negotiated = self.profile.pmf;
    }

    /// The AP of this prepared association.
    pub(in crate::iwlwifi) fn bssid(&self) -> [u8; 6] {
        self.this.beacon.bssid
    }

    /// This station's address.
    pub(in crate::iwlwifi) fn local(&self) -> [u8; 6] {
        self.this.local
    }

    /// Best-effort Deauthentication to the AP of a prepared association
    /// (`ieee80211_mgd_deauth` with `auth_data`, `tx = !local_state_change`).
    pub(in crate::iwlwifi) async fn send_leave(&mut self, hw: &mut Hardware, frame: &[u8]) {
        if frame.len() < 26 {
            return;
        }
        let body = [frame[24], frame[25]];
        let this = &mut self.this;
        let request = this.management(frame[0], &body);
        let _ = hw
            .transmit(this.management_queue, &request, 24, this.rate())
            .await;
    }
}

impl Connection {
    /// The frame `disconnect` sends (`None`: a local state change).
    pub(in crate::iwlwifi) fn set_leave(&mut self, leave: Option<(u8, u16)>) {
        self.leave = leave;
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "connection_mlme_tests.rs"]
mod tests;
