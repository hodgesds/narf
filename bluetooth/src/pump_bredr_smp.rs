// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Security Manager channel of BR/EDR links (Linux `bredr_pairing`,
//! `smp_sig_channel`): after a Simple Pairing with Secure Connections, the
//! central has the two sides derive the LE long term key and exchange their
//! identities, so that they need not pair over LE as well.

use narf_filesystem::bluetooth::{BT_SECURITY_FIPS, BT_SECURITY_MEDIUM};

use super::paired_keys::Paired;
use super::{smp_fail_reason, Connection, NarfSmpCrypto, PumpCore};
use crate::bond_store::FULL_KEY_SIZE;
use crate::classic_security::{LinkKey, ERR_AUTH_FAILURE, LK_AUTH_COMBINATION_P256};
use crate::gap::DISCONNECT_REASON_AUTH_FAILURE;
use crate::l2cap::{self, BFrame, CID_BREDR_SMP, CID_SIGNALLING};
use crate::smp::{self, CrossPairing, PairingError, PairingFeatureExchange, Pdu, Turn};

/// L2CAP extended features: the peer has fixed channels (Linux
/// `L2CAP_FEAT_FIXED_CHAN`).
const FEATURE_FIXED_CHANNELS: u32 = 0x80;
/// The Security Manager among the fixed channels (Linux
/// `L2CAP_FC_SMP_BREDR`).
pub(super) const FIXED_CHANNEL_SMP: u64 = 1 << CID_BREDR_SMP;

/// What a BR/EDR link has to do with the keys of LE.
#[derive(Debug, Default)]
pub(super) struct CrossTransport {
    pub session: Option<CrossPairing>,
    /// This side is the central of the link: it has made it, or the two have
    /// switched roles since.
    pub central: bool,
    /// This side has asked for a role switch that has not ended (Linux
    /// `HCI_CONN_RSWITCH_PEND`).
    pub switching: bool,
    /// The link has a new key (Linux `HCI_CONN_NEW_LINK_KEY`).
    pub new_link_key: bool,
    /// The peer's host does LE (Linux `LMP_HOST_LE`).
    pub le_host: bool,
    /// The information that the peer has been asked for last.
    asked: Option<u16>,
    /// Whether the peer has the channel, once it has said.
    has_channel: Option<bool>,
}

impl PumpCore {
    /// Whether this side has the Security Manager channel on BR/EDR links
    /// (Linux `smp_register`, `smp_force_bredr`).
    fn has_bredr_smp(&self) -> bool {
        let index = self.index as u16;
        crate::mgmt::forces_bredr_smp(index) || !crate::mgmt::lacks_bredr_secure(index)
    }

    /// Whether the peer is told of that channel (Linux `l2cap_conn_add`).
    pub(super) fn offers_bredr_smp(&self) -> bool {
        let index = self.index as u16;
        crate::mgmt::low_energy(index)
            && self.has_bredr_smp()
            && (crate::mgmt::forces_bredr_smp(index)
                || crate::mgmt::secure_connections(index) != smp::SecureConnections::Off)
    }

    /// Whether the link gives keys for LE: it is encrypted with AES-CCM, or
    /// `force_bredr_smp` says that this does not matter.
    fn gives_le_keys(&self, conn: &Connection) -> bool {
        conn.cipher.uses_ccm() || crate::mgmt::forces_bredr_smp(self.index as u16)
    }

    /// Start a pairing over the BR/EDR link if there is reason to: it has a
    /// new key and is encrypted, with AES-CCM or with `force_bredr_smp` in any
    /// way, the length of the key for that is known, this side is the central,
    /// and both do LE (Linux `bredr_pairing`). The peer is asked first whether
    /// it has the channel.
    pub(super) fn start_cross_pairing(&mut self, conn_idx: usize) {
        let conn = &self.connections[conn_idx];
        let cross = &conn.cross;
        let Some(size) = conn.cipher.key_octets() else {
            // The controller is being asked.
            return;
        };
        if conn.le
            || conn.cipher.key_too_short()
            || !(cross.new_link_key && cross.central && cross.le_host)
            || !conn.encrypted
            || !self.gives_le_keys(conn)
            || !self.offers_bredr_smp()
            || crate::mgmt::secure_connections(self.index as u16) == smp::SecureConnections::Off
            || cross.session.is_some()
        {
            return;
        }
        match cross.has_channel {
            None if cross.asked.is_none() => {
                self.ask_information(conn_idx, l2cap::INFO_TYPE_EXTENDED_FEATURES);
            }
            Some(true) => {
                let handle = conn.handle;
                let offer = self.key_offer();
                // The key was new once.
                self.connections[conn_idx].cross.new_link_key = false;
                if let Some((session, request)) =
                    CrossPairing::request(&NarfSmpCrypto, &offer, size)
                {
                    self.connections[conn_idx].cross.session = Some(session);
                    self.queue_bredr_smp(handle, &request);
                }
            }
            _ => {}
        }
    }

    /// This side has `role` from here on, 0x00 for the central, on the BR/EDR
    /// link that `is_it` picks (Linux `hci_role_change_evt`,
    /// `hci_cc_role_discovery`).
    pub(super) fn on_role(&mut self, is_it: impl Fn(&Connection) -> bool, role: u8) {
        if let Some(conn) = self.connections.iter_mut().find(|c| is_it(c)) {
            conn.cross.central = role == 0x00;
        }
    }

    fn ask_information(&mut self, conn_idx: usize, kind: u16) {
        let ident = self.next_signal_ident();
        let conn = &mut self.connections[conn_idx];
        conn.cross.asked = Some(kind);
        let handle = conn.handle;
        let mut payload = alloc::vec::Vec::new();
        l2cap::build_information_request(ident, kind).encode(&mut payload);
        self.queue_frame(handle, false, &BFrame::new(CID_SIGNALLING, payload));
    }

    /// The peer has answered [`Self::ask_information`] (Linux
    /// `l2cap_information_rsp`): type, result and what it has.
    pub(super) fn on_information(&mut self, conn_idx: usize, data: &[u8]) {
        let word = |at: usize| {
            data.get(at..at + 2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
        };
        let kind = word(0);
        if kind.is_none() || self.connections[conn_idx].cross.asked != kind {
            return;
        }
        let has = |bit: u64| {
            let octets = data.get(4).copied().map_or(0, u64::from);
            word(2) == Some(0) && octets & bit != 0
        };
        if kind == Some(l2cap::INFO_TYPE_EXTENDED_FEATURES) && has(FEATURE_FIXED_CHANNELS.into()) {
            self.ask_information(conn_idx, l2cap::INFO_TYPE_FIXED_CHANNELS);
            return;
        }
        let channel = kind == Some(l2cap::INFO_TYPE_FIXED_CHANNELS) && has(FIXED_CHANNEL_SMP);
        self.connections[conn_idx].cross.has_channel = Some(channel);
        self.start_cross_pairing(conn_idx);
    }

    fn queue_bredr_smp(&mut self, handle: u16, pdu: &Pdu) {
        self.queue_frame(handle, false, &BFrame::new(CID_BREDR_SMP, pdu.encode()));
    }

    fn link_key_of(&self, conn_idx: usize) -> Option<LinkKey> {
        let mut bd = [0u8; 6];
        bd.copy_from_slice(&self.connections[conn_idx].peer_addr[1..]);
        crate::mgmt::link_key(self.index as u16, &bd)
    }

    /// The level that the link's key asks of the keys made from it.
    fn cross_level(&self, conn_idx: usize) -> u8 {
        match self.link_key_of(conn_idx) {
            Some(key) if key.key_type == LK_AUTH_COMBINATION_P256 => BT_SECURITY_FIPS,
            _ => BT_SECURITY_MEDIUM,
        }
    }

    /// One PDU on the Security Manager channel of a BR/EDR link.
    pub(super) fn route_bredr_smp(&mut self, conn_idx: usize, pdu: &Pdu) {
        if !self.has_bredr_smp() {
            self.stats.frames_dropped_unrouted_cid += 1;
            return;
        }
        let handle = self.connections[conn_idx].handle;
        let level = self.cross_level(conn_idx);
        let mut session = self.connections[conn_idx].cross.session.take();
        let step = match session.as_mut() {
            Some(s) if s.turn(pdu.code) == Turn::Drop => {
                self.stats.frames_dropped_unrouted_cid += 1;
                Ok(alloc::vec::Vec::new())
            }
            Some(s) => match self.blocked_identity(pdu) {
                Some(err) if s.turn(pdu.code) == Turn::Take => Err(err),
                _ => s.feed(pdu, level),
            },
            None if pdu.code == smp::SMP_PAIRING_REQUEST => self
                .answer_cross_pairing(conn_idx, pdu, level)
                .map(|(s, out)| {
                    session = Some(s);
                    out
                }),
            None if pdu.code == smp::SMP_SECURITY_REQUEST => {
                // That is for LE alone, and no failure of the pairing.
                let refused = Pdu {
                    code: smp::SMP_PAIRING_FAILED,
                    payload: alloc::vec![smp::SMP_FAILED_COMMAND_NOT_SUPPORTED],
                };
                self.queue_bredr_smp(handle, &refused);
                return;
            }
            None => {
                self.stats.frames_dropped_unrouted_cid += 1;
                return;
            }
        };
        match step {
            Ok(out) => {
                for pdu in &out {
                    self.queue_bredr_smp(handle, pdu);
                }
                match session {
                    Some(s) if s.is_done() => self.finish_cross_pairing(conn_idx, &s),
                    unfinished => self.connections[conn_idx].cross.session = unfinished,
                }
            }
            Err(err) => self.fail_cross_pairing(conn_idx, &err),
        }
    }

    /// Why an identity key is not taken: userspace has blocked it.
    fn blocked_identity(&self, pdu: &Pdu) -> Option<PairingError> {
        let key = pdu.payload.first_chunk::<16>()?;
        let blocked = pdu.code == smp::SMP_IDENTITY_INFORMATION
            && crate::identity::is_blocked(
                self.index as u16,
                crate::identity::KeyKind::Identity,
                key,
            );
        blocked.then_some(PairingError::BlockedKey)
    }

    /// The peer's Pairing Request, in the order of Linux's
    /// `smp_cmd_pairing_req`.
    fn answer_cross_pairing(
        &self,
        conn_idx: usize,
        pdu: &Pdu,
        level: u8,
    ) -> Result<(CrossPairing, alloc::vec::Vec<Pdu>), PairingError> {
        let index = self.index as u16;
        let request = PairingFeatureExchange::decode(pdu).ok_or(PairingError::InvalidParameters)?;
        if !crate::mgmt::low_energy(index)
            || request.auth_req & smp::AUTH_BONDING != 0 && !crate::mgmt::bondable(index)
        {
            return Err(PairingError::NotSupported);
        }
        let only = crate::mgmt::secure_connections(index) == smp::SecureConnections::Only;
        if only && request.auth_req & smp::AUTH_SC == 0 {
            return Err(PairingError::AuthRequirements);
        }
        let conn = &self.connections[conn_idx];
        if !self.gives_le_keys(conn) {
            return Err(PairingError::CrossTransport);
        }
        let size = conn.cipher.key_octets().unwrap_or(FULL_KEY_SIZE);
        CrossPairing::respond(&NarfSmpCrypto, &self.key_offer(), size, level, &request)
    }

    /// Hold and report what the pairing has given (Linux `smp_notify_keys`).
    fn finish_cross_pairing(&mut self, conn_idx: usize, session: &CrossPairing) {
        let peer = self.connections[conn_idx].peer_addr;
        let bonding = !self.link_key_is_temporary(&peer);
        let key = self.link_key_of(conn_idx);
        let paired = Paired::over_bredr(session, peer, key.as_ref(), bonding);
        self.store_paired_bond(conn_idx, paired);
    }

    fn fail_cross_pairing(&mut self, conn_idx: usize, err: &PairingError) {
        let conn = &self.connections[conn_idx];
        let handle = conn.handle;
        let mut bd = [0u8; 6];
        bd.copy_from_slice(&conn.peer_addr[1..]);
        let by_peer = matches!(err, PairingError::PeerFailed(_));
        if !by_peer {
            let failed = Pdu {
                code: smp::SMP_PAIRING_FAILED,
                payload: alloc::vec![smp_fail_reason(err)],
            };
            self.queue_bredr_smp(handle, &failed);
        }
        crate::mgmt::bredr_auth_failed(self.index, bd, ERR_AUTH_FAILURE);
        if by_peer {
            // An error means that it is already on its way down.
            let _ = self.hang_up(handle, DISCONNECT_REASON_AUTH_FAILURE);
        }
    }
}
