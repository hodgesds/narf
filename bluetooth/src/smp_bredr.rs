// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Security Manager over BR/EDR (Vol 3 Part H §2.3.5.7, L2CAP channel
//! 0x0007): two sides whose link is encrypted with AES-CCM exchange features
//! and then keys at once, since the link key has authenticated them already.
//! EncKey stands for the LE long term key, which both derive from the link
//! key. Follows Linux `net/bluetooth/smp.c` (`build_bredr_pairing_cmd`,
//! `smp_cmd_pairing_req`, `smp_cmd_pairing_rsp`, `smp_distribute_keys`).

use alloc::vec::Vec;

use zeroize::Zeroize;

use super::{
    agreed_key_size, consume_distribution_pdu, next_key, own_distribution_pdus, KeyOffer,
    OwnIdentity, PairingError, PairingFeatureExchange, Pdu, SmpCrypto, Turn, AUTH_CT2, DIST_ENCKEY,
    DIST_LINKKEY, DIST_MASK, DIST_NOT_WITH_SC, SMP_PAIRING_RESPONSE,
};

/// One pairing over a BR/EDR link.
#[derive(Debug)]
pub struct CrossPairing {
    /// What this side has sent, as the initiator the request.
    own: PairingFeatureExchange,
    initiator: bool,
    /// The initiator waits for the response.
    asked: bool,
    done: bool,
    own_identity: Option<OwnIdentity>,
    csrk: [u8; 16],
    dist_send: u8,
    dist_expect: u8,
    got_identity: bool,
    /// Both sides know `h7`.
    pub ct2: bool,
    /// The LE long term key is derived from the link key.
    pub derives_ltk: bool,
    /// How many octets of it are used.
    pub key_size: u8,
    /// The fewest and the most that this side agrees to.
    key_sizes: (u8, u8),
    pub peer_irk: Option<[u8; 16]>,
    pub peer_identity_addr: Option<[u8; 7]>,
    pub peer_csrk: Option<[u8; 16]>,
}

impl Drop for CrossPairing {
    fn drop(&mut self) {
        if let Some(own) = self.own_identity.as_mut() {
            own.irk.zeroize();
        }
        self.csrk.zeroize();
        self.peer_irk.zeroize();
        self.peer_csrk.zeroize();
    }
}

/// The features `offer` makes on a link whose key has `key_size` octets, with
/// this side's distribution field and the peer's.
fn features(offer: &KeyOffer, key_size: u8) -> (PairingFeatureExchange, u8, u8) {
    let (own, peers) = offer.distribution();
    let features = PairingFeatureExchange {
        io_capability: 0,
        oob_data_flag: 0,
        auth_req: AUTH_CT2,
        max_encryption_key_size: key_size,
        initiator_key_distribution: 0,
        responder_key_distribution: 0,
    };
    (features, own & !DIST_LINKKEY, peers & !DIST_LINKKEY)
}

impl CrossPairing {
    fn new(crypto: &dyn SmpCrypto, offer: &KeyOffer, own: PairingFeatureExchange) -> Option<Self> {
        Some(Self {
            own,
            initiator: true,
            asked: true,
            done: false,
            own_identity: offer.own_identity,
            csrk: crypto.rand128()?,
            dist_send: 0,
            dist_expect: 0,
            got_identity: false,
            ct2: false,
            derives_ltk: false,
            key_size: own.max_encryption_key_size,
            key_sizes: offer.key_sizes,
            peer_irk: None,
            peer_identity_addr: None,
            peer_csrk: None,
        })
    }

    /// Start one. Returns it with its Pairing Request, or `None` without
    /// entropy.
    pub fn request(crypto: &dyn SmpCrypto, offer: &KeyOffer, key_size: u8) -> Option<(Self, Pdu)> {
        let (mut own, ours, peers) = features(offer, key_size);
        own.initiator_key_distribution = ours;
        own.responder_key_distribution = peers;
        let pdu = own.encode(super::SMP_PAIRING_REQUEST);
        Some((Self::new(crypto, offer, own)?, pdu))
    }

    /// Answer the peer's Pairing Request, for a link that needs `level`.
    /// Returns the pairing with the response and this side's keys, which come
    /// first.
    pub fn respond(
        crypto: &dyn SmpCrypto,
        offer: &KeyOffer,
        key_size: u8,
        level: u8,
        request: &PairingFeatureExchange,
    ) -> Result<(Self, Vec<Pdu>), PairingError> {
        let (mut own, ours, peers) = features(offer, key_size);
        own.initiator_key_distribution = request.initiator_key_distribution & peers;
        own.responder_key_distribution = request.responder_key_distribution & ours;
        let size = agreed_key_size(
            level,
            offer.key_sizes,
            key_size,
            request.max_encryption_key_size,
        )?;
        let mut pairing = Self::new(crypto, offer, own).ok_or(PairingError::NoEntropy)?;
        pairing.initiator = false;
        pairing.asked = false;
        pairing.key_size = size;
        pairing.ct2 = request.auth_req & AUTH_CT2 != 0;
        pairing.agree(
            own.responder_key_distribution,
            own.initiator_key_distribution,
        );
        let mut out = alloc::vec![own.encode(SMP_PAIRING_RESPONSE)];
        out.extend(pairing.own_keys());
        pairing.done = pairing.dist_expect == 0;
        Ok((pairing, out))
    }

    fn agree(&mut self, send: u8, expect: u8) {
        self.derives_ltk = send & DIST_ENCKEY != 0;
        self.dist_send = send & DIST_MASK & !DIST_NOT_WITH_SC;
        self.dist_expect = expect & DIST_MASK & !DIST_NOT_WITH_SC;
    }

    fn own_keys(&self) -> Vec<Pdu> {
        own_distribution_pdus(None, self.own_identity, &self.csrk, self.dist_send)
    }

    /// Whether nothing is left to do for the pairing.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// The CSRK this side hands out in the pairing, if it does.
    pub fn own_csrk(&self) -> Option<[u8; 16]> {
        super::handed_out_csrk(&self.csrk, self.dist_send)
    }

    /// What becomes of a PDU with `code` now.
    pub fn turn(&self, code: u8) -> Turn {
        let awaited = if self.asked {
            Some(SMP_PAIRING_RESPONSE)
        } else {
            next_key(None, self.dist_expect, self.got_identity)
        };
        Turn::of(code, [awaited, None])
    }

    /// Feed the pairing a PDU whose [`Self::turn`] it is, on a link that
    /// needs `level`. Returns what to send.
    pub fn feed(&mut self, rx: &Pdu, level: u8) -> Result<Vec<Pdu>, PairingError> {
        match self.turn(rx.code) {
            Turn::Take => {}
            Turn::Drop => return Ok(Vec::new()),
            Turn::Reject => return Err(PairingError::KeyRejected),
        }
        if rx.code == super::SMP_PAIRING_FAILED {
            return Err(PairingError::PeerFailed(
                rx.payload.first().copied().unwrap_or(0),
            ));
        }
        if self.asked {
            let peer = PairingFeatureExchange::decode(rx).ok_or(PairingError::InvalidParameters)?;
            let own = self.own;
            self.key_size = agreed_key_size(
                level,
                self.key_sizes,
                own.max_encryption_key_size,
                peer.max_encryption_key_size,
            )?;
            self.ct2 = peer.auth_req & AUTH_CT2 != 0;
            self.agree(
                own.initiator_key_distribution & peer.initiator_key_distribution,
                own.responder_key_distribution & peer.responder_key_distribution,
            );
            self.asked = false;
        } else {
            let _ = consume_distribution_pdu(
                None,
                &mut self.dist_expect,
                &mut self.got_identity,
                &mut self.peer_irk,
                &mut self.peer_identity_addr,
                &mut self.peer_csrk,
                rx,
            )?;
        }
        if self.dist_expect != 0 {
            return Ok(Vec::new());
        }
        self.done = true;
        // The responder has handed out its keys with the response.
        Ok(if self.initiator {
            self.own_keys()
        } else {
            Vec::new()
        })
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use crate::pump::{test_entropy, NarfSmpCrypto};
    use narf_filesystem::bluetooth::{BT_SECURITY_FIPS, BT_SECURITY_MEDIUM};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Two sides over BR/EDR hand each other their identity, the responder
    /// first, and agree on an LE key that is never sent.
    fn run() -> Result<(), &'static str> {
        let offer = |byte| KeyOffer {
            own_identity: Some(OwnIdentity {
                irk: [byte; 16],
                address: [0, byte, 2, 3, 4, 5, 6],
            }),
            peer_identity: true,
            ..KeyOffer::default()
        };
        let crypto = &NarfSmpCrypto;
        let (mut central, request) =
            CrossPairing::request(crypto, &offer(0xA0), 16).ok_or("no entropy")?;
        let asked = PairingFeatureExchange::decode(&request).ok_or("no request")?;
        if CrossPairing::respond(crypto, &offer(0xB0), 15, BT_SECURITY_FIPS, &asked).err()
            != Some(PairingError::KeySize)
        {
            return Err("a short key was taken where a full one is needed");
        }
        let (mut peripheral, answer) =
            CrossPairing::respond(crypto, &offer(0xB0), 16, BT_SECURITY_MEDIUM, &asked)
                .map_err(|_| "the request was refused")?;
        let mut back = Vec::new();
        for pdu in &answer {
            back = central
                .feed(pdu, BT_SECURITY_MEDIUM)
                .map_err(|_| "the central refused a PDU")?;
        }
        if !central.is_done() || peripheral.is_done() || back.len() != 3 {
            return Err("the central did not answer the last key with its own");
        }
        for pdu in &back {
            let _ = peripheral
                .feed(pdu, BT_SECURITY_MEDIUM)
                .map_err(|_| "the peripheral refused a key")?;
        }
        let names = |s: &CrossPairing| (s.is_done(), s.derives_ltk, s.ct2, s.peer_irk);
        if names(&central) != (true, true, true, Some([0xB0; 16]))
            || names(&peripheral) != (true, true, true, Some([0xA0; 16]))
        {
            return Err("the two sides do not have each other's keys");
        }
        if answer
            .iter()
            .chain(&back)
            .any(|pdu| pdu.code == super::super::SMP_ENCRYPTION_INFORMATION)
        {
            return Err("the long term key was sent");
        }
        Ok(())
    }

    fn smoke_smp_over_bredr() -> TestResult {
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let result = run();
        test_entropy::clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    }
    kernel_test_in!("bluetooth/smp", smoke_smp_over_bredr);
}
