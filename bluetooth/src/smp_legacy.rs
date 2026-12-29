// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! LE legacy pairing (Bluetooth Core Specification 5.3 Vol 3 Part H
//! §2.3.5.2 to §2.3.5.5), which two devices use of which one does not do
//! Secure Connections, or does not have them switched on.
//!
//! Each side commits to a random with `c1` under a temporary key (TK): zero
//! for Just Works, the six digits for a passkey. Both randoms give the short
//! term key (STK) with `s1`, which encrypts the link once, so that each side
//! can hand out the long term key it takes as the Peripheral, together with
//! the EDIV and Rand that name it. Order, checks and the questions to the
//! user follow Linux `net/bluetooth/smp.c` (`tk_request`, `smp_confirm`,
//! `smp_random`, `smp_distribute_keys`). Out of band data plays no part in
//! it there, and so not here either.

use alloc::vec::Vec;

use zeroize::Zeroize;

use super::{
    cut_to_size, passkey_as_128, reversed, Initiator, PairingError, PairingMethod, PairingState,
    Pdu, Responder, ResponderState, SmpAttention, SmpCrypto, SMP_PAIRING_CONFIRM,
    SMP_PAIRING_RANDOM, SMP_PAIRING_REQUEST, SMP_PAIRING_RESPONSE,
};

// ── The functions e, c1 and s1 (§2.2.1, §2.2.3, §2.2.4) ───────────
//
// Keys, randoms and results are in the order they are sent in, least
// significant octet first, like all that the state machines keep.

/// The security function `e`: AES-128 of one block.
fn e(crypto: &dyn SmpCrypto, key: &[u8; 16], data: &[u8; 16]) -> [u8; 16] {
    reversed(&crypto.aes128(&reversed(key), &reversed(data)))
}

fn xor(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = *a;
    for (o, b) in out.iter_mut().zip(b) {
        *o ^= b;
    }
    out
}

/// What both confirm values of a pairing are computed over beside the
/// random: the two feature PDUs, and the addresses the link was made with
/// (type, then BD_ADDR).
#[derive(Debug)]
pub struct ConfirmInputs<'a> {
    pub request: &'a [u8; 7],
    pub response: &'a [u8; 7],
    pub initiating: &'a [u8; 7],
    pub responding: &'a [u8; 7],
}

/// The confirm value `c1` of the random `r` under the temporary key `tk`.
pub fn c1(
    crypto: &dyn SmpCrypto,
    tk: &[u8; 16],
    r: &[u8; 16],
    inputs: &ConfirmInputs<'_>,
) -> [u8; 16] {
    // p1 = pres ‖ preq ‖ rat ‖ iat, p2 = padding ‖ ia ‖ ra.
    let mut p1 = [0u8; 16];
    p1[0] = inputs.initiating[0];
    p1[1] = inputs.responding[0];
    p1[2..9].copy_from_slice(inputs.request);
    p1[9..].copy_from_slice(inputs.response);
    let mut p2 = [0u8; 16];
    p2[..6].copy_from_slice(&inputs.responding[1..]);
    p2[6..12].copy_from_slice(&inputs.initiating[1..]);
    let first = e(crypto, tk, &xor(r, &p1));
    e(crypto, tk, &xor(&first, &p2))
}

/// The short term key `s1`, from the randoms of the responder (`srand`) and
/// the initiator (`mrand`).
pub fn s1(crypto: &dyn SmpCrypto, tk: &[u8; 16], srand: &[u8; 16], mrand: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    r[..8].copy_from_slice(&mrand[..8]);
    r[8..].copy_from_slice(&srand[..8]);
    e(crypto, tk, &r)
}

// ── State ──────────────────────────────────────────────────────────

/// A long term key as it is handed out (§3.6.2, §3.6.3): for links on which
/// the side that hands it out is the Peripheral.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncKey {
    pub ltk: [u8; 16],
    pub ediv: u16,
    pub rand: [u8; 8],
}

impl Drop for EncKey {
    fn drop(&mut self) {
        self.ltk.zeroize();
    }
}

impl EncKey {
    /// A new key of `size` octets, or `None` without entropy.
    fn draw(crypto: &dyn SmpCrypto, size: u8) -> Option<Self> {
        let ltk = cut_to_size(crypto.rand128()?, size);
        let name = crypto.rand128()?;
        let mut rand = [0u8; 8];
        rand.copy_from_slice(&name[..8]);
        Some(Self {
            ltk,
            ediv: u16::from_le_bytes([name[8], name[9]]),
            rand,
        })
    }

    /// EDIV and Rand as Central Identification carries them.
    pub(super) fn identification(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(10);
        out.extend_from_slice(&self.ediv.to_le_bytes());
        out.extend_from_slice(&self.rand);
        out
    }
}

/// The keys of a pairing without Secure Connections.
#[derive(Debug)]
pub(super) struct LegacyKeys {
    /// What this side hands out.
    pub own: EncKey,
    /// The peer's key, once all of it is there.
    pub peer: Option<EncKey>,
    /// The peer's key while its EDIV and Rand are still to come.
    pub unnamed: Option<[u8; 16]>,
}

impl Drop for LegacyKeys {
    fn drop(&mut self) {
        self.unnamed.zeroize();
    }
}

impl LegacyKeys {
    fn draw(crypto: &dyn SmpCrypto, size: u8) -> Result<Self, PairingError> {
        Ok(Self {
            own: EncKey::draw(crypto, size).ok_or(PairingError::NoEntropy)?,
            peer: None,
            unnamed: None,
        })
    }
}

/// The first 16 octets of a Confirm or a Random.
fn value(rx: &Pdu) -> Result<[u8; 16], PairingError> {
    rx.payload
        .first_chunk::<16>()
        .copied()
        .ok_or(PairingError::InvalidParameters)
}

/// The seven octets that `c1` takes of a feature PDU.
fn raw(pdu: &Pdu) -> [u8; 7] {
    let mut out = [pdu.code; 7];
    out[1..].copy_from_slice(&pdu.payload[..6]);
    out
}

// ── The initiating side ────────────────────────────────────────────

impl<C: SmpCrypto> Initiator<C> {
    /// The features are exchanged, and leave no Secure Connections: settle
    /// the temporary key, for which the user is asked unless this side
    /// shows a passkey (Linux `tk_request`).
    pub(super) fn start_legacy(&mut self) -> Result<Vec<Pdu>, PairingError> {
        self.legacy = Some(LegacyKeys::draw(&self.crypto, self.key_size)?);
        match self.method {
            PairingMethod::PasskeyEntryInitiatorDisplays => {
                let passkey = self.generate_display_passkey()?;
                self.attention_pending = Some(SmpAttention::PasskeyNotify(passkey));
                return Ok(self.send_legacy_confirm());
            }
            PairingMethod::PasskeyEntryResponderDisplays | PairingMethod::PasskeyEntryBothInput => {
                self.state = PairingState::WaitPasskey;
                self.attention_pending = Some(SmpAttention::PasskeyRequest);
            }
            _ => {
                self.state = PairingState::WaitUserConfirm;
                self.attention_pending = Some(SmpAttention::AuthorizePairing(0));
            }
        }
        Ok(Vec::new())
    }

    fn temporary_key(&self) -> [u8; 16] {
        passkey_as_128(self.passkey.unwrap_or(0))
    }

    /// The confirm value of `random`, ours or the responder's.
    fn legacy_confirm(&self, random: &[u8; 16]) -> [u8; 16] {
        c1(
            &self.crypto,
            &self.temporary_key(),
            random,
            &ConfirmInputs {
                request: &raw(&self.features.encode(SMP_PAIRING_REQUEST)),
                response: &raw(&self.peer_features.encode(SMP_PAIRING_RESPONSE)),
                initiating: &self.iat_addr,
                responding: &self.rat_addr,
            },
        )
    }

    /// The temporary key is known: commit to our random.
    pub(super) fn send_legacy_confirm(&mut self) -> Vec<Pdu> {
        self.state = PairingState::LegacyWaitConfirm;
        alloc::vec![Pdu {
            code: SMP_PAIRING_CONFIRM,
            payload: self.legacy_confirm(&self.na).to_vec(),
        }]
    }

    /// The responder has committed to its random: reveal ours.
    pub(super) fn on_legacy_confirm(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        self.peer_confirm = value(rx)?;
        self.state = PairingState::LegacyWaitRandom;
        Ok(alloc::vec![Pdu {
            code: SMP_PAIRING_RANDOM,
            payload: self.na.to_vec(),
        }])
    }

    /// The responder's random: check it against its confirm value, and have
    /// the link encrypted with the short term key.
    pub(super) fn on_legacy_random(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        self.nb = value(rx)?;
        if self.legacy_confirm(&self.nb) != self.peer_confirm {
            self.state = PairingState::Failed;
            return Err(PairingError::BadConfirm);
        }
        let stk = s1(&self.crypto, &self.temporary_key(), &self.nb, &self.na);
        self.ltk = cut_to_size(stk, self.key_size);
        self.state = PairingState::AuthComplete;
        Ok(Vec::new())
    }
}

// ── The responding side ────────────────────────────────────────────

impl<C: SmpCrypto> Responder<C> {
    /// [`Initiator::start_legacy`]. The initiator's Confirm may come before
    /// the user has answered, and is held then.
    pub(super) fn start_legacy(&mut self) -> Result<(), PairingError> {
        self.legacy = Some(LegacyKeys::draw(&self.crypto, self.key_size)?);
        match self.method {
            PairingMethod::PasskeyEntryResponderDisplays => {
                let passkey = self.generate_display_passkey()?;
                self.attention_pending = Some(SmpAttention::PasskeyNotify(passkey));
                self.state = ResponderState::LegacyWaitConfirm;
            }
            PairingMethod::PasskeyEntryInitiatorDisplays | PairingMethod::PasskeyEntryBothInput => {
                self.state = ResponderState::WaitPasskey;
                self.attention_pending = Some(SmpAttention::PasskeyRequest);
            }
            _ => {
                self.state = ResponderState::WaitUserConfirm;
                self.attention_pending = Some(SmpAttention::AuthorizePairing(0));
            }
        }
        Ok(())
    }

    /// The user has answered: go on with what the initiator has sent
    /// meanwhile.
    pub(super) fn legacy_answered(&mut self) -> Result<Vec<Pdu>, PairingError> {
        self.state = ResponderState::LegacyWaitConfirm;
        match self.held.take() {
            Some(confirm) => self.on_legacy_confirm(&confirm),
            None => Ok(Vec::new()),
        }
    }

    fn temporary_key(&self) -> [u8; 16] {
        passkey_as_128(self.passkey.unwrap_or(0))
    }

    /// The confirm value of `random`, ours or the initiator's.
    fn legacy_confirm(&self, random: &[u8; 16]) -> [u8; 16] {
        c1(
            &self.crypto,
            &self.temporary_key(),
            random,
            &ConfirmInputs {
                request: &raw(&self.features_peer.encode(SMP_PAIRING_REQUEST)),
                response: &raw(&self.features_local.encode(SMP_PAIRING_RESPONSE)),
                initiating: &self.iat_addr,
                responding: &self.rat_addr,
            },
        )
    }

    /// The initiator has committed to its random: commit to ours.
    pub(super) fn on_legacy_confirm(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        self.peer_confirm = value(rx)?;
        self.state = ResponderState::LegacyWaitRandom;
        Ok(alloc::vec![Pdu {
            code: SMP_PAIRING_CONFIRM,
            payload: self.legacy_confirm(&self.nb).to_vec(),
        }])
    }

    /// The initiator's random: check it against its confirm value and
    /// reveal ours. The initiator encrypts the link with the short term key
    /// next.
    pub(super) fn on_legacy_random(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        self.na = value(rx)?;
        if self.legacy_confirm(&self.na) != self.peer_confirm {
            self.state = ResponderState::Failed;
            return Err(PairingError::BadConfirm);
        }
        let stk = s1(&self.crypto, &self.temporary_key(), &self.nb, &self.na);
        self.ltk = cut_to_size(stk, self.key_size);
        self.state = ResponderState::AuthComplete;
        Ok(alloc::vec![Pdu {
            code: SMP_PAIRING_RANDOM,
            payload: self.nb.to_vec(),
        }])
    }
}
