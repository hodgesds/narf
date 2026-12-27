// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/net/wireguard/noise.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/wireguard/noise.c
//   Original authors: Jason A. Donenfeld
// - drivers/net/wireguard/noise.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/wireguard/noise.h
//   Original authors: Jason A. Donenfeld
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The Noise_IKpsk2 handshake and transport keypairs (whitepaper §5.4,
//! wireguard.com/protocol). The handshake computation is the
//! whitepaper's; the keypair rotation, the initiation timestamp and flood
//! checks and the message-counter limits follow Linux's `noise.c`.
//!
//! ```text
//! Ci := HASH(CONSTRUCTION)          Hi := HASH(HASH(Ci || IDENTIFIER) || Sr_pub)
//! initiation:  Hi := HASH(Hi || Ei_pub);  Ci := KDF1(Ci, Ei_pub)
//!              (Ci, k) := KDF2(Ci, DH(Ei_priv, Sr_pub))
//!              static := AEAD(k, 0, Si_pub, Hi);      Hi := HASH(Hi || static)
//!              (Ci, k) := KDF2(Ci, DH(Si_priv, Sr_pub))
//!              timestamp := AEAD(k, 0, TAI64N, Hi);   Hi := HASH(Hi || timestamp)
//! response:    Hr := HASH(Hr || Er_pub);  Cr := KDF1(Cr, Er_pub)
//!              Cr := KDF1(Cr, DH(Er_priv, Ei_pub));  Cr := KDF1(Cr, DH(Er_priv, Si_pub))
//!              (Cr, t, k) := KDF3(Cr, Q);  Hr := HASH(Hr || t)
//!              empty := AEAD(k, 0, ε, Hr);  Hr := HASH(Hr || empty)
//! session:     (T_send, T_recv) := KDF2(C, ε)  (initiator; swapped for responder)
//! ```
//!
//! The handshake state of a peer and its static identity are zeroed when
//! dropped; a keypair's keys are zeroed when the keypair goes.

extern crate alloc;

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_lib::sync::SharedRegistryLock;
use zeroize::{Zeroize, Zeroizing};

use super::primitives::{
    aead_open, aead_seal, dh, dh_generate, dh_public, hash, kdf1, kdf2, kdf3, HASH_LEN, KEY_LEN,
    TAG_LEN,
};
use super::replay::ReplayCounter;
use super::timers::{REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME_NS, REKEY_AFTER_MESSAGES};

/// `CONSTRUCTION` and `IDENTIFIER` of the protocol.
pub const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";

pub const PUBLIC_KEY_LEN: usize = 32;
pub const SYMMETRIC_KEY_LEN: usize = 32;
pub const TIMESTAMP_LEN: usize = 12;
/// Initiations one peer may have consumed per second.
pub const INITIATIONS_PER_SECOND: u64 = 50;
const NSEC_PER_SEC: u64 = 1_000_000_000;

/// Offsets inside the handshake messages (whitepaper §5.4.2, §5.4.3).
pub mod layout {
    pub const INIT_SENDER: usize = 4;
    pub const INIT_EPHEMERAL: usize = 8;
    pub const INIT_STATIC: usize = 40;
    pub const INIT_TIMESTAMP: usize = 88;
    pub const INIT_MAC1: usize = 116;
    pub const INIT_MAC2: usize = 132;
    pub const INIT_LEN: usize = 148;
    pub const RESP_SENDER: usize = 4;
    pub const RESP_RECEIVER: usize = 8;
    pub const RESP_EPHEMERAL: usize = 12;
    pub const RESP_EMPTY: usize = 44;
    pub const RESP_MAC1: usize = 60;
    pub const RESP_MAC2: usize = 76;
    pub const RESP_LEN: usize = 92;
    pub const DATA_HEADER_LEN: usize = 16;
}
use layout::*;

/// `Ci` and `HASH(Ci || IDENTIFIER)`, the two constants every handshake
/// starts from.
fn initial_chain() -> ([u8; HASH_LEN], [u8; HASH_LEN]) {
    let ck = hash(&[CONSTRUCTION]);
    let h = hash(&[&ck, IDENTIFIER]);
    (ck, h)
}

/// The device's static key pair (`noise_static_identity`).
#[derive(Default)]
pub struct StaticIdentity {
    private: Zeroizing<[u8; 32]>,
    public: [u8; 32],
    has_identity: bool,
}

impl core::fmt::Debug for StaticIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StaticIdentity")
            .field("public", &self.public)
            .field("has_identity", &self.has_identity)
            .finish_non_exhaustive()
    }
}

/// Clamp an X25519 private key (RFC 7748 §5).
pub fn clamp(key: &mut [u8; 32]) {
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
}

impl StaticIdentity {
    /// Set the private key. It is stored clamped; an all-zero key leaves
    /// the device without an identity.
    pub fn set_private(&mut self, key: &[u8; 32]) {
        let mut k = Zeroizing::new(*key);
        if k.iter().all(|b| *b == 0) {
            self.private = k;
            self.public = [0; 32];
            self.has_identity = false;
            return;
        }
        clamp(&mut k);
        self.public = dh_public(&k);
        self.has_identity = true;
        self.private = k;
    }

    pub fn has_identity(&self) -> bool {
        self.has_identity
    }

    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }

    pub fn private(&self) -> &[u8; 32] {
        &self.private
    }
}

/// Where a peer's handshake stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HandshakeState {
    #[default]
    Zeroed,
    CreatedInitiation,
    ConsumedInitiation,
    CreatedResponse,
    ConsumedResponse,
}

/// A peer's handshake (`noise_handshake`).
#[derive(Default)]
pub struct Handshake {
    pub state: HandshakeState,
    pub remote_static: [u8; 32],
    remote_ephemeral: [u8; 32],
    /// DH(local static, remote static); zero when the device has no
    /// identity or the peer's key is a low-order point.
    precomputed_static_static: [u8; 32],
    pub preshared_key: [u8; 32],
    hash: [u8; HASH_LEN],
    chaining_key: [u8; HASH_LEN],
    ephemeral_private: [u8; 32],
    latest_timestamp: [u8; TIMESTAMP_LEN],
    /// Our index for this handshake (the sender index we put on the wire).
    pub local_index: u32,
    /// The peer's index (the receiver index we put on the wire).
    pub remote_index: u32,
    last_initiation_consumption: Option<u64>,
}

impl core::fmt::Debug for Handshake {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Handshake")
            .field("state", &self.state)
            .field("remote_static", &self.remote_static)
            .field("local_index", &self.local_index)
            .field("remote_index", &self.remote_index)
            .finish_non_exhaustive()
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        self.zero_all();
    }
}

/// The part of a consumed initiation decided before the peer is known:
/// the sender's static key and the running hash / chaining key.
pub struct PartialInitiation {
    pub remote_static: [u8; 32],
    remote_ephemeral: [u8; 32],
    sender_index: u32,
    hash: [u8; HASH_LEN],
    chaining_key: Zeroizing<[u8; HASH_LEN]>,
}

impl core::fmt::Debug for PartialInitiation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PartialInitiation")
            .field("remote_static", &self.remote_static)
            .field("sender_index", &self.sender_index)
            .finish_non_exhaustive()
    }
}

/// First half of consuming an initiation (responder): decrypt the
/// initiator's static key with the device's identity. The caller finds the
/// peer by that key and finishes with [`Handshake::consume_initiation`].
pub fn begin_consume_initiation(
    identity: &StaticIdentity,
    msg: &[u8],
) -> Option<PartialInitiation> {
    if !identity.has_identity || msg.len() != INIT_LEN {
        return None;
    }
    let (ck0, h0) = initial_chain();
    let mut h = hash(&[&h0, &identity.public]);
    let e: [u8; 32] = msg[INIT_EPHEMERAL..INIT_EPHEMERAL + 32].try_into().ok()?;
    h = hash(&[&h, &e]);
    let mut ck = Zeroizing::new(kdf1(&ck0, &e));
    let ss = Zeroizing::new(dh(identity.private(), &e)?);
    let (c, key) = kdf2(&ck, &*ss);
    *ck = *c;
    let mut static_buf = [0u8; 32 + TAG_LEN];
    static_buf.copy_from_slice(&msg[INIT_STATIC..INIT_STATIC + 32 + TAG_LEN]);
    if !aead_open(&key, 0, &h, &mut static_buf) {
        return None;
    }
    h = hash(&[&h, &msg[INIT_STATIC..INIT_STATIC + 32 + TAG_LEN]]);
    let remote_static: [u8; 32] = static_buf[..32].try_into().ok()?;
    Some(PartialInitiation {
        remote_static,
        remote_ephemeral: e,
        sender_index: u32::from_le_bytes(msg[INIT_SENDER..INIT_SENDER + 4].try_into().ok()?),
        hash: h,
        chaining_key: ck,
    })
}

/// A keypair's role in its peer's set (`noise_keypairs`).
#[derive(Debug, Default)]
pub struct Keypairs {
    pub previous: Option<alloc::sync::Arc<Keypair>>,
    pub current: Option<alloc::sync::Arc<Keypair>>,
    /// A responder's keypair awaiting the initiator's first data packet.
    pub next: Option<alloc::sync::Arc<Keypair>>,
}

impl Keypairs {
    /// Every keypair, for index-table cleanup.
    pub fn all(&self) -> impl Iterator<Item = &alloc::sync::Arc<Keypair>> {
        [&self.previous, &self.current, &self.next]
            .into_iter()
            .flatten()
    }

    /// Install a new keypair. The initiator uses it at once (the previous
    /// current, or an unconfirmed next, becomes previous); the responder
    /// holds it as next until the initiator's first data packet confirms
    /// it, and drops its previous. Returns the keypairs that left the set.
    pub fn add(
        &mut self,
        new: alloc::sync::Arc<Keypair>,
    ) -> alloc::vec::Vec<alloc::sync::Arc<Keypair>> {
        let mut gone = alloc::vec::Vec::new();
        if new.is_initiator {
            if let Some(next) = self.next.take() {
                gone.extend(self.previous.replace(next));
                gone.extend(self.current.take());
            } else {
                gone.extend(self.previous.take());
                self.previous = self.current.take();
            }
            self.current = Some(new);
        } else {
            gone.extend(self.next.replace(new));
            gone.extend(self.previous.take());
        }
        gone
    }

    /// A data packet arrived on `kp`. If it is the pending next keypair it
    /// becomes current (key confirmation); returns `true` then, and the
    /// keypair that left the set.
    pub fn received_with(
        &mut self,
        kp: &alloc::sync::Arc<Keypair>,
    ) -> (bool, Option<alloc::sync::Arc<Keypair>>) {
        if !self
            .next
            .as_ref()
            .is_some_and(|n| alloc::sync::Arc::ptr_eq(n, kp))
        {
            return (false, None);
        }
        let next = self.next.take();
        let gone = self.previous.take();
        self.previous = self.current.take();
        self.current = next;
        (true, gone)
    }

    /// Take every keypair out (`wg_noise_keypairs_clear`).
    pub fn clear(&mut self) -> alloc::vec::Vec<alloc::sync::Arc<Keypair>> {
        [self.previous.take(), self.current.take(), self.next.take()]
            .into_iter()
            .flatten()
            .collect()
    }

    /// Stop sending on the current and next keypairs (a new private key
    /// makes them meaningless).
    pub fn expire_current(&self) {
        for kp in [&self.current, &self.next].into_iter().flatten() {
            kp.sending_valid.store(false, Ordering::Release);
        }
    }
}

/// A transport session (`noise_keypair`).
pub struct Keypair {
    sending_key: Zeroizing<[u8; KEY_LEN]>,
    receiving_key: Zeroizing<[u8; KEY_LEN]>,
    sending_counter: AtomicU64,
    receiving_counter: SharedRegistryLock<ReplayCounter>,
    sending_valid: AtomicBool,
    receiving_valid: AtomicBool,
    /// Monotonic time the session was derived.
    pub birthdate_ns: u64,
    pub is_initiator: bool,
    pub local_index: u32,
    pub remote_index: u32,
    /// Device-unique id, for logging and tests.
    pub internal_id: u64,
}

impl core::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keypair")
            .field("is_initiator", &self.is_initiator)
            .field("local_index", &self.local_index)
            .field("remote_index", &self.remote_index)
            .field("internal_id", &self.internal_id)
            .finish_non_exhaustive()
    }
}

/// Why a packet could not be encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptError {
    /// The keypair is too old, used up, or invalidated: a new handshake
    /// is needed.
    Expired,
}

/// The padded length of a `len`-byte plaintext under `mtu`: up to a
/// multiple of 16, but not past the MTU (whitepaper §5.4.6).
pub fn padded_len(len: usize, mtu: usize) -> usize {
    if mtu == 0 {
        return len.next_multiple_of(16);
    }
    let last_unit = len % mtu;
    let padded = last_unit.next_multiple_of(16).min(mtu);
    len + padded.saturating_sub(last_unit)
}

/// The AEAD nonce counter field: 32 zero bits then the 64-bit LE counter
/// (handled by `aead_seal` / `aead_open`).
impl Keypair {
    pub fn sending_counter(&self) -> u64 {
        self.sending_counter.load(Ordering::Relaxed)
    }

    /// Whether this keypair may still send at `now`.
    pub fn can_send(&self, now: u64) -> bool {
        self.sending_valid.load(Ordering::Acquire)
            && now.saturating_sub(self.birthdate_ns) < REJECT_AFTER_TIME_NS
            && self.sending_counter.load(Ordering::Relaxed) < REJECT_AFTER_MESSAGES
    }

    /// Whether the session should be renewed after a send (initiator only):
    /// Rekey-After-Messages or Rekey-After-Time.
    pub fn wants_rekey_on_send(&self, now: u64) -> bool {
        self.is_initiator
            && (self.sending_counter.load(Ordering::Relaxed) > REKEY_AFTER_MESSAGES
                || now.saturating_sub(self.birthdate_ns) > super::timers::REKEY_AFTER_TIME_NS)
    }

    /// Encrypt `packet` (padded under `mtu`) into a transport-data message.
    pub fn encrypt(
        &self,
        packet: &[u8],
        mtu: usize,
        now: u64,
    ) -> Result<alloc::vec::Vec<u8>, EncryptError> {
        if !self.can_send(now) {
            self.sending_valid.store(false, Ordering::Release);
            return Err(EncryptError::Expired);
        }
        let counter = self.sending_counter.fetch_add(1, Ordering::Relaxed);
        if counter >= REJECT_AFTER_MESSAGES {
            self.sending_valid.store(false, Ordering::Release);
            return Err(EncryptError::Expired);
        }
        let padded = padded_len(packet.len(), mtu);
        let mut out = alloc::vec![0u8; DATA_HEADER_LEN + padded + TAG_LEN];
        out[..DATA_HEADER_LEN].copy_from_slice(&crate::wireguard::build_transport_header(
            self.remote_index,
            counter,
        ));
        out[DATA_HEADER_LEN..DATA_HEADER_LEN + packet.len()].copy_from_slice(packet);
        aead_seal(
            &self.sending_key,
            counter,
            &[],
            &mut out[DATA_HEADER_LEN..],
            padded,
        );
        Ok(out)
    }

    /// Decrypt a transport-data message in place. On success returns the
    /// counter and the plaintext (still padded) as a range of `msg`. The
    /// replay window is checked after authentication.
    pub fn decrypt(&self, msg: &mut [u8], now: u64) -> Option<(u64, core::ops::Range<usize>)> {
        if msg.len() < DATA_HEADER_LEN + TAG_LEN
            || !self.receiving_valid.load(Ordering::Acquire)
            || now.saturating_sub(self.birthdate_ns) >= REJECT_AFTER_TIME_NS
        {
            return None;
        }
        let counter = u64::from_le_bytes(msg[8..16].try_into().ok()?);
        if counter >= REJECT_AFTER_MESSAGES || !self.receiving_counter.lock().would_accept(counter)
        {
            return None;
        }
        if !aead_open(
            &self.receiving_key,
            counter,
            &[],
            &mut msg[DATA_HEADER_LEN..],
        ) {
            return None;
        }
        if !self.receiving_counter.lock().check_and_update(counter) {
            return None;
        }
        Some((counter, DATA_HEADER_LEN..msg.len() - TAG_LEN))
    }

    /// Invalidate both directions.
    pub fn invalidate(&self) {
        self.sending_valid.store(false, Ordering::Release);
        self.receiving_valid.store(false, Ordering::Release);
    }
}

impl Handshake {
    /// Set up for a peer with static key `remote_static` (and recompute the
    /// static-static DH).
    pub fn new(
        identity: &StaticIdentity,
        remote_static: &[u8; 32],
        psk: Option<&[u8; 32]>,
    ) -> Self {
        let mut h = Self {
            remote_static: *remote_static,
            ..Self::default()
        };
        if let Some(psk) = psk {
            h.preshared_key = *psk;
        }
        h.precompute_static_static(identity);
        h
    }

    /// `wg_noise_precompute_static_static`.
    pub fn precompute_static_static(&mut self, identity: &StaticIdentity) {
        self.precomputed_static_static = if identity.has_identity {
            dh(identity.private(), &self.remote_static).unwrap_or([0; 32])
        } else {
            [0; 32]
        };
    }

    /// Zero the transient handshake state (`handshake_zero`): the keys,
    /// hash and chaining key go; the peer's static and preshared keys,
    /// the timestamp high-water mark and the flood limit stay.
    pub fn zero(&mut self) {
        self.remote_ephemeral.zeroize();
        self.hash.zeroize();
        self.chaining_key.zeroize();
        self.ephemeral_private.zeroize();
        self.remote_index = 0;
        self.state = HandshakeState::Zeroed;
    }

    fn zero_all(&mut self) {
        self.zero();
        self.precomputed_static_static.zeroize();
        self.preshared_key.zeroize();
    }

    /// Build a handshake initiation (MACs left zero for the cookie layer)
    /// with `local_index` as its sender index and `timestamp` (TAI64N). `None`
    /// also until the random pool is seeded.
    pub fn create_initiation(
        &mut self,
        identity: &StaticIdentity,
        local_index: u32,
        timestamp: &[u8; TIMESTAMP_LEN],
    ) -> Option<[u8; INIT_LEN]> {
        self.create_initiation_with(identity, local_index, timestamp, dh_generate()?)
    }

    /// [`Self::create_initiation`] with a given ephemeral private key
    /// (known-answer tests).
    pub(crate) fn create_initiation_with(
        &mut self,
        identity: &StaticIdentity,
        local_index: u32,
        timestamp: &[u8; TIMESTAMP_LEN],
        eph: Zeroizing<[u8; 32]>,
    ) -> Option<[u8; INIT_LEN]> {
        if !identity.has_identity || self.precomputed_static_static == [0; 32] {
            return None;
        }
        let (ck0, h0) = initial_chain();
        let mut h = hash(&[&h0, &self.remote_static]);
        let mut msg = [0u8; INIT_LEN];
        msg[0] = 1;
        msg[INIT_SENDER..INIT_SENDER + 4].copy_from_slice(&local_index.to_le_bytes());
        let e_pub = dh_public(&eph);
        msg[INIT_EPHEMERAL..INIT_EPHEMERAL + 32].copy_from_slice(&e_pub);
        h = hash(&[&h, &e_pub]);
        let mut ck = Zeroizing::new(kdf1(&ck0, &e_pub));
        let es = Zeroizing::new(dh(&eph, &self.remote_static)?);
        let (c, key) = kdf2(&ck, &*es);
        *ck = *c;
        msg[INIT_STATIC..INIT_STATIC + 32].copy_from_slice(identity.public());
        aead_seal(
            &key,
            0,
            &h,
            &mut msg[INIT_STATIC..INIT_STATIC + 32 + TAG_LEN],
            32,
        );
        h = hash(&[&h, &msg[INIT_STATIC..INIT_STATIC + 32 + TAG_LEN]]);
        let (c, key) = kdf2(&ck, &self.precomputed_static_static);
        *ck = *c;
        msg[INIT_TIMESTAMP..INIT_TIMESTAMP + TIMESTAMP_LEN].copy_from_slice(timestamp);
        aead_seal(
            &key,
            0,
            &h,
            &mut msg[INIT_TIMESTAMP..INIT_TIMESTAMP + TIMESTAMP_LEN + TAG_LEN],
            TIMESTAMP_LEN,
        );
        h = hash(&[
            &h,
            &msg[INIT_TIMESTAMP..INIT_TIMESTAMP + TIMESTAMP_LEN + TAG_LEN],
        ]);
        self.hash = h;
        self.chaining_key = *ck;
        self.ephemeral_private = *eph;
        self.local_index = local_index;
        self.remote_index = 0;
        self.state = HandshakeState::CreatedInitiation;
        Some(msg)
    }

    /// Second half of consuming an initiation: decrypt the timestamp with
    /// this peer's static-static secret, refuse a replayed timestamp or an
    /// initiation sooner than 1/`INITIATIONS_PER_SECOND` after the last
    /// one consumed, and record the handshake.
    pub fn consume_initiation(&mut self, p: PartialInitiation, msg: &[u8], now: u64) -> bool {
        if msg.len() != INIT_LEN || self.precomputed_static_static == [0; 32] {
            return false;
        }
        let (ck, key) = kdf2(&p.chaining_key, &self.precomputed_static_static);
        let mut ts = [0u8; TIMESTAMP_LEN + TAG_LEN];
        ts.copy_from_slice(&msg[INIT_TIMESTAMP..INIT_TIMESTAMP + TIMESTAMP_LEN + TAG_LEN]);
        if !aead_open(&key, 0, &p.hash, &mut ts) {
            return false;
        }
        let h = hash(&[
            &p.hash,
            &msg[INIT_TIMESTAMP..INIT_TIMESTAMP + TIMESTAMP_LEN + TAG_LEN],
        ]);
        let timestamp: [u8; TIMESTAMP_LEN] = match ts[..TIMESTAMP_LEN].try_into() {
            Ok(t) => t,
            Err(_) => return false,
        };
        let replay = timestamp <= self.latest_timestamp;
        let flood = self
            .last_initiation_consumption
            .is_some_and(|last| now < last + NSEC_PER_SEC / INITIATIONS_PER_SECOND);
        if replay || flood {
            return false;
        }
        self.remote_ephemeral = p.remote_ephemeral;
        self.remote_index = p.sender_index;
        self.latest_timestamp = timestamp;
        self.hash = h;
        self.chaining_key = *ck;
        if self
            .last_initiation_consumption
            .is_none_or(|last| last < now)
        {
            self.last_initiation_consumption = Some(now);
        }
        self.state = HandshakeState::ConsumedInitiation;
        true
    }

    /// Build the response to a consumed initiation (MACs left zero). `None`
    /// also until the random pool is seeded: the initiator asks again.
    pub fn create_response(&mut self, local_index: u32) -> Option<[u8; RESP_LEN]> {
        self.create_response_with(local_index, dh_generate()?)
    }

    /// [`Self::create_response`] with a given ephemeral private key
    /// (known-answer tests).
    pub(crate) fn create_response_with(
        &mut self,
        local_index: u32,
        eph: Zeroizing<[u8; 32]>,
    ) -> Option<[u8; RESP_LEN]> {
        if self.state != HandshakeState::ConsumedInitiation {
            return None;
        }
        let mut msg = [0u8; RESP_LEN];
        msg[0] = 2;
        msg[RESP_SENDER..RESP_SENDER + 4].copy_from_slice(&local_index.to_le_bytes());
        msg[RESP_RECEIVER..RESP_RECEIVER + 4].copy_from_slice(&self.remote_index.to_le_bytes());
        let e_pub = dh_public(&eph);
        msg[RESP_EPHEMERAL..RESP_EPHEMERAL + 32].copy_from_slice(&e_pub);
        let mut h = hash(&[&self.hash, &e_pub]);
        let mut ck = Zeroizing::new(kdf1(&self.chaining_key, &e_pub));
        let ee = Zeroizing::new(dh(&eph, &self.remote_ephemeral)?);
        *ck = kdf1(&ck, &*ee);
        let se = Zeroizing::new(dh(&eph, &self.remote_static)?);
        *ck = kdf1(&ck, &*se);
        let (c, t, key) = kdf3(&ck, &self.preshared_key);
        *ck = *c;
        h = hash(&[&h, &*t]);
        aead_seal(&key, 0, &h, &mut msg[RESP_EMPTY..RESP_EMPTY + TAG_LEN], 0);
        h = hash(&[&h, &msg[RESP_EMPTY..RESP_EMPTY + TAG_LEN]]);
        self.hash = h;
        self.chaining_key = *ck;
        self.ephemeral_private = *eph;
        self.local_index = local_index;
        self.state = HandshakeState::CreatedResponse;
        Some(msg)
    }

    /// Consume a response to our initiation (initiator). The caller matched
    /// its receiver index to this handshake.
    pub fn consume_response(&mut self, identity: &StaticIdentity, msg: &[u8]) -> bool {
        if self.state != HandshakeState::CreatedInitiation
            || msg.len() != RESP_LEN
            || !identity.has_identity
        {
            return false;
        }
        let Ok(e) = <[u8; 32]>::try_from(&msg[RESP_EPHEMERAL..RESP_EPHEMERAL + 32]) else {
            return false;
        };
        let mut h = hash(&[&self.hash, &e]);
        let mut ck = Zeroizing::new(kdf1(&self.chaining_key, &e));
        let Some(ee) = dh(&self.ephemeral_private, &e).map(Zeroizing::new) else {
            return false;
        };
        *ck = kdf1(&ck, &*ee);
        let Some(se) = dh(identity.private(), &e).map(Zeroizing::new) else {
            return false;
        };
        *ck = kdf1(&ck, &*se);
        let (c, t, key) = kdf3(&ck, &self.preshared_key);
        *ck = *c;
        h = hash(&[&h, &*t]);
        let mut empty = [0u8; TAG_LEN];
        empty.copy_from_slice(&msg[RESP_EMPTY..RESP_EMPTY + TAG_LEN]);
        if !aead_open(&key, 0, &h, &mut empty) {
            return false;
        }
        h = hash(&[&h, &msg[RESP_EMPTY..RESP_EMPTY + TAG_LEN]]);
        self.remote_ephemeral = e;
        self.remote_index = u32::from_le_bytes(
            msg[RESP_SENDER..RESP_SENDER + 4]
                .try_into()
                .unwrap_or([0; 4]),
        );
        self.hash = h;
        self.chaining_key = *ck;
        self.state = HandshakeState::ConsumedResponse;
        true
    }

    /// Derive the transport keypair of a finished handshake (initiator after
    /// consuming the response, responder after creating it) and zero the
    /// handshake.
    pub fn derive_keypair(&mut self, now: u64, internal_id: u64) -> Option<Keypair> {
        let is_initiator = match self.state {
            HandshakeState::ConsumedResponse => true,
            HandshakeState::CreatedResponse => false,
            _ => return None,
        };
        let (t1, t2) = kdf2(&self.chaining_key, &[]);
        let (sending_key, receiving_key) = if is_initiator { (t1, t2) } else { (t2, t1) };
        let kp = Keypair {
            sending_key,
            receiving_key,
            sending_counter: AtomicU64::new(0),
            receiving_counter: SharedRegistryLock::new(ReplayCounter::new()),
            sending_valid: AtomicBool::new(true),
            receiving_valid: AtomicBool::new(true),
            birthdate_ns: now,
            is_initiator,
            local_index: self.local_index,
            remote_index: self.remote_index,
            internal_id,
        };
        self.zero();
        Some(kp)
    }
}

/// TAI64N of a wall-clock time (whitepaper §5.4.2): 8 bytes big-endian
/// seconds offset by 2^62 (plus the 10 s TAI−UTC base of the label),
/// then 4 bytes big-endian nanoseconds. The nanoseconds are rounded down
/// to a power-of-two step below 1/`INITIATIONS_PER_SECOND` s so the
/// timestamp does not leak a fine-grained clock.
pub fn tai64n(unix_secs: u64, nanos: u32) -> [u8; TIMESTAMP_LEN] {
    const STEP: u32 = 1 << 24; // 16.7 ms < 20 ms
    let mut out = [0u8; TIMESTAMP_LEN];
    out[..8].copy_from_slice(&(0x4000_0000_0000_000a_u64 + unix_secs).to_be_bytes());
    out[8..].copy_from_slice(&(nanos & !(STEP - 1)).to_be_bytes());
    out
}
