// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no authenticated
// IPC ring and no KEM type).
// Linux kernel credits: see LICENSES.md.

//! SecureRing — an authenticated, encrypted channel over a Narf-Ring
//! pair (spec §3.6).
//!
//! Two SPSC rings, one per direction, carry [`Frame`]s. A
//! [`Handshake`] establishes per-direction AEAD keys from a hybrid
//! post-quantum KEM and authenticates both peers with pinned signature
//! keys; peers inside one trusted kernel image skip it
//! ([`SecureRing::co_trusted_pair`], [`SecureRing::from_direct_key`]).
//! After that every message is one AEAD record with a replay-checked
//! sequence number. The ring primitive is `narf_ipc`'s, unchanged:
//! its release/acquire index discipline, cache-line partitioning and
//! waker back-pressure carry over, so a full ring blocks
//! [`SecureRing::send`] on the ring's waker and [`SecureRing::recv`]
//! returns a `Result`.
//!
//! # Handshake (protocol version 1)
//!
//! Messages are `type(1) ‖ BE24(len) ‖ body`; the transcript is their
//! concatenation and `H` is SHA-256. I is the initiator, R the
//! responder.
//!
//! ```text
//! I → R  Hello    (plaintext)  ver=1 ‖ kem ‖ n ‖ aead[n] ‖ nonce_I(32) ‖ BE16(|ek|) ‖ ek
//! R → I  Reply    (plaintext)  ver=1 ‖ kem ‖ aead ‖ nonce_R(32) ‖ BE16(|ct|) ‖ ct
//! R → I  {Auth_R ‖ Finished_R}            under R's handshake keys
//! I → R  {Auth_I ‖ Finished_I}            under I's handshake keys
//! ```
//!
//! - `ek` is a fresh ephemeral encapsulation key of the hybrid KEM;
//!   R encapsulates to it, giving `ct` and the shared secret `ss`.
//!   The KEM is **X-Wing** (`"xwing"`, draft-connolly-cfrg-xwing-kem:
//!   ML-KEM-768 + X25519 under a SHA3-256 combiner) by default;
//!   `X25519MLKEM768` (`"x25519-mlkem768"`) is the alternative, and
//!   the initiator falls back to it when the crypto API does not
//!   provide X-Wing ([`Config::kems`]).
//!   X-Wing is the default because it is a self-contained KEM with its
//!   own IND-CCA proof whose combiner binds the X25519 ciphertext and
//!   public key, so its security does not lean on this protocol's
//!   transcript the way the TLS group's plain `ss_M ‖ ss_X`
//!   concatenation leans on TLS's; it is also the CFRG's general
//!   purpose hybrid and has a 32-byte decapsulation seed. Both keep
//!   confidentiality if either ML-KEM-768 or X25519 holds.
//! - `Auth` = `n ‖ n × (alg ‖ key_id(32) ‖ BE16(|sig|) ‖ sig)`: one
//!   signature per identity key of the sender, `key_id = H(public key)`,
//!   each over `"NARF SecureRing v1 " ‖ ("initiator auth" | "responder
//!   auth") ‖ 0x00 ‖ alg ‖ key_id ‖ H(transcript before Auth)`.
//!   Identities are Ed25519 (`"ed25519"`) and/or ML-DSA-65
//!   (`"mldsa65"`) through the crypto API. The receiver requires
//!   exactly one valid signature from each key it has pinned for the
//!   peer ([`PeerIdentity`]) and nothing else.
//! - `Finished` = `HMAC(finished_key, H(transcript through Auth))`.
//!
//! # Key schedule
//!
//! All HKDF-SHA-256 with the `"nsr1 "` label prefix
//! ([`schedule`]):
//!
//! ```text
//! hs      = HKDF-Extract("NARF SecureRing v1", ss)
//! i_hs    = Expand-Label(hs, "i hs", H(Hello ‖ Reply))     r_hs likewise "r hs"
//! master  = HKDF-Extract(Expand-Label(hs, "derived", ""), 0^32)
//! i_ap    = Expand-Label(master, "i ap", H(full transcript))   r_ap likewise "r ap"
//! finished_key = Expand-Label(x_hs, "finished", "")
//! key, iv = Expand-Label(secret, "key" | "iv", "")
//! next epoch secret = Expand-Label(secret, "upd", "")
//! ```
//!
//! Co-trusted peers (same kernel image, same TCB) skip the handshake:
//! `prk = HKDF-Extract(measurement, direct_key)`, `i_ap =
//! Expand-Label(prk, "i direct", "")`, `r_ap` likewise with `"r
//! direct"`; `measurement` is the running image's measured-boot digest,
//! so endpoints of different images never share keys.
//!
//! # Records
//!
//! See [`record`]: header in clear as AAD, nonce = IV ⊕ (direction bit ‖
//! 31-bit epoch ‖ 64-bit sequence), payloads up to [`INLINE_MAX`]
//! sealed inline in the slot and larger ones in a separate buffer with
//! the tag in the slot, a 128-entry sliding replay window
//! ([`replay`]) on receive, and a per-direction ratchet to the next
//! epoch after [`Config::rekey_after`] records. The receiver follows a
//! ratchet only when a record of the next epoch authenticates.
//!
//! # Keys
//!
//! Each endpoint holds a `Cap<Key<SecureRingKey>, Invoke>`; every
//! operation `invoke`s it, so revoking the key object stops the
//! channel and wipes its keys at the next operation. Every secret
//! (`ss`, handshake and traffic secrets, IVs, AEAD keys, identity
//! seeds) lives in `Zeroizing` storage; closing, failing, revocation
//! and drop wipe it.

mod channel;
mod handshake;
pub mod record;
pub mod replay;
pub mod schedule;
// Kernel targets and this crate's own host tests only. The smokes
// build real Narf-Rings, whose drop glue a debug host build shares
// from upstream objects that name kernel linker-script symbols; built
// into every downstream host test binary (each one links the
// `narf.tests` entries) they would break those links.
#[cfg(any(test, target_os = "none"))]
mod tests;

use alloc::vec::Vec;

use narf_capabilities::{Cap, Invoke, NoopOp};
use narf_ipc::{Consumer, Producer};
use zeroize::Zeroizing;

use crate::api::{self, CryptoError as ApiError};
use crate::{Key, KeyAlg, KeyAlgorithm};

pub use channel::SecureRing;
pub use handshake::{Handshake, Progress};
pub use record::{
    BulkRecord, ContentType, Frame, InlineRecord, RecordHeader, INLINE_MAX, MAX_EPOCH, MAX_MESSAGE,
    TAG_LEN,
};

/// Type-level marker: SecureRing channel key material (handshake and
/// traffic secrets of one endpoint).
#[derive(Copy, Clone, Debug)]
pub struct SecureRingKey;
impl KeyAlgorithm for SecureRingKey {
    const ALG: KeyAlg = KeyAlg::SecureRing;
    /// The traffic secrets come from a hybrid ML-KEM-768 + X25519
    /// handshake (or a 256-bit direct key) and key 256-bit AEADs.
    const PQ_SECURE: bool = true;
}

/// The capability an endpoint holds over its key material.
pub type KeyCap = Cap<Key<SecureRingKey>, Invoke>;

/// Protocol version.
pub const VERSION: u8 = 1;

/// Default [`Config::rekey_after`]: 2^24 records per epoch, under RFC
/// 8446 §5.5's AES-GCM limit of 2^24.5 full-size records.
pub const DEFAULT_REKEY_AFTER: u64 = 1 << 24;

/// Errors from SecureRing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The endpoint's key capability is revoked; its keys are wiped.
    KeyRevoked,
    /// A crypto API request failed.
    Crypto(ApiError),
    /// No entropy for a nonce or key.
    Entropy,
    /// Non-blocking send found the ring full; the message was not sent
    /// (its sequence number is spent).
    Full,
    /// The peer closed the channel (authenticated close).
    Closed,
    /// The ring closed without an authenticated close.
    Disconnected,
    /// A frame or handshake message is malformed.
    Decode,
    /// A frame or message is not valid in this state.
    Unexpected,
    /// The peer speaks another protocol version.
    Version,
    /// No KEM or AEAD in common, or an algorithm the API lacks.
    Unsupported,
    /// The peer's signatures do not match its pinned identity.
    BadIdentity,
    /// The peer's Finished MAC does not verify.
    BadFinished,
    /// A record failed authentication (discarded; nothing changed).
    Auth,
    /// A record's sequence number was already received.
    Replay,
    /// A record's sequence number is below the replay window.
    TooOld,
    /// A record's epoch is neither the current nor the next one.
    Epoch,
    /// A record claims the sender's own direction (reflection).
    Direction,
    /// Too many authentication failures; the keys are wiped.
    Poisoned,
    /// Key epochs exhausted; a new handshake is needed.
    Exhausted,
    /// The message exceeds [`MAX_MESSAGE`].
    TooLarge,
    /// The configuration or an identity is unusable.
    Config,
}

impl From<ApiError> for Error {
    fn from(e: ApiError) -> Self {
        match e {
            ApiError::Entropy => Error::Entropy,
            e => Error::Crypto(e),
        }
    }
}

/// Which side of the handshake an endpoint is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// Sends Hello; transmits with `i_ap` (direction bit 0).
    Initiator,
    /// Answers Hello; transmits with `r_ap` (direction bit 1).
    Responder,
}

impl Role {
    fn tx_dir(self) -> u8 {
        match self {
            Role::Initiator => record::DIR_I2R,
            Role::Responder => record::DIR_R2I,
        }
    }

    fn rx_dir(self) -> u8 {
        self.tx_dir() ^ 1
    }
}

/// Record AEAD.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Aead {
    /// ChaCha20-Poly1305 (RFC 8439), `rfc7539(chacha20,poly1305)`.
    ChaCha20Poly1305 = 1,
    /// AES-256-GCM, `gcm(aes)` with a 32-byte key.
    Aes256Gcm = 2,
}

impl Aead {
    /// Crypto API algorithm name.
    pub const fn api_name(self) -> &'static str {
        match self {
            Aead::ChaCha20Poly1305 => "rfc7539(chacha20,poly1305)",
            Aead::Aes256Gcm => "gcm(aes)",
        }
    }

    /// Key length.
    pub const fn key_len(self) -> usize {
        32
    }

    /// Wire identifier.
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// From a wire identifier.
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Aead::ChaCha20Poly1305),
            2 => Some(Aead::Aes256Gcm),
            _ => None,
        }
    }

    /// Preference order for this CPU: AES-256-GCM first when a
    /// CPU-instruction or offload `gcm(aes)` outranks the generic one,
    /// else ChaCha20-Poly1305 first (both are constant-time in
    /// software).
    pub fn preferred() -> Vec<Aead> {
        let hw = api::alloc_aead(Aead::Aes256Gcm.api_name())
            .map(|t| t.info().priority > api::PRIORITY_GENERIC)
            .unwrap_or(false);
        if hw {
            alloc::vec![Aead::Aes256Gcm, Aead::ChaCha20Poly1305]
        } else {
            alloc::vec![Aead::ChaCha20Poly1305, Aead::Aes256Gcm]
        }
    }
}

/// Handshake KEM.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kem {
    /// X-Wing (draft-connolly-cfrg-xwing-kem), `"xwing"`. Default.
    XWing = 1,
    /// X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem), `"x25519-mlkem768"`.
    X25519MlKem768 = 2,
}

impl Kem {
    /// Crypto API algorithm name.
    pub const fn api_name(self) -> &'static str {
        match self {
            Kem::XWing => "xwing",
            Kem::X25519MlKem768 => "x25519-mlkem768",
        }
    }

    /// Wire identifier.
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// From a wire identifier.
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Kem::XWing),
            2 => Some(Kem::X25519MlKem768),
            _ => None,
        }
    }
}

/// Identity signature algorithm.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SigAlg {
    /// Ed25519 (RFC 8032), `"ed25519"`; 32-byte seed.
    Ed25519 = 1,
    /// ML-DSA-65 (FIPS 204), `"mldsa65"`; 32-byte seed ξ.
    MlDsa65 = 2,
}

impl SigAlg {
    /// Crypto API algorithm name.
    pub const fn api_name(self) -> &'static str {
        match self {
            SigAlg::Ed25519 => "ed25519",
            SigAlg::MlDsa65 => "mldsa65",
        }
    }

    /// Wire identifier.
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// From a wire identifier.
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(SigAlg::Ed25519),
            2 => Some(SigAlg::MlDsa65),
            _ => None,
        }
    }

    /// Seed length of a private key.
    pub const fn seed_len(self) -> usize {
        32
    }
}

/// Channel configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// KEMs in preference order: an initiator uses the first one the
    /// crypto API provides, a responder accepts any of them.
    pub kems: Vec<Kem>,
    /// AEADs in preference order: an initiator offers all of them, a
    /// responder picks the first offered one it also lists.
    pub aeads: Vec<Aead>,
    /// Records per key epoch before the sender ratchets (at least 1).
    pub rekey_after: u64,
    /// Authentication failures tolerated before the channel wipes its
    /// keys and refuses further use.
    pub max_auth_failures: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            kems: alloc::vec![Kem::XWing, Kem::X25519MlKem768],
            aeads: Aead::preferred(),
            rekey_after: DEFAULT_REKEY_AFTER,
            max_auth_failures: 64,
        }
    }
}

impl Config {
    fn check(&self) -> Result<(), Error> {
        if self.kems.is_empty() || self.aeads.is_empty() || self.rekey_after == 0 {
            return Err(Error::Config);
        }
        Ok(())
    }
}

struct LocalKey {
    alg: SigAlg,
    secret: Zeroizing<Vec<u8>>,
    public: Vec<u8>,
}

/// This endpoint's identity: one or more signature private keys
/// (seeds), wiped on drop. The handshake signs with every key.
#[derive(Default)]
pub struct LocalIdentity {
    keys: Vec<LocalKey>,
}

impl core::fmt::Debug for LocalIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list()
            .entries(self.keys.iter().map(|k| k.alg))
            .finish()
    }
}

impl LocalIdentity {
    /// No keys.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a private key (`alg`'s seed encoding); derives its public
    /// key through the crypto API.
    pub fn add(&mut self, alg: SigAlg, secret: &[u8]) -> Result<(), Error> {
        if self.keys.iter().any(|k| k.alg == alg) {
            return Err(Error::Config);
        }
        let mut tfm = api::alloc_sig(alg.api_name()).map_err(|e| match e {
            ApiError::NotFound => Error::Unsupported,
            e => e.into(),
        })?;
        tfm.set_priv_key(secret)?;
        let public = tfm.public_key().ok_or(Error::Config)?.to_vec();
        self.keys.push(LocalKey {
            alg,
            secret: Zeroizing::new(secret.to_vec()),
            public,
        });
        Ok(())
    }

    /// A fresh identity with one key per algorithm in `algs`, seeded
    /// from the key-material entropy source.
    pub fn generate(algs: &[SigAlg]) -> Result<Self, Error> {
        let mut id = Self::new();
        for &alg in algs {
            let mut seed = Zeroizing::new(alloc::vec![0u8; alg.seed_len()]);
            crate::try_fill_key_material(&mut seed).map_err(|_| Error::Entropy)?;
            id.add(alg, &seed)?;
        }
        Ok(id)
    }

    /// The public half, to pin at the peer.
    pub fn public(&self) -> PeerIdentity {
        PeerIdentity {
            keys: self
                .keys
                .iter()
                .map(|k| (k.alg, k.public.clone()))
                .collect(),
        }
    }

    /// Whether there are no keys.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// The peer's pinned public keys. The handshake requires a valid
/// signature from each of them and accepts no others.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerIdentity {
    keys: Vec<(SigAlg, Vec<u8>)>,
}

impl PeerIdentity {
    /// No keys.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin `public` as the peer's `alg` key (replacing any earlier
    /// pin for `alg`).
    pub fn pin(&mut self, alg: SigAlg, public: &[u8]) {
        self.keys.retain(|(a, _)| *a != alg);
        self.keys.push((alg, public.to_vec()));
    }

    /// Whether nothing is pinned.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// One endpoint's rings: it sends on `tx` and receives on `rx`.
#[derive(Debug)]
pub struct RingEnd<const N: usize> {
    tx: Producer<Frame, N>,
    rx: Consumer<Frame, N>,
}

impl<const N: usize> RingEnd<N> {
    /// Pair a producer (to the peer) with a consumer (from the peer).
    pub fn new(tx: Producer<Frame, N>, rx: Consumer<Frame, N>) -> Self {
        Self { tx, rx }
    }

    /// The producer and consumer.
    pub fn into_parts(self) -> (Producer<Frame, N>, Consumer<Frame, N>) {
        (self.tx, self.rx)
    }
}

/// Two fresh rings cross-connected: what one end sends the other
/// receives.
pub fn ring_pair<const N: usize>() -> (RingEnd<N>, RingEnd<N>) {
    let (a_tx, b_rx) = narf_ipc::channel::<Frame, N>();
    let (b_tx, a_rx) = narf_ipc::channel::<Frame, N>();
    (RingEnd::new(a_tx, a_rx), RingEnd::new(b_tx, b_rx))
}

/// `invoke` the endpoint's key capability (spec §3.3: holding a cap
/// proves a prior grant, only `invoke` proves it is still valid).
fn check_cap(cap: &KeyCap) -> Result<(), Error> {
    cap.invoke(NoopOp).map_err(|_| Error::KeyRevoked)
}
