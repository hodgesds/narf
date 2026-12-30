// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SMP — Security Manager Protocol (clean-room).
//!
//! Spec: Bluetooth Core Specification 5.3 Vol 3 Part H. Public
//! Bluetooth SIG document. Which pairings are refused, and with which
//! reason code, follows Linux `net/bluetooth/smp.c`.
//!   <https://www.bluetooth.com/specifications/specs/core-specification/>
//!
//! SMP runs on L2CAP fixed CID 0x0006 (LE) / 0x0007 (BR/EDR Cross-
//! Transport Key Derivation). It owns the pairing handshake that
//! ends with the link being encrypted with a session key (LTK).
//!
//! ## PDU layout (§3.3)
//!
//!   0:    u8 Code (one of `SMP_*` opcodes)
//!   1..N: code-specific payload
//!
//! ## Pairing flow (LE Secure Connections, §2.3.5.6)
//!
//! The feature exchange picks a method with
//! [`pick_pairing_method`] (§2.3.5.1 table 2.8 — OOB when one or
//! both sides hold OOB data, table 2.7; Just Works when neither
//! side asks for MITM) and the state machines run it:
//!
//! - **Just Works / Numeric Comparison** (§2.3.5.6.2): the
//!   commitment sequence below, shared by both methods. Only the
//!   responder commits. Both park after the f5 derivation, and the
//!   DHKey Check leaves only after the user has answered: that the
//!   g2 values on the two sides match, or, for Just Works, that the
//!   two are to pair ([`Initiator::confirm_numeric_comparison`] /
//!   [`Responder::confirm_numeric_comparison`]).
//! - **Passkey Entry** (§2.3.5.6.3): 20 rounds of
//!   Confirm/Random, one per passkey bit (`Cai = f4(PKax, PKbx,
//!   Nai, rai)` with Z = 0x80 | bit, §2.2.6 table 2.1), ending
//!   with Na = Na20 / Nb = Nb20 for stage 2. The passkey is
//!   generated for display or supplied via
//!   [`Initiator::provide_passkey`] / [`Responder::provide_passkey`].
//! - **Out of Band** (§2.3.5.6.4): the hash that came out of
//!   band binds the peer's public key (`Cb = f4(PKbx, PKbx, rb,
//!   0)`), so no confirm is exchanged: the two sides swap fresh
//!   nonces, and stage 2 uses the OOB randoms as the f6 `R`
//!   values (§2.2.8 table 2.2).
//!
//! The Just Works / Numeric Comparison commitment sequence:
//!
//!   Initiator                       Responder
//!   ─────────                       ─────────
//!   Pairing_Request   ─────────►
//!                     ◄───────── Pairing_Response
//!   Public_Key (PKa)  ─────────►
//!                     ◄───────── Public_Key (PKb)
//!                     ◄───────── Pairing_Confirm (Cb = f4(PKb, PKa, Nb, 0))
//!   Pairing_Random (Na) ───────►
//!                     ◄───────── Pairing_Random (Nb)
//!   (verify Cb; MacKey‖LTK = f5(DHKey, Na, Nb, A, B);
//!    Ea = f6(MacKey, Na, Nb, 0, IOcapA, A, B))
//!   Pairing_DHKey_Check (Ea) ────► (verify Ea;
//!                                   Eb = f6(MacKey, Nb, Na, 0, IOcapB, B, A))
//!                     ◄───────── Pairing_DHKey_Check (Eb)
//!   (verify Eb)
//!
//! A confirm mismatch aborts with Pairing Failed reason 0x04
//! (Confirm Value Failed); a DHKey Check mismatch with 0x0B
//! (DHKey Check Failed) — §3.5.5 table 3.7.
//!
//! Passkey Entry (§2.3.5.6.3) and Out of Band (§2.3.5.6.4) are
//! implemented in the same machines, selected by
//! [`pick_pairing_method`]; the IO capability (and its MITM bit)
//! is configurable per session via `with_io_capability` instead
//! of hardcoded.
//!
//! Where one of the two sides does not do Secure Connections, or has them
//! switched off, the same machines run LE legacy pairing (§2.3.5.5), unless
//! this side is set to take nothing else than Secure Connections: see
//! `smp_legacy.rs`.

use alloc::vec::Vec;

use narf_filesystem::bluetooth::{
    BT_SECURITY_FIPS, BT_SECURITY_HIGH, BT_SECURITY_LOW, BT_SECURITY_MEDIUM,
};

use zeroize::Zeroize;

#[path = "smp_legacy.rs"]
mod legacy;
use legacy::LegacyKeys;
pub use legacy::{c1, s1, ConfirmInputs, EncKey};

#[path = "smp_cross_transport.rs"]
mod cross_transport;
pub use cross_transport::{h6, h7, link_key_from_ltk, ltk_from_link_key};

#[path = "smp_bredr.rs"]
mod bredr;
pub use bredr::CrossPairing;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "smp_legacy_tests.rs"]
mod legacy_tests;

// ── PDU codes (§3.3, table 3.1) ────────────────────────────────────
pub const SMP_PAIRING_REQUEST: u8 = 0x01;
pub const SMP_PAIRING_RESPONSE: u8 = 0x02;
pub const SMP_PAIRING_CONFIRM: u8 = 0x03;
pub const SMP_PAIRING_RANDOM: u8 = 0x04;
pub const SMP_PAIRING_FAILED: u8 = 0x05;
pub const SMP_ENCRYPTION_INFORMATION: u8 = 0x06;
pub const SMP_CENTRAL_IDENTIFICATION: u8 = 0x07;
pub const SMP_IDENTITY_INFORMATION: u8 = 0x08;
pub const SMP_IDENTITY_ADDRESS_INFORMATION: u8 = 0x09;
pub const SMP_SIGNING_INFORMATION: u8 = 0x0A;
pub const SMP_SECURITY_REQUEST: u8 = 0x0B;
pub const SMP_PAIRING_PUBLIC_KEY: u8 = 0x0C;
pub const SMP_PAIRING_DHKEY_CHECK: u8 = 0x0D;
pub const SMP_PAIRING_KEYPRESS_NOTIFICATION: u8 = 0x0E;

/// Key-distribution field bits (Part H §3.6.1, Figure 3.11).
/// The octet layout is a bitmask: bit 0 EncKey, bit 1 IdKey,
/// bit 2 Sign, bit 3 LinkKey. EncKey is handed out in legacy pairing
/// alone (§3.6.1: with LE Secure Connections "the EncKey field shall be
/// ignored. EDIV and Rand shall be set to zero and shall not be
/// distributed").
pub const DIST_ENCKEY: u8 = 0x01;
pub const DIST_IDKEY: u8 = 0x02;
pub const DIST_SIGN: u8 = 0x04;
pub const DIST_LINKKEY: u8 = 0x08;

/// The keys that Phase 3 hands out (Linux `KEY_DIST_MASK`).
const DIST_MASK: u8 = DIST_ENCKEY | DIST_IDKEY | DIST_SIGN;
/// Those of them that it does not hand out with Secure Connections (Linux
/// `SMP_SC_NO_DIST`).
const DIST_NOT_WITH_SC: u8 = DIST_ENCKEY | DIST_LINKKEY;

// ── Pairing failure reasons (§3.5.5, table 3.7) ───────────────────
pub const SMP_FAILED_PASSKEY_ENTRY: u8 = 0x01;
pub const SMP_FAILED_OOB_NOT_AVAILABLE: u8 = 0x02;
pub const SMP_FAILED_AUTH_REQUIREMENTS: u8 = 0x03;
pub const SMP_FAILED_CONFIRM_VALUE: u8 = 0x04;
pub const SMP_FAILED_PAIRING_NOT_SUPPORTED: u8 = 0x05;
pub const SMP_FAILED_ENCRYPTION_KEY_SIZE: u8 = 0x06;
pub const SMP_FAILED_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const SMP_FAILED_UNSPECIFIED: u8 = 0x08;
pub const SMP_FAILED_REPEATED_ATTEMPTS: u8 = 0x09;
pub const SMP_FAILED_INVALID_PARAMETERS: u8 = 0x0A;
pub const SMP_FAILED_DHKEY_CHECK_FAILED: u8 = 0x0B;
pub const SMP_FAILED_NUMERIC_COMPARISON_FAILED: u8 = 0x0C;
pub const SMP_FAILED_CROSS_TRANSPORT: u8 = 0x0E;
pub const SMP_FAILED_KEY_REJECTED: u8 = 0x0F;

// ── IO Capability values (§3.5.1, table 3.3) ─────────────────────
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IoCapability {
    DisplayOnly = 0x00,
    DisplayYesNo = 0x01,
    KeyboardOnly = 0x02,
    NoInputNoOutput = 0x03,
    KeyboardDisplay = 0x04,
}

impl IoCapability {
    pub fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0x00 => Self::DisplayOnly,
            0x01 => Self::DisplayYesNo,
            0x02 => Self::KeyboardOnly,
            0x03 => Self::NoInputNoOutput,
            0x04 => Self::KeyboardDisplay,
            _ => return None,
        })
    }
}

// ── Auth requirements bits (§3.5.1, figure 3.3) ──────────────────
pub const AUTH_BONDING: u8 = 1 << 0; // bit 0..1: 00 = no bonding, 01 = bonding
pub const AUTH_MITM: u8 = 1 << 2;
pub const AUTH_SC: u8 = 1 << 3; // Secure Connections (LE-SC)
pub const AUTH_KEYPRESS: u8 = 1 << 4;
pub const AUTH_CT2: u8 = 1 << 5; // h7 KDF (BR/EDR cross-transport)

/// The bits of a peer's AuthReq that mean anything to a side that does
/// Secure Connections, and to one that does not (Linux `AUTH_REQ_MASK`).
fn known_auth_req(secure: bool, auth_req: u8) -> u8 {
    auth_req & if secure { 0x3f } else { 0x07 }
}

/// Shortest encryption key, in octets, that a pairing agrees to (Linux
/// `SMP_MIN_ENC_KEY_SIZE`, §2.3.4).
pub const MIN_ENC_KEY_SIZE: u8 = 7;
/// Longest one, which is what this side offers unless it is told to offer
/// less (Linux `SMP_MAX_ENC_KEY_SIZE`).
pub const MAX_ENC_KEY_SIZE: u8 = 16;

/// Pairing method picked from IO Capabilities + AuthReq (§2.3.5.1, table 2.8).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PairingMethod {
    JustWorks,
    NumericComparison,
    PasskeyEntryInitiatorDisplays,
    PasskeyEntryResponderDisplays,
    PasskeyEntryBothInput,
    OutOfBand,
}

/// Peer Out-of-Band data for LE Secure Connections (§2.3.5.6.4):
/// the peer's OOB confirm hash and randomizer (the P-256 pair from
/// mgmt ADD_REMOTE_OOB_DATA). `hash` is `f4(PKbx, PKbx, rb, 0)` —
/// the peer's public-key confirm over its own random `randomizer`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct OobData {
    pub hash: [u8; 16],
    pub randomizer: [u8; 16],
}

/// What this side has handed out over another channel: the key pair that
/// [`Self::data`] commits to, which a pairing with a peer that has the data
/// uses (Linux `struct smp_dev`).
#[derive(Clone, Debug)]
pub struct LocalOob {
    priv_key: [u8; 32],
    pub_x: [u8; 32],
    pub_y: [u8; 32],
    randomizer: [u8; 16],
    /// It is the debug key pair.
    debug: bool,
}

impl Drop for LocalOob {
    fn drop(&mut self) {
        self.priv_key.zeroize();
        self.randomizer.zeroize();
    }
}

impl LocalOob {
    /// A fresh one, with the debug key pair if `debug` (Linux
    /// `smp_generate_oob`). `None` without entropy.
    pub fn draw(crypto: &dyn SmpCrypto, debug: bool) -> Option<Self> {
        let (priv_key, pub_x, pub_y) = if debug {
            (DEBUG_PRIVATE, DEBUG_PUBLIC_X, DEBUG_PUBLIC_Y)
        } else {
            fresh_key_pair(crypto)?
        };
        Some(Self {
            priv_key,
            pub_x,
            pub_y,
            randomizer: crypto.rand128()?,
            debug,
        })
    }

    /// The hash and the randomizer to hand out.
    pub fn data(&self, crypto: &dyn SmpCrypto) -> OobData {
        OobData {
            hash: confirm_value(crypto, &self.pub_x, &self.pub_x, &self.randomizer, 0),
            randomizer: self.randomizer,
        }
    }
}

/// A 6-digit passkey as the 128-bit integer `f6` takes it (§2.2.8
/// table 2.2: "ra and rb are 6-digit passkey values expressed as a
/// 128-bit integer"), least significant octet first like every other
/// value the state machines hold.
pub fn passkey_as_128(passkey: u32) -> [u8; 16] {
    u128::from(passkey).to_le_bytes()
}

/// One bit of a passkey as the `f4` Z byte (§2.2.6: the most
/// significant bit of Z is set and the least significant bit is
/// one bit of the passkey — Z = 0x81 for a 1 bit, 0x80 for a 0).
pub fn passkey_bit_z(passkey: u32, round: u8) -> u8 {
    0x80 | (((passkey >> round) & 1) as u8)
}

/// Something a parked pairing needs from the application, raised
/// exactly once per park. The pump drains it after each `feed()`
/// and publishes the matching mgmt event; the mgmt reply resumes
/// the session.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SmpAttention {
    /// Numeric Comparison value to display (§2.3.5.6.2 steps 7–8):
    /// the user confirms the two sides match, via mgmt
    /// USER_CONFIRM_REPLY / NEG_REPLY.
    UserConfirm(u32),
    /// Just Works asks whether to pair at all. The value is the one
    /// Numeric Comparison would show, but the peer may have no display
    /// to compare it with. Answered via mgmt USER_CONFIRM_REPLY /
    /// NEG_REPLY.
    AuthorizePairing(u32),
    /// Passkey entry needs the passkey typed in on this side
    /// (§2.3.5.3): answered via mgmt USER_PASSKEY_REPLY /
    /// NEG_REPLY.
    PasskeyRequest,
    /// This side displays the passkey (§2.3.5.3): the peer types
    /// it in. Informational — the rounds already started; no
    /// reply is awaited.
    PasskeyNotify(u32),
}

/// Pick a pairing method from initiator + responder IO caps and
/// whether either side asked for MITM. §2.3.5.1 table 2.8. The
/// caller passes `oob` true when ONE OR BOTH sides have OOB data
/// (§2.3.5.1 table 2.7: LE Secure Connections uses OOB "if one or
/// both devices have out of band authentication data") — it is NOT
/// an AND of the two flags.
pub fn pick_pairing_method(
    initiator_io: IoCapability,
    responder_io: IoCapability,
    mitm: bool,
    sc: bool,
    oob: bool,
) -> PairingMethod {
    if oob {
        return PairingMethod::OutOfBand;
    }
    if !mitm {
        return PairingMethod::JustWorks;
    }
    use IoCapability::*;
    // §2.3.5.1 table 2.8 — Secure Connections variant. The table
    // reads rows = responder, columns = initiator, and the cell
    // names the side that DISPLAYS the passkey: the side with the
    // display shows it, the side with the keyboard types it in.
    // (E.g. initiator DisplayOnly + responder KeyboardOnly is
    // "initiator displays, responder inputs" — the initiator is
    // the only side with a display. An earlier revision had these
    // two roles transposed; the Silicon Labs worked example —
    // initiator DISPLAYONLY + responder KEYBOARDDISPLAY →
    // "initiator displays, responder inputs" — pins the reading.)
    let method = match (initiator_io, responder_io) {
        (NoInputNoOutput, _) | (_, NoInputNoOutput) => PairingMethod::JustWorks,
        (DisplayOnly, KeyboardOnly) | (DisplayOnly, KeyboardDisplay) => {
            PairingMethod::PasskeyEntryInitiatorDisplays
        }
        (DisplayOnly, DisplayOnly) | (DisplayOnly, DisplayYesNo) => PairingMethod::JustWorks,
        (DisplayYesNo, KeyboardOnly) => PairingMethod::PasskeyEntryInitiatorDisplays,
        (DisplayYesNo, DisplayYesNo) | (DisplayYesNo, KeyboardDisplay) => {
            PairingMethod::NumericComparison
        }
        (KeyboardOnly, DisplayOnly) | (KeyboardOnly, DisplayYesNo) => {
            PairingMethod::PasskeyEntryResponderDisplays
        }
        (KeyboardOnly, KeyboardOnly) => PairingMethod::PasskeyEntryBothInput,
        (KeyboardOnly, KeyboardDisplay) => PairingMethod::PasskeyEntryResponderDisplays,
        (KeyboardDisplay, DisplayOnly) => PairingMethod::PasskeyEntryResponderDisplays,
        (KeyboardDisplay, DisplayYesNo) => PairingMethod::NumericComparison,
        (KeyboardDisplay, KeyboardOnly) => PairingMethod::PasskeyEntryInitiatorDisplays,
        (KeyboardDisplay, KeyboardDisplay) => PairingMethod::NumericComparison,
        (DisplayYesNo, DisplayOnly) => PairingMethod::JustWorks,
    };
    if sc || method != PairingMethod::NumericComparison {
        return method;
    }
    // Legacy pairing has no Numeric Comparison: a side with a keyboard types
    // in what the other shows, and of two keyboards the responder's is used
    // (Linux `gen_method`).
    match (initiator_io, responder_io) {
        (_, KeyboardDisplay) => PairingMethod::PasskeyEntryInitiatorDisplays,
        (KeyboardDisplay, _) => PairingMethod::PasskeyEntryResponderDisplays,
        _ => PairingMethod::JustWorks,
    }
}

/// The method the two IO capabilities give when a key protected against a
/// middleman is asked for, out of band data aside (Linux
/// `get_auth_method`). A capability the specification does not define can
/// do nothing.
fn method_by_io(initiator_io: u8, responder_io: u8, secure: bool) -> PairingMethod {
    match (
        IoCapability::from_u8(initiator_io),
        IoCapability::from_u8(responder_io),
    ) {
        (Some(initiator), Some(responder)) => {
            pick_pairing_method(initiator, responder, true, secure, false)
        }
        _ => PairingMethod::JustWorks,
    }
}

/// The `BT_SECURITY_*` level a peer asks for with `auth_req` (Linux
/// `authreq_to_seclevel`): FIPS for a key from Secure Connections that is
/// protected against a middleman, HIGH for another one that is. This side
/// can have no part in that with no input and no output, so it is not held
/// to more than MEDIUM then.
pub fn level_asked_for(own_io: u8, auth_req: u8) -> u8 {
    if own_io == IoCapability::NoInputNoOutput as u8 || auth_req & AUTH_MITM == 0 {
        BT_SECURITY_MEDIUM
    } else if auth_req & AUTH_SC != 0 {
        BT_SECURITY_FIPS
    } else {
        BT_SECURITY_HIGH
    }
}

/// The `BT_SECURITY_*` level of a key from `method` (Linux
/// `smp_cmd_public_key`).
fn level_of(method: PairingMethod) -> u8 {
    if method == PairingMethod::JustWorks {
        BT_SECURITY_MEDIUM
    } else {
        BT_SECURITY_FIPS
    }
}

/// How long a key both sides can use for a link that is to have `level`
/// (Linux `check_enc_key_size`): the shortest and the longest that this side
/// agrees to are `bounds`, and FIPS takes a full one only.
fn agreed_key_size(level: u8, bounds: (u8, u8), own: u8, peers: u8) -> Result<u8, PairingError> {
    let size = own.min(peers);
    let short = level >= BT_SECURITY_FIPS && size != MAX_ENC_KEY_SIZE;
    if short || !(bounds.0..=bounds.1).contains(&size) {
        return Err(PairingError::KeySize);
    }
    Ok(size)
}

/// `key`, which is held and sent last octet first, cut to the `size`
/// octets that were agreed on: those above are zero (§2.3.4).
pub fn cut_to_size(mut key: [u8; 16], size: u8) -> [u8; 16] {
    if let Some(rest) = key.get_mut(usize::from(size)..) {
        rest.fill(0);
    }
    key
}

// ── The debug key pair (§2.3.5.6.1) ────────────────────────────────
//
// The specification publishes one P-256 key pair, so that a protocol
// analyser can follow a pairing in which either side uses it. A key from
// such a pairing is a debug key (Linux `SMP_FLAG_DEBUG_KEY`).

/// The public half as it is sent, last octet first (Linux `debug_pk`).
pub const DEBUG_PUBLIC_X: [u8; 32] = [
    0xe6, 0x9d, 0x35, 0x0e, 0x48, 0x01, 0x03, 0xcc, 0xdb, 0xfd, 0xf4, 0xac, 0x11, 0x91, 0xf4, 0xef,
    0xb9, 0xa5, 0xf9, 0xe9, 0xa7, 0x83, 0x2c, 0x5e, 0x2c, 0xbe, 0x97, 0xf2, 0xd2, 0x03, 0xb0, 0x20,
];
pub const DEBUG_PUBLIC_Y: [u8; 32] = [
    0x8b, 0xd2, 0x89, 0x15, 0xd0, 0x8e, 0x1c, 0x74, 0x24, 0x30, 0xed, 0x8f, 0xc2, 0x45, 0x63, 0x76,
    0x5c, 0x15, 0x52, 0x5a, 0xbf, 0x9a, 0x32, 0x63, 0x6d, 0xeb, 0x2a, 0x65, 0x49, 0x9c, 0x80, 0xdc,
];
/// The private half, first octet first as [`SmpCrypto`] takes it (Linux
/// `debug_sk` in the opposite order).
pub const DEBUG_PRIVATE: [u8; 32] = [
    0x3f, 0x49, 0xf6, 0xd4, 0xa3, 0xc5, 0x5f, 0x38, 0x74, 0xc9, 0xb3, 0xe3, 0xd2, 0x10, 0x3f, 0x50,
    0x4a, 0xff, 0x60, 0x7b, 0xeb, 0x40, 0xb7, 0x99, 0x58, 0x99, 0xb8, 0xa6, 0xcd, 0x3c, 0x1a, 0xbd,
];

/// Whether a public key is that of the debug key pair.
fn is_debug_key(x: &[u8; 32], y: &[u8; 32]) -> bool {
    *x == DEBUG_PUBLIC_X && *y == DEBUG_PUBLIC_Y
}

// ── PDU types ──────────────────────────────────────────────────────

/// Pairing Request / Pairing Response payload (§3.5.1). Same shape
/// for both directions.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PairingFeatureExchange {
    pub io_capability: u8,
    pub oob_data_flag: u8,
    pub auth_req: u8,
    /// Maximum encryption-key size (7..16). §3.5.1.4.
    pub max_encryption_key_size: u8,
    pub initiator_key_distribution: u8,
    pub responder_key_distribution: u8,
}

impl PairingFeatureExchange {
    pub fn encode(&self, code: u8) -> Pdu {
        Pdu {
            code,
            payload: alloc::vec![
                self.io_capability,
                self.oob_data_flag,
                self.auth_req,
                self.max_encryption_key_size,
                self.initiator_key_distribution,
                self.responder_key_distribution,
            ],
        }
    }

    pub fn decode(p: &Pdu) -> Option<Self> {
        if p.payload.len() < 6 {
            return None;
        }
        Some(Self {
            io_capability: p.payload[0],
            oob_data_flag: p.payload[1],
            auth_req: p.payload[2],
            max_encryption_key_size: p.payload[3],
            initiator_key_distribution: p.payload[4],
            responder_key_distribution: p.payload[5],
        })
    }
}

/// Generic SMP PDU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pdu {
    pub code: u8,
    pub payload: Vec<u8>,
}

impl Pdu {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.payload.len());
        out.push(self.code);
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.is_empty() {
            return None;
        }
        Some(Self {
            code: buf[0],
            payload: buf[1..].to_vec(),
        })
    }
}

// ── Crypto primitive trait ────────────────────────────────────────

/// Crypto primitives the SMP state machine needs. Production wires
/// this through narf-crypto (AES-128, AES-CMAC, ECDH P-256 add,
/// HMAC-SHA256). Tests use a deterministic stub.
///
/// All sizes are spec-fixed: P-256 keys/coordinates are 32 bytes
/// each (§2.3.5.6.1), AES-CMAC output is 16 bytes (§2.2.5).
pub trait SmpCrypto {
    /// Generate a fresh ECDH P-256 keypair. Returns
    /// `(private_key, public_key_x, public_key_y)`. Each is 32
    /// bytes on the stack-friendly side. `None` when there is no
    /// entropy to make one from.
    fn p256_keygen(&self) -> Option<([u8; 32], [u8; 32], [u8; 32])>;

    /// Compute the X coordinate of the shared secret from our
    /// private and the peer's public point — the DHKey of
    /// §2.3.5.6.1. `None` when the peer's point is not on the curve
    /// or the shared point is the point at infinity.
    fn p256_dh(
        &self,
        private: &[u8; 32],
        peer_pub_x: &[u8; 32],
        peer_pub_y: &[u8; 32],
    ) -> Option<[u8; 32]>;

    /// AES-CMAC over `data` keyed on `key` (16 bytes). §2.2.5.
    fn aes_cmac(&self, key: &[u8; 16], data: &[u8]) -> [u8; 16];

    /// AES-128 of one block, both most significant octet first: the
    /// security function `e` (§2.2.1).
    fn aes128(&self, key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
        // The first block of CTR key stream is the counter encrypted.
        let mut out = [0u8; 16];
        let _ = narf_crypto::aes_ctr::ctr_apply(key, *block, &mut out);
        out
    }

    /// 16 random bytes (used for Na / Nb nonces). `None` when the
    /// entropy source has none; there is no substitute value.
    fn rand128(&self) -> Option<[u8; 16]>;
}

// ── f4 / f5 / f6 / g2 (§2.2.6 – §2.2.9) ───────────────────────────
//
// `f4`, `f5`, `f6` and `g2` are the formulas of the specification, which
// writes every value with its most significant octet first. SMP and HCI
// send the least significant octet first (§3.3, Vol 4 Part E §5.2), and
// so do the state machines keep their keys and nonces. The functions the
// state machines call (`confirm_value`, `derive_mac_key_and_ltk`,
// `dhkey_check_value`, `numeric_comparison_value`) take and give values in
// that order and turn them round for the formulas, as Linux does in its
// `aes_cmac` (`net/bluetooth/smp.c`).

/// `v` with its octets in the opposite order.
fn reversed<const N: usize>(v: &[u8; N]) -> [u8; N] {
    let mut out = *v;
    out.reverse();
    out
}

/// An address as f5 and f6 take it: the type, then the BD_ADDR with its
/// most significant octet first.
fn address_msb_first(addr: &[u8; 7]) -> [u8; 7] {
    let mut out = *addr;
    out[1..].reverse();
    out
}

/// IOcap input to f6 (§2.2.8): the 24-bit value whose most
/// significant octet is the AuthReq parameter, middle octet the
/// OOB data flag, and least significant octet the IO capability —
/// the reverse of the Pairing Request/Response payload order.
pub fn iocap_bytes(features: &PairingFeatureExchange) -> [u8; 3] {
    [
        features.auth_req,
        features.oob_data_flag,
        features.io_capability,
    ]
}

/// f4 (§2.2.6): `AES-CMAC_X(U ‖ V ‖ Z)`.
pub fn f4(crypto: &dyn SmpCrypto, u: &[u8; 32], v: &[u8; 32], x: &[u8; 16], z: u8) -> [u8; 16] {
    let mut data = Vec::with_capacity(65);
    data.extend_from_slice(u);
    data.extend_from_slice(v);
    data.push(z);
    crypto.aes_cmac(x, &data)
}

/// The confirm value of [`f4`], where X is the computing device's own
/// nonce. Per table 2.1 each device passes its **own** public-key X
/// coordinate as U and the peer's as V — the initiator computes
/// `Ca = f4(PKax, PKbx, Na, 0)` and the responder
/// `Cb = f4(PKbx, PKax, Nb, 0)`. `z` is 0 for Just Works and Numeric
/// Comparison.
pub fn confirm_value(
    crypto: &dyn SmpCrypto,
    own_pk_x: &[u8; 32],
    peer_pk_x: &[u8; 32],
    own_nonce: &[u8; 16],
    z: u8,
) -> [u8; 16] {
    reversed(&f4(
        crypto,
        &reversed(own_pk_x),
        &reversed(peer_pk_x),
        &reversed(own_nonce),
        z,
    ))
}

/// f5 key derivation (§2.2.7): returns `(MacKey, LTK)`, the
/// counter-0 and counter-1 halves of `f5(W, N1, N2, A1, A2)` with
/// `T = AES-CMAC_SALT(W)`.
pub fn f5(
    crypto: &dyn SmpCrypto,
    w: &[u8; 32],
    n1: &[u8; 16],
    n2: &[u8; 16],
    a1: &[u8; 7],
    a2: &[u8; 7],
) -> ([u8; 16], [u8; 16]) {
    const SALT: [u8; 16] = [
        0x6C, 0x88, 0x83, 0x91, 0xAA, 0xF5, 0xA5, 0x38, 0x60, 0x37, 0x0B, 0xDB, 0x5A, 0x60, 0x83,
        0xBE,
    ];
    let t = crypto.aes_cmac(&SALT, w);
    // Layout (§2.2.7): counter (1) ‖ keyID "btle" ‖ N1 ‖ N2 ‖
    // A1 ‖ A2 ‖ Length (256 as two octets, 0x01 0x00).
    let mut buf = Vec::with_capacity(53);
    buf.push(0x00);
    buf.extend_from_slice(b"btle");
    buf.extend_from_slice(n1);
    buf.extend_from_slice(n2);
    buf.extend_from_slice(a1);
    buf.extend_from_slice(a2);
    buf.extend_from_slice(&[0x01, 0x00]);
    let mac_key = crypto.aes_cmac(&t, &buf);
    // Counter 0x01 produces the LTK half.
    buf[0] = 0x01;
    let ltk = crypto.aes_cmac(&t, &buf);
    (mac_key, ltk)
}

/// The MacKey and LTK of [`f5`] with W = DHKey, for the initiator and
/// responder addresses (type byte + BD_ADDR) the link was made with.
pub fn derive_mac_key_and_ltk(
    crypto: &dyn SmpCrypto,
    dh_key: &[u8; 32],
    na: &[u8; 16],
    nb: &[u8; 16],
    iat_addr: &[u8; 7],
    rat_addr: &[u8; 7],
) -> ([u8; 16], [u8; 16]) {
    let (mac_key, ltk) = f5(
        crypto,
        &reversed(dh_key),
        &reversed(na),
        &reversed(nb),
        &address_msb_first(iat_addr),
        &address_msb_first(rat_addr),
    );
    (reversed(&mac_key), reversed(&ltk))
}

/// The §2.2.8 f6 message inputs, in formula order. Bundled so
/// [`f6`] and [`dhkey_check_value`] take the MacKey plus this one
/// spec-shaped block instead of six loose slices: the caller
/// picks the initiator or the table-2.2 responder ordering by
/// which values it places in `n1`/`n2` and `a1`/`a2`.
#[derive(Debug)]
pub struct DhKeyCheckInputs<'a> {
    /// First nonce (Na for Ea, Nb for Eb).
    pub n1: &'a [u8; 16],
    /// Second nonce (Nb for Ea, Na for Eb).
    pub n2: &'a [u8; 16],
    /// The 128-bit random (zero for Just Works / Numeric
    /// Comparison).
    pub r: &'a [u8; 16],
    /// IO capabilities, from [`iocap_bytes`], which gives them most
    /// significant octet first.
    pub iocap: &'a [u8; 3],
    /// First address (A for Ea, B for Eb): type byte + BD_ADDR.
    pub a1: &'a [u8; 7],
    /// Second address (B for Ea, A for Eb).
    pub a2: &'a [u8; 7],
}

/// f6 DHKey check value (§2.2.8):
/// `AES-CMAC_W(N1 ‖ N2 ‖ R ‖ IOcap ‖ A1 ‖ A2)` keyed on the f5
/// MacKey. Per table 2.2, for Just Works / Numeric Comparison the
/// initiator's check is `Ea = f6(MacKey, Na, Nb, 0, IOcapA, A, B)`
/// and the responder's is `Eb = f6(MacKey, Nb, Na, 0, IOcapB, B, A)`
/// — the responder's form swaps both the nonce order and the
/// address order. `inputs` carries the message block in formula
/// order; see [`DhKeyCheckInputs`].
pub fn f6(crypto: &dyn SmpCrypto, w: &[u8; 16], inputs: &DhKeyCheckInputs<'_>) -> [u8; 16] {
    let mut data = Vec::with_capacity(65);
    data.extend_from_slice(inputs.n1);
    data.extend_from_slice(inputs.n2);
    data.extend_from_slice(inputs.r);
    data.extend_from_slice(inputs.iocap);
    data.extend_from_slice(inputs.a1);
    data.extend_from_slice(inputs.a2);
    crypto.aes_cmac(w, &data)
}

/// The DHKey check of [`f6`].
pub fn dhkey_check_value(
    crypto: &dyn SmpCrypto,
    mac_key: &[u8; 16],
    inputs: &DhKeyCheckInputs<'_>,
) -> [u8; 16] {
    reversed(&f6(
        crypto,
        &reversed(mac_key),
        &DhKeyCheckInputs {
            n1: &reversed(inputs.n1),
            n2: &reversed(inputs.n2),
            r: &reversed(inputs.r),
            iocap: inputs.iocap,
            a1: &address_msb_first(inputs.a1),
            a2: &address_msb_first(inputs.a2),
        },
    ))
}

// ── Pairing state machine (Just Works LE-SC, initiator side) ──────

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PairingState {
    Idle,
    SentRequest,
    SentPublicKey,
    WaitConfirm,
    WaitRandom,
    SentDhKeyCheck,
    /// Numeric Comparison value computed and displayed; the DHKey
    /// Check must not leave until the user confirms the values
    /// match (§2.3.5.6.2 steps 7–8). [`Initiator::confirm_numeric_comparison`]
    /// resumes or aborts.
    WaitUserConfirm,
    /// Passkey entry needs the passkey typed in on this side
    /// (§2.3.5.3). [`Initiator::provide_passkey`] resumes.
    WaitPasskey,
    /// Passkey round in flight (§2.3.5.6.3 steps 3–8): our
    /// round confirm left, waiting for the peer's round confirm.
    PasskeyWaitConfirm,
    /// Passkey round in flight: the peer's round confirm arrived
    /// and our round random left, waiting for the peer's round
    /// random.
    PasskeyWaitRandom,
    /// Legacy pairing: our confirm value left, waiting for the
    /// responder's.
    LegacyWaitConfirm,
    /// Legacy pairing: our random left, waiting for the responder's.
    LegacyWaitRandom,
    /// Authentication (Phase 2) completed, but the link is not yet
    /// encrypted with the new LTK. Phase 3
    /// distribution PDUs are only legal on an encrypted link (Part H
    /// §3.6.4–§3.6.6), so the session parks here until the pump
    /// reports encryption; the pump then calls
    /// [`Initiator::begin_distribution`].
    AuthComplete,
    /// Our side's distribution PDUs (if any) are sent and the
    /// peer's are still arriving. [`Initiator::on_distribution`]
    /// consumes them in §3.6.1 order.
    WaitDistribution,
    Done,
    Failed,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PairingError {
    /// Peer responded with `Pairing_Failed`; carries the reason byte.
    PeerFailed(u8),
    /// Peer's confirm value didn't match what we recomputed.
    BadConfirm,
    /// Peer's DHKey Check value didn't match what we recomputed.
    BadDhKeyCheck,
    /// Peer sent a PDU we don't know how to consume in this state.
    Protocol,
    /// The user rejected the Numeric Comparison values (mgmt
    /// USER_CONFIRM_NEG_REPLY). The pump maps this to Pairing
    /// Failed 0x0C (Numeric Comparison Failed, §3.5.5 table 3.7).
    NumericComparisonRejected,
    /// Passkey entry was cancelled on this side (mgmt
    /// USER_PASSKEY_NEG_REPLY). The pump maps this to Pairing
    /// Failed 0x01 (Passkey Entry Failed, §3.5.5 table 3.7).
    PasskeyEntryFailed,
    /// The peer's public key cannot be used: it is not a point on
    /// P-256 (§2.3.5.6.1). The pump maps this to Pairing Failed 0x08
    /// (Unspecified Reason), as Linux's `smp_cmd_public_key` does.
    InvalidPublicKey,
    /// The peer's public key has our own X coordinate. The pump maps
    /// this to Pairing Failed 0x0B (DHKey Check Failed), as Linux's
    /// `smp_cmd_public_key` and `sc_send_public_key` do.
    OwnPublicKey,
    /// The pairing can only be Just Works while one of the two needs a
    /// key protected against a middleman, or the peer does not do Secure
    /// Connections and this side takes nothing else. The pump maps this
    /// to Pairing Failed 0x03 (Authentication Requirements).
    AuthRequirements,
    /// The two sides cannot both use a key as long as the link needs.
    /// The pump maps this to Pairing Failed 0x06 (Encryption Key Size).
    KeySize,
    /// A PDU of the peer is too short for what it is. The pump maps this
    /// to Pairing Failed 0x0A (Invalid Parameters).
    InvalidParameters,
    /// The peer hands out a key that is not waited for. The pump maps
    /// this to Pairing Failed 0x0F (Key Rejected), as Linux's
    /// `smp_sig_channel` does.
    KeyRejected,
    /// This controller does no LE. The pump maps this to Pairing Failed
    /// 0x05 (Pairing Not Supported).
    NotSupported,
    /// Keys for the other transport are asked for on a BR/EDR link that is
    /// not encrypted with AES-CCM. The pump maps this to Pairing Failed 0x0E.
    CrossTransport,
    /// The entropy source gave no randomness for a key or a nonce,
    /// so nothing derived from it leaves this side. The pump maps
    /// this to Pairing Failed 0x08.
    NoEntropy,
    /// The peer hands out an IRK or an LTK that userspace has blocked. The
    /// pump maps this to Pairing Failed 0x0A (Invalid Parameters), as
    /// Linux's `smp_cmd_ident_info` and `smp_cmd_encrypt_info` do.
    BlockedKey,
}

/// Who this side is, as Phase 3 tells the peer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OwnIdentity {
    /// The key this side makes its resolvable private addresses with.
    pub irk: [u8; 16],
    /// Its identity address: type byte + BD_ADDR.
    pub address: [u8; 7],
}

/// What this side brings to a pairing (Linux `build_pairing_cmd`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KeyOffer {
    /// The keys are to be kept (Bonding_Flags 01).
    pub bonding: bool,
    /// This side's identity, which a peer needs only when this side goes
    /// out under private addresses.
    pub own_identity: Option<OwnIdentity>,
    /// Ask who the peer is.
    pub peer_identity: bool,
    /// Whether to do Secure Connections.
    pub secure: SecureConnections,
    /// Have a pairing with Secure Connections give the BR/EDR link key too:
    /// this side does Simple Pairing.
    pub cross_transport: bool,
    /// The shortest and the longest key, in octets, that this side agrees
    /// to (Linux `le_min_key_size`, `le_max_key_size`).
    pub key_sizes: (u8, u8),
}

/// What mgmt's SET_SECURE_CONN has set for a controller.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum SecureConnections {
    /// Legacy pairing only.
    Off,
    /// With a peer that does them too (Linux `HCI_SC_ENABLED`).
    #[default]
    On,
    /// And no pairing with any other (Linux `HCI_SC_ONLY`).
    Only,
}

impl Default for KeyOffer {
    fn default() -> Self {
        Self {
            bonding: true,
            own_identity: None,
            peer_identity: false,
            secure: SecureConnections::On,
            cross_transport: false,
            key_sizes: (MIN_ENC_KEY_SIZE, MAX_ENC_KEY_SIZE),
        }
    }
}

impl KeyOffer {
    /// The key distribution fields for this side's keys and the peer's.
    fn distribution(&self) -> (u8, u8) {
        let bond = if self.bonding {
            DIST_ENCKEY | DIST_SIGN
        } else {
            0
        };
        let id = |wanted| if wanted { DIST_IDKEY } else { 0 };
        let link = if self.cross_transport && self.secure != SecureConnections::Off {
            DIST_LINKKEY
        } else {
            0
        };
        (
            bond | link | id(self.own_identity.is_some()),
            bond | link | id(self.peer_identity),
        )
    }

    /// `auth_req` with the Bonding_Flags and the SC bit of this offer.
    fn auth_req(&self, auth_req: u8) -> u8 {
        let bond = if self.bonding { AUTH_BONDING } else { 0 };
        let secure = match (self.secure, self.cross_transport) {
            (SecureConnections::Off, _) => 0,
            (_, false) => AUTH_SC,
            (_, true) => AUTH_SC | AUTH_CT2,
        };
        (auth_req & !(0x03 | AUTH_SC | AUTH_CT2)) | bond | secure
    }
}

/// Every secret one pairing draws before its first PDU: the round
/// nonce, the ECDH key pair, and the CSRK Phase 3 hands out, which is
/// a fresh random per pairing.
#[derive(Debug)]
struct SessionSecrets {
    nonce: [u8; 16],
    priv_key: [u8; 32],
    pub_x: [u8; 32],
    pub_y: [u8; 32],
    csrk: [u8; 16],
}

impl Drop for SessionSecrets {
    fn drop(&mut self) {
        self.nonce.zeroize();
        self.priv_key.zeroize();
        self.csrk.zeroize();
    }
}

impl SessionSecrets {
    /// `None` when the entropy source gave out part-way: a session
    /// has all of its secrets or none of them.
    fn draw(crypto: &dyn SmpCrypto) -> Option<Self> {
        let nonce = crypto.rand128()?;
        let (priv_key, pub_x, pub_y) = fresh_key_pair(crypto)?;
        Some(Self {
            nonce,
            priv_key,
            pub_x,
            pub_y,
            csrk: crypto.rand128()?,
        })
    }
}

/// A new key pair: the private key and the two coordinates of the public
/// one. It is not the debug key pair, as unlikely as that is.
fn fresh_key_pair(crypto: &dyn SmpCrypto) -> Option<([u8; 32], [u8; 32], [u8; 32])> {
    loop {
        let pair = crypto.p256_keygen()?;
        if !is_debug_key(&pair.1, &pair.2) {
            return Some(pair);
        }
    }
}

/// The DHKey for the peer's public key, or why that key is refused.
/// Like Linux's `smp_cmd_public_key`, an X coordinate equal to our own
/// is refused whatever the method: the f4 commitments bind the two X
/// coordinates, so they tell the two sides apart only while these
/// differ. With the debug key pair (`own_debug`) both sides may well
/// have the same.
fn agree_dh_key(
    crypto: &dyn SmpCrypto,
    own_priv: Option<&[u8; 32]>,
    own_x: &[u8; 32],
    own_debug: bool,
    peer_x: &[u8; 32],
    peer_y: &[u8; 32],
) -> Result<[u8; 32], PairingError> {
    let own_priv = own_priv.ok_or(PairingError::NoEntropy)?;
    if !own_debug && own_x == peer_x {
        return Err(PairingError::OwnPublicKey);
    }
    crypto
        .p256_dh(own_priv, peer_x, peer_y)
        .ok_or(PairingError::InvalidPublicKey)
}

/// Phase 3 key-distribution helpers (Part H §3.6.1, §3.6.4–§3.6.6).
///
/// Distribution order is fixed: the Peripheral distributes first (LTK,
/// then EDIV and Rand, both in legacy pairing only, IRK, then BD_ADDR,
/// then CSRK), then the Central distributes in the same order. Within
/// one side's distribution, Identity Information (IRK) is always
/// followed by Identity Address Information — the two are one
/// IdKey unit, not independent keys, and so are Encryption Information
/// and Central Identification.
///
/// Build this side's Phase 3 PDUs for the negotiated `dist_send`
/// set, in §3.6.1 order: Encryption Information, Central Identification,
/// Identity Information, Identity Address Information, Signing
/// Information.
fn own_distribution_pdus(
    legacy: Option<&LegacyKeys>,
    identity: Option<OwnIdentity>,
    csrk: &[u8; 16],
    dist_send: u8,
) -> Vec<Pdu> {
    let mut out = Vec::new();
    if let Some(keys) = legacy.filter(|_| dist_send & DIST_ENCKEY != 0) {
        out.push(Pdu {
            code: SMP_ENCRYPTION_INFORMATION,
            payload: keys.own.ltk.to_vec(),
        });
        out.push(Pdu {
            code: SMP_CENTRAL_IDENTIFICATION,
            payload: keys.own.identification(),
        });
    }
    if let Some(identity) = identity.filter(|_| dist_send & DIST_IDKEY != 0) {
        out.push(Pdu {
            code: SMP_IDENTITY_INFORMATION,
            payload: identity.irk.to_vec(),
        });
        out.push(Pdu {
            code: SMP_IDENTITY_ADDRESS_INFORMATION,
            payload: identity.address.to_vec(),
        });
    }
    if let Some(csrk) = handed_out_csrk(csrk, dist_send) {
        out.push(Pdu {
            code: SMP_SIGNING_INFORMATION,
            payload: csrk.to_vec(),
        });
    }
    out
}

/// The keys that can be handed out in a pairing with Secure Connections, and
/// in one without.
fn handed_out_in(secure: bool) -> u8 {
    if secure {
        DIST_MASK & !DIST_NOT_WITH_SC
    } else {
        DIST_MASK
    }
}

/// The peer's long term key of a legacy pairing, and this side's own with
/// the `dist_send` set.
fn handed_out_keys(
    legacy: Option<&LegacyKeys>,
    dist_send: u8,
) -> (Option<&EncKey>, Option<&EncKey>) {
    let own = legacy.filter(|_| dist_send & DIST_ENCKEY != 0);
    (
        legacy.and_then(|keys| keys.peer.as_ref()),
        own.map(|keys| &keys.own),
    )
}

/// How a pairing ends that its user has said no to (Linux
/// `smp_user_confirm_reply`, `sc_user_reply`).
fn refused_by_user(legacy: bool) -> PairingError {
    if legacy {
        PairingError::PasskeyEntryFailed
    } else {
        PairingError::NumericComparisonRejected
    }
}

/// The CSRK this side hands out with the `dist_send` set, if it does.
fn handed_out_csrk(csrk: &[u8; 16], dist_send: u8) -> Option<[u8; 16]> {
    (dist_send & DIST_SIGN != 0).then_some(*csrk)
}

/// What becomes of a PDU at the step that a pairing is at (Linux
/// `smp_sig_channel`, `allow_cmd`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Turn {
    /// It is what the step waits for.
    Take,
    /// It means nothing here, and the pairing goes on without it.
    Drop,
    /// A key that nobody waits for: the pairing ends.
    Reject,
}

impl Turn {
    /// The turn of a PDU with `code` where these are waited for.
    fn of(code: u8, awaited: [Option<u8>; 2]) -> Self {
        if code == SMP_PAIRING_FAILED || awaited.contains(&Some(code)) {
            return Self::Take;
        }
        match code {
            SMP_IDENTITY_INFORMATION
            | SMP_IDENTITY_ADDRESS_INFORMATION
            | SMP_SIGNING_INFORMATION => Self::Reject,
            _ => Self::Drop,
        }
    }
}

/// The PDU with which the peer hands out its next key.
fn next_key(legacy: Option<&LegacyKeys>, dist_expect: u8, got_identity: bool) -> Option<u8> {
    if dist_expect & DIST_ENCKEY != 0 {
        let named = legacy.is_some_and(|keys| keys.unnamed.is_some());
        return Some(if named {
            SMP_CENTRAL_IDENTIFICATION
        } else {
            SMP_ENCRYPTION_INFORMATION
        });
    }
    match (dist_expect & DIST_IDKEY != 0, got_identity) {
        (true, false) => Some(SMP_IDENTITY_INFORMATION),
        (true, true) => Some(SMP_IDENTITY_ADDRESS_INFORMATION),
        (false, _) => (dist_expect & DIST_SIGN != 0).then_some(SMP_SIGNING_INFORMATION),
    }
}

/// Consume one peer Phase 3 PDU in §3.6.1 order. Returns true
/// when the peer's distribution is complete (no keys remain
/// expected). Strict: a PDU out of order, of the wrong code, or
/// arriving when nothing is expected is a Protocol error, one that is
/// too short an InvalidParameters error — the caller fails the
/// pairing rather than storing a half-parsed key set.
#[allow(clippy::too_many_arguments)]
fn consume_distribution_pdu(
    legacy: Option<&mut LegacyKeys>,
    dist_expect: &mut u8,
    got_identity: &mut bool,
    peer_irk: &mut Option<[u8; 16]>,
    peer_identity_addr: &mut Option<[u8; 7]>,
    peer_csrk: &mut Option<[u8; 16]>,
    rx: &Pdu,
) -> Result<bool, PairingError> {
    if let Some(keys) = legacy.filter(|_| *dist_expect & DIST_ENCKEY != 0) {
        if let Some(ltk) = keys.unnamed {
            if rx.code != SMP_CENTRAL_IDENTIFICATION {
                return Err(PairingError::Protocol);
            }
            let name = rx
                .payload
                .first_chunk::<10>()
                .ok_or(PairingError::InvalidParameters)?;
            let mut rand = [0u8; 8];
            rand.copy_from_slice(&name[2..]);
            keys.peer = Some(EncKey {
                ltk,
                ediv: u16::from_le_bytes([name[0], name[1]]),
                rand,
            });
            keys.unnamed.zeroize();
            *dist_expect &= !DIST_ENCKEY;
        } else {
            if rx.code != SMP_ENCRYPTION_INFORMATION {
                return Err(PairingError::Protocol);
            }
            let key = rx
                .payload
                .first_chunk::<16>()
                .ok_or(PairingError::InvalidParameters)?;
            keys.unnamed = Some(*key);
        }
    } else if *dist_expect & DIST_IDKEY != 0 && !*got_identity {
        if rx.code != SMP_IDENTITY_INFORMATION {
            return Err(PairingError::Protocol);
        }
        let key = rx
            .payload
            .first_chunk::<16>()
            .ok_or(PairingError::InvalidParameters)?;
        *peer_irk = Some(*key);
        *got_identity = true;
    } else if *got_identity {
        if rx.code != SMP_IDENTITY_ADDRESS_INFORMATION {
            return Err(PairingError::Protocol);
        }
        let key = rx
            .payload
            .first_chunk::<7>()
            .ok_or(PairingError::InvalidParameters)?;
        *peer_identity_addr = Some(*key);
        *got_identity = false;
        *dist_expect &= !DIST_IDKEY;
    } else if *dist_expect & DIST_SIGN != 0 {
        if rx.code != SMP_SIGNING_INFORMATION {
            return Err(PairingError::Protocol);
        }
        let key = rx
            .payload
            .first_chunk::<16>()
            .ok_or(PairingError::InvalidParameters)?;
        *peer_csrk = Some(*key);
        *dist_expect &= !DIST_SIGN;
    } else {
        return Err(PairingError::Protocol);
    }
    Ok(*dist_expect == 0)
}

/// Initiator-side pairing state. The application drives `start()`
/// then feeds incoming PDUs through `feed()`; each call returns
/// the outgoing PDUs to send (or completion / error).
#[derive(Debug)]
pub struct Initiator<C: SmpCrypto> {
    pub state: PairingState,
    pub method: PairingMethod,
    crypto: C,
    /// Initiator local ECDH keypair. `None` when the entropy source
    /// gave none: the session then fails before it sends any of it.
    priv_key: Option<[u8; 32]>,
    pub pub_x: [u8; 32],
    pub pub_y: [u8; 32],
    /// Peer's public key (captured from Pairing_Public_Key).
    peer_pub_x: [u8; 32],
    peer_pub_y: [u8; 32],
    /// Initiator nonce.
    pub na: [u8; 16],
    /// Responder nonce (captured from Pairing_Random).
    pub nb: [u8; 16],
    /// DHKey shared secret.
    pub dh_key: [u8; 32],
    /// Final LTK derived via f5.
    pub ltk: [u8; 16],
    /// MacKey half of f5 — keys the f6 DHKey checks.
    pub mac_key: [u8; 16],
    /// Peer's confirm value Cb (captured from Pairing_Confirm).
    peer_confirm: [u8; 16],
    /// Initiator + responder addresses (used in f5/f6 inputs).
    iat_addr: [u8; 7], // address-type byte + 6-byte BD_ADDR
    rat_addr: [u8; 7],
    /// Local features advertised in Pairing_Request.
    features: PairingFeatureExchange,
    /// Peer features captured from Pairing_Response.
    peer_features: PairingFeatureExchange,
    /// Numeric Comparison value (only meaningful when method ==
    /// NumericComparison). Application surfaces this to the user
    /// for confirmation before [`Self::confirm_numeric_comparison`]
    /// is called.
    pub numeric_comparison: Option<u32>,
    /// The `BT_SECURITY_*` level the key has to give the link (Linux
    /// `pending_sec_level`, see [`Self::require_level`]), and from the
    /// peer's public key on the one that it gives.
    pub required_level: u8,
    /// How many octets of the key the two sides use.
    pub key_size: u8,
    /// The fewest that this side agrees to.
    min_key_size: u8,
    /// One of the two sides used the debug key pair.
    pub debug_key: bool,
    /// Passkey for Passkey Entry (typed in, or generated for
    /// display). `None` until supplied or generated.
    passkey: Option<u32>,
    /// Peer's OOB data (mgmt ADD_REMOTE_OOB_DATA), if any.
    /// Set before [`Self::start`] so the Pairing Request carries
    /// the OOB flag.
    peer_oob: Option<OobData>,
    /// What this side has handed out, in case the peer has it.
    local_oob: Option<LocalOob>,
    /// Our `r` for the f6 check values (§2.2.8 table 2.2): the
    /// passkey as a 128-bit integer for Passkey Entry, our OOB
    /// random for OOB, zero for Just Works / Numeric Comparison.
    /// The DHKey Check we SEND uses the peer's `r`
    /// ([`Self::r_peer`]); the peer's check we VERIFY uses this.
    r_own: [u8; 16],
    /// Peer's `r` for the f6 check values: the passkey as a
    /// 128-bit integer for Passkey Entry, the peer's OOB
    /// randomizer for OOB, zero for Just Works / Numeric
    /// Comparison.
    r_peer: [u8; 16],
    /// Current passkey round (0..20, §2.3.5.6.3).
    passkey_round: u8,
    /// Attention raised exactly once when the session parks for
    /// the user or generates a display passkey; the pump drains
    /// it with [`Self::take_attention`].
    attention_pending: Option<SmpAttention>,
    /// True when both sides negotiated bonding (the bonding bit of
    /// both). The keys of any other pairing are held until they are
    /// replaced, and userspace is told not to keep them.
    pub bonded: bool,
    /// Keys this side sends in Phase 3, negotiated as (own byte) ∩
    /// (peer byte).
    dist_send: u8,
    /// Keys the peer sends in Phase 3, same negotiation.
    dist_expect: u8,
    /// The identity and the CSRK this side hands out in Phase 3.
    own_identity: Option<OwnIdentity>,
    dist_csrk: [u8; 16],
    /// The pairing gives a BR/EDR link key as well, and whether both sides
    /// know `h7` for it.
    cross_transport: Option<bool>,
    /// That link key (Linux `sc_generate_link_key`).
    pub link_key: Option<[u8; 16]>,
    /// This side takes no pairing without Secure Connections.
    secure_only: bool,
    /// The keys of a legacy pairing, once the features say that it is one.
    /// `ltk` is the short term key then.
    legacy: Option<LegacyKeys>,
    /// True after Identity Information arrived while expecting
    /// IdKey — the next PDU must be Identity Address Information.
    got_identity: bool,
    /// Peer's distributed keys, filled as Phase 3 PDUs arrive.
    pub peer_irk: Option<[u8; 16]>,
    pub peer_identity_addr: Option<[u8; 7]>,
    pub peer_csrk: Option<[u8; 16]>,
}

/// A pairing leaves none of its keys behind in memory that is used again
/// (Linux `smp_chan_destroy`).
impl<C: SmpCrypto> Drop for Initiator<C> {
    fn drop(&mut self) {
        self.priv_key.zeroize();
        self.dh_key.zeroize();
        self.ltk.zeroize();
        self.mac_key.zeroize();
        self.passkey.zeroize();
        self.r_own.zeroize();
        self.r_peer.zeroize();
        if let Some(own) = self.own_identity.as_mut() {
            own.irk.zeroize();
        }
        self.dist_csrk.zeroize();
        self.link_key.zeroize();
        self.peer_irk.zeroize();
        self.peer_csrk.zeroize();
    }
}

impl<C: SmpCrypto> Initiator<C> {
    /// Default initiator: NoInputNoOutput, no MITM — Just Works.
    /// Use [`Self::with_io_capability`] to negotiate MITM methods.
    pub fn new(crypto: C, iat_addr: [u8; 7], rat_addr: [u8; 7]) -> Self {
        Self::with_io_capability(crypto, iat_addr, rat_addr, IoCapability::NoInputNoOutput)
    }

    /// Initiator advertising `io`: the MITM bit is set exactly
    /// when the capability can authenticate (anything but
    /// NoInputNoOutput) — with no MITM bit, §2.3.5.1 says the IO
    /// capabilities are ignored and Just Works is used, so
    /// advertising a display/keyboard capability without MITM
    /// could never negotiate a MITM method.
    pub fn with_io_capability(
        crypto: C,
        iat_addr: [u8; 7],
        rat_addr: [u8; 7],
        io: IoCapability,
    ) -> Self {
        let (priv_key, na, pub_x, pub_y, dist_csrk) = match SessionSecrets::draw(&crypto) {
            Some(s) => (Some(s.priv_key), s.nonce, s.pub_x, s.pub_y, s.csrk),
            None => (None, [0; 16], [0; 32], [0; 32], [0; 16]),
        };
        let mitm = io != IoCapability::NoInputNoOutput;
        Self {
            state: PairingState::Idle,
            method: PairingMethod::JustWorks,
            crypto,
            priv_key,
            pub_x,
            pub_y,
            peer_pub_x: [0; 32],
            peer_pub_y: [0; 32],
            na,
            nb: [0; 16],
            dh_key: [0; 32],
            ltk: [0; 16],
            mac_key: [0; 16],
            peer_confirm: [0; 16],
            iat_addr,
            rat_addr,
            features: PairingFeatureExchange {
                io_capability: io as u8,
                oob_data_flag: 0,
                auth_req: AUTH_BONDING | AUTH_SC | if mitm { AUTH_MITM } else { 0 },
                max_encryption_key_size: MAX_ENC_KEY_SIZE,
                // As in KeyOffer::default().
                initiator_key_distribution: DIST_SIGN,
                responder_key_distribution: DIST_SIGN,
            },
            peer_features: PairingFeatureExchange {
                io_capability: 0,
                oob_data_flag: 0,
                auth_req: 0,
                max_encryption_key_size: 0,
                initiator_key_distribution: 0,
                responder_key_distribution: 0,
            },
            numeric_comparison: None,
            required_level: BT_SECURITY_LOW,
            key_size: MAX_ENC_KEY_SIZE,
            min_key_size: MIN_ENC_KEY_SIZE,
            debug_key: false,
            passkey: None,
            peer_oob: None,
            local_oob: None,
            r_own: [0; 16],
            r_peer: [0; 16],
            passkey_round: 0,
            attention_pending: None,
            bonded: false,
            dist_send: 0,
            dist_expect: 0,
            own_identity: None,
            dist_csrk,
            cross_transport: None,
            link_key: None,
            secure_only: false,
            legacy: None,
            got_identity: false,
            peer_irk: None,
            peer_identity_addr: None,
            peer_csrk: None,
        }
    }

    /// Say which keys this side hands out and asks for, in place of
    /// [`KeyOffer::default`]. Set before [`Self::start`].
    pub fn offer(&mut self, offer: KeyOffer) {
        let (own, peers) = offer.distribution();
        self.features.auth_req = offer.auth_req(self.features.auth_req);
        self.features.initiator_key_distribution = own;
        self.features.responder_key_distribution = peers;
        (self.min_key_size, self.features.max_encryption_key_size) = offer.key_sizes;
        self.own_identity = offer.own_identity;
        self.secure_only = offer.secure == SecureConnections::Only;
    }

    /// Have the pairing give the link `level`. From HIGH on it asks for a
    /// key protected against a middleman, whatever this side's IO
    /// capability is (Linux `smp_conn_security`), and ends with
    /// [`PairingError::AuthRequirements`] when it can only be Just Works
    /// (`smp_cmd_pairing_rsp`). Set before [`Self::start`].
    pub fn require_level(&mut self, level: u8) {
        self.required_level = level;
        if level >= BT_SECURITY_HIGH {
            self.features.auth_req |= AUTH_MITM;
        }
    }

    /// Do not ask for protection against a middleman. What the key has to
    /// give stays as it is. Set after [`Self::require_level`].
    pub fn leave_out_mitm(&mut self) {
        self.features.auth_req &= !AUTH_MITM;
    }

    /// Pair as the peer asks with the `auth_req` of its Security Request
    /// (Linux `smp_cmd_security_req`), Secure Connections included. A key
    /// protected against a middleman is asked for if the peer wants one, and
    /// has to be one unless this side has neither input nor output. Set after
    /// [`Self::offer`] and before [`Self::start`].
    pub fn match_peer(&mut self, auth_req: u8) {
        let own = self.features.auth_req;
        let asked = known_auth_req(own & AUTH_SC != 0, auth_req);
        self.required_level = level_asked_for(self.features.io_capability, asked);
        self.features.auth_req = (own & AUTH_BONDING) | (asked & !AUTH_BONDING);
        if asked & AUTH_SC == 0 {
            self.features.initiator_key_distribution &= !DIST_LINKKEY;
            self.features.responder_key_distribution &= !DIST_LINKKEY;
        }
    }

    /// Use the debug key pair (Linux `HCI_USE_DEBUG_KEYS`). Set before
    /// [`Self::start`].
    pub fn use_debug_key(&mut self) {
        self.priv_key = self.priv_key.map(|_| DEBUG_PRIVATE);
        self.pub_x = DEBUG_PUBLIC_X;
        self.pub_y = DEBUG_PUBLIC_Y;
        self.debug_key = true;
    }

    /// Pair with the key pair of `local` if the peer says that it has that
    /// data. Set before [`Self::start`].
    pub fn set_local_oob(&mut self, local: LocalOob) {
        self.local_oob = Some(local);
    }

    /// Record the peer's OOB data (from mgmt ADD_REMOTE_OOB_DATA)
    /// before [`Self::start`]: the Pairing Request advertises the
    /// OOB flag, and the data authenticates the peer's public key
    /// after the key exchange (§2.3.5.6.4).
    pub fn set_peer_oob(&mut self, data: OobData) {
        if self.features.auth_req & AUTH_SC == 0 {
            // Legacy pairing makes no use of it (Linux `build_pairing_cmd`).
            return;
        }
        self.peer_oob = Some(data);
        self.features.oob_data_flag = 1;
    }

    /// Drain the attention raised when this session parked for the
    /// user or generated a display passkey. Returns `None` when
    /// nothing is pending (including on repeat calls).
    pub fn take_attention(&mut self) -> Option<SmpAttention> {
        self.attention_pending.take()
    }

    /// Supply the passkey (mgmt USER_PASSKEY_REPLY) and, when the
    /// session is parked in [`PairingState::WaitPasskey`], start
    /// the §2.3.5.6.3 rounds. Returns the PDUs to send (round 0's
    /// confirm when resuming). A passkey supplied while the
    /// session is not parked is recorded for the rounds when they
    /// start. Values above 999999 are rejected — a passkey is six
    /// decimal digits (§2.3.5.3).
    pub fn provide_passkey(&mut self, passkey: u32) -> Result<Vec<Pdu>, PairingError> {
        if passkey > 999_999 {
            return Err(PairingError::Protocol);
        }
        self.set_passkey(passkey);
        if self.state != PairingState::WaitPasskey {
            return Ok(Vec::new());
        }
        if self.legacy.is_some() {
            return Ok(self.send_legacy_confirm());
        }
        self.start_passkey_round()
    }

    /// Record a passkey and the f6 `r` values it implies (§2.2.8
    /// table 2.2: both sides use the same passkey, so `r_own` and
    /// `r_peer` are the same 128-bit integer).
    fn set_passkey(&mut self, passkey: u32) {
        self.passkey = Some(passkey);
        let r = passkey_as_128(passkey);
        self.r_own = r;
        self.r_peer = r;
    }

    /// Generate the passkey this side displays (§2.3.5.3: randomly
    /// generated per pairing, never reused) and record it.
    fn generate_display_passkey(&mut self) -> Result<u32, PairingError> {
        let rand = self.crypto.rand128().ok_or(PairingError::NoEntropy)?;
        let passkey = u32::from_le_bytes([rand[0], rand[1], rand[2], rand[3]]) % 1_000_000;
        self.set_passkey(passkey);
        Ok(passkey)
    }

    /// Begin (or resume) the §2.3.5.6.3 rounds: pick a fresh
    /// round nonce, commit to this round's passkey bit with
    /// `Cai = f4(PKax, PKbx, Nai, rai)` (§2.2.6 table 2.1, Z =
    /// 0x80 | bit), and park in PasskeyWaitConfirm.
    fn start_passkey_round(&mut self) -> Result<Vec<Pdu>, PairingError> {
        let z = passkey_bit_z(self.passkey.unwrap_or(0), self.passkey_round);
        self.na = self.crypto.rand128().ok_or(PairingError::NoEntropy)?;
        let ca = confirm_value(&self.crypto, &self.pub_x, &self.peer_pub_x, &self.na, z);
        self.state = PairingState::PasskeyWaitConfirm;
        Ok(alloc::vec![Pdu {
            code: SMP_PAIRING_CONFIRM,
            payload: ca.to_vec(),
        }])
    }

    /// Answer the parked Numeric Comparison (§2.3.5.6.2 steps 7–8),
    /// or the parked Just Works question.
    /// `accepted == true` releases the DHKey Check; `false` aborts
    /// the pairing with
    /// [`PairingError::NumericComparisonRejected`] (the pump maps
    /// it to Pairing Failed 0x0C), or in legacy pairing with
    /// [`PairingError::PasskeyEntryFailed`]. Only valid from
    /// [`PairingState::WaitUserConfirm`].
    pub fn confirm_numeric_comparison(&mut self, accepted: bool) -> Result<Vec<Pdu>, PairingError> {
        if self.state != PairingState::WaitUserConfirm {
            return Err(PairingError::Protocol);
        }
        if !accepted {
            self.state = PairingState::Failed;
            return Err(refused_by_user(self.legacy.is_some()));
        }
        if self.legacy.is_some() {
            return Ok(self.send_legacy_confirm());
        }
        Ok(self.send_dhkey_check())
    }

    /// Authentication stage 2 (§2.3.5.6.5): the DHKey Check
    /// `Ea = f6(MacKey, Na, Nb, R, IOcapA, A, B)` with R the
    /// peer's `r` (§2.2.8 table 2.2) — zero for Just Works /
    /// Numeric Comparison, the peer's OOB randomizer for OOB, the
    /// passkey for Passkey Entry.
    fn send_dhkey_check(&mut self) -> Vec<Pdu> {
        self.state = PairingState::SentDhKeyCheck;
        let ea = dhkey_check_value(
            &self.crypto,
            &self.mac_key,
            &DhKeyCheckInputs {
                n1: &self.na,
                n2: &self.nb,
                r: &self.r_peer,
                iocap: &iocap_bytes(&self.features),
                a1: &self.iat_addr,
                a2: &self.rat_addr,
            },
        );
        alloc::vec![Pdu {
            code: SMP_PAIRING_DHKEY_CHECK,
            payload: ea.to_vec(),
        }]
    }

    /// Reveal Na.
    fn send_random(&mut self) -> Vec<Pdu> {
        self.state = PairingState::WaitRandom;
        alloc::vec![Pdu {
            code: SMP_PAIRING_RANDOM,
            payload: self.na.to_vec(),
        }]
    }

    /// Begin pairing — emit Pairing_Request.
    pub fn start(&mut self) -> Pdu {
        self.state = PairingState::SentRequest;
        self.features.encode(SMP_PAIRING_REQUEST)
    }

    /// Feed one incoming PDU. Returns the outgoing PDUs to send.
    pub fn feed(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code == SMP_PAIRING_FAILED {
            self.state = PairingState::Failed;
            let reason = rx
                .payload
                .first()
                .copied()
                .unwrap_or(SMP_FAILED_UNSPECIFIED);
            return Err(PairingError::PeerFailed(reason));
        }
        match self.turn(rx.code) {
            Turn::Take => {}
            Turn::Drop => return Ok(Vec::new()),
            Turn::Reject => {
                self.state = PairingState::Failed;
                return Err(PairingError::KeyRejected);
            }
        }
        match self.state {
            PairingState::SentRequest => self.on_response(rx),
            PairingState::SentPublicKey => self.on_peer_public_key(rx),
            PairingState::WaitConfirm => self.on_pairing_confirm(rx),
            PairingState::WaitRandom => self.on_pairing_random(rx),
            PairingState::SentDhKeyCheck => self.on_dhkey_check(rx),
            PairingState::PasskeyWaitConfirm => self.on_passkey_confirm(rx),
            PairingState::PasskeyWaitRandom => self.on_passkey_random(rx),
            PairingState::LegacyWaitConfirm => self.on_legacy_confirm(rx),
            PairingState::LegacyWaitRandom => self.on_legacy_random(rx),
            PairingState::WaitDistribution => self.on_distribution(rx),
            // No other step waits for the peer.
            _ => Err(PairingError::Protocol),
        }
    }

    /// What becomes of a PDU with `code` now. While the user is asked, and
    /// until the link is encrypted, nothing is waited for from the peer.
    pub fn turn(&self, code: u8) -> Turn {
        let awaited = match self.state {
            PairingState::SentRequest => Some(SMP_PAIRING_RESPONSE),
            PairingState::SentPublicKey => Some(SMP_PAIRING_PUBLIC_KEY),
            PairingState::WaitConfirm
            | PairingState::PasskeyWaitConfirm
            | PairingState::LegacyWaitConfirm => Some(SMP_PAIRING_CONFIRM),
            PairingState::WaitRandom
            | PairingState::PasskeyWaitRandom
            | PairingState::LegacyWaitRandom => Some(SMP_PAIRING_RANDOM),
            PairingState::SentDhKeyCheck => Some(SMP_PAIRING_DHKEY_CHECK),
            PairingState::WaitDistribution => {
                next_key(self.legacy.as_ref(), self.dist_expect, self.got_identity)
            }
            _ => None,
        };
        Turn::of(code, [awaited, None])
    }

    /// The CSRK this side hands out in the pairing, if it does.
    pub fn own_csrk(&self) -> Option<[u8; 16]> {
        handed_out_csrk(&self.dist_csrk, self.dist_send)
    }

    /// Start Phase 3 after the pump reports the link encrypted.
    /// The responder (Peripheral) distributes first (§3.6.1), so
    /// the initiator sends nothing yet when it still expects peer
    /// keys; when nothing is expected it sends its own PDUs and
    /// completes immediately. Only valid from AuthComplete.
    pub fn begin_distribution(&mut self) -> Vec<Pdu> {
        if self.state != PairingState::AuthComplete {
            return Vec::new();
        }
        if self.dist_expect == 0 {
            self.state = PairingState::Done;
            return self.own_keys();
        }
        self.state = PairingState::WaitDistribution;
        Vec::new()
    }

    fn on_distribution(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        let complete = consume_distribution_pdu(
            self.legacy.as_mut(),
            &mut self.dist_expect,
            &mut self.got_identity,
            &mut self.peer_irk,
            &mut self.peer_identity_addr,
            &mut self.peer_csrk,
            rx,
        )?;
        if !complete {
            return Ok(Vec::new());
        }
        self.state = PairingState::Done;
        Ok(self.own_keys())
    }

    fn own_keys(&self) -> Vec<Pdu> {
        own_distribution_pdus(
            self.legacy.as_ref(),
            self.own_identity,
            &self.dist_csrk,
            self.dist_send,
        )
    }

    /// Whether the pairing is one with Secure Connections.
    pub fn is_secure(&self) -> bool {
        self.legacy.is_none()
    }

    /// The long term keys that a legacy pairing has handed out: the peer's,
    /// for links on which this side is the Central, and this side's own.
    pub fn legacy_keys(&self) -> (Option<&EncKey>, Option<&EncKey>) {
        handed_out_keys(self.legacy.as_ref(), self.dist_send)
    }

    fn on_response(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code != SMP_PAIRING_RESPONSE {
            return Err(PairingError::Protocol);
        }
        let peer = PairingFeatureExchange::decode(rx).ok_or(PairingError::InvalidParameters)?;
        self.peer_features = peer;
        if self.priv_key.is_none() {
            self.state = PairingState::Failed;
            return Err(PairingError::NoEntropy);
        }

        // In the order of Linux's `smp_cmd_pairing_rsp`: the key's size,
        // Secure Connections where this side takes nothing else, and a
        // method that gives the level this pairing is for, as far as a
        // legacy key can.
        self.key_size = agreed_key_size(
            self.required_level,
            (self.min_key_size, self.features.max_encryption_key_size),
            self.features.max_encryption_key_size,
            peer.max_encryption_key_size,
        )?;
        if self.secure_only && peer.auth_req & AUTH_SC == 0 {
            return Err(PairingError::AuthRequirements);
        }
        let secure = self.features.auth_req & peer.auth_req & AUTH_SC != 0;
        if !secure {
            self.required_level = self.required_level.min(BT_SECURITY_HIGH);
        }
        let by_io = method_by_io(self.features.io_capability, peer.io_capability, secure);
        if self.required_level >= BT_SECURITY_HIGH && by_io == PairingMethod::JustWorks {
            return Err(PairingError::AuthRequirements);
        }
        let mitm = (self.features.auth_req | peer.auth_req) & AUTH_MITM != 0;
        // OOB is selected when ONE OR BOTH sides have OOB data
        // (§2.3.5.1 table 2.7) — an AND here would silently
        // downgrade one-direction OOB to the IO-capability table.
        // The peer's flag says that it has what this side handed out, if
        // that is so (Linux `SMP_FLAG_LOCAL_OOB`).
        let local = self
            .local_oob
            .take()
            .filter(|_| secure && peer.oob_data_flag == 1);
        self.method = if (secure && self.features.oob_data_flag != 0) || local.is_some() {
            PairingMethod::OutOfBand
        } else if mitm {
            by_io
        } else {
            PairingMethod::JustWorks
        };

        if self.method == PairingMethod::OutOfBand {
            // §2.3.5.6.4 rule 3: our own `r` is zero unless the peer
            // has our data. Then the pairing takes the key pair that the
            // data is about.
            self.r_own = [0; 16];
            if let Some(local) = local {
                self.r_own = local.randomizer;
                self.priv_key = Some(local.priv_key);
                self.pub_x = local.pub_x;
                self.pub_y = local.pub_y;
                self.debug_key = local.debug;
            }
            // The peer's `r` is its OOB randomizer when we hold
            // its OOB data, else zero (rule 1/2).
            self.r_peer = self.peer_oob.map(|o| o.randomizer).unwrap_or([0; 16]);
        }

        // Negotiate bonding and Phase 3 distribution (§3.6.1).
        // Bonding requires the bonding bit of both sides (Linux
        // `smp_notify_keys`). Each distributed key is sent
        // only when BOTH sides set its bit: the initiator's send
        // set is its own initiator byte ∩ the peer's initiator
        // byte, its expect set its own responder byte ∩ the peer's
        // responder byte — each masked to what the kind of pairing
        // hands out.
        self.bonded = self.features.auth_req & peer.auth_req & AUTH_BONDING != 0;
        let handed_out = handed_out_in(secure);
        self.dist_send =
            self.features.initiator_key_distribution & peer.initiator_key_distribution & handed_out;
        self.dist_expect =
            self.features.responder_key_distribution & peer.responder_key_distribution & handed_out;
        if !secure {
            return self.start_legacy();
        }
        let both = self.features.initiator_key_distribution & peer.initiator_key_distribution;
        let ct2 = self.features.auth_req & peer.auth_req & AUTH_CT2 != 0;
        self.cross_transport = (both & DIST_LINKKEY != 0).then_some(ct2);

        // Send our public key.
        let mut pk = Vec::with_capacity(64);
        pk.extend_from_slice(&self.pub_x);
        pk.extend_from_slice(&self.pub_y);
        let out = Pdu {
            code: SMP_PAIRING_PUBLIC_KEY,
            payload: pk,
        };
        self.state = PairingState::SentPublicKey;
        Ok(alloc::vec![out])
    }

    fn on_peer_public_key(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code != SMP_PAIRING_PUBLIC_KEY {
            return Err(PairingError::Protocol);
        }
        if rx.payload.len() < 64 {
            return Err(PairingError::InvalidParameters);
        }
        self.peer_pub_x.copy_from_slice(&rx.payload[0..32]);
        self.peer_pub_y.copy_from_slice(&rx.payload[32..64]);
        self.dh_key = match agree_dh_key(
            &self.crypto,
            self.priv_key.as_ref(),
            &self.pub_x,
            self.debug_key,
            &self.peer_pub_x,
            &self.peer_pub_y,
        ) {
            Ok(key) => key,
            Err(e) => {
                self.state = PairingState::Failed;
                return Err(e);
            }
        };
        self.debug_key |= is_debug_key(&self.peer_pub_x, &self.peer_pub_y);
        self.required_level = level_of(self.method);

        match self.method {
            PairingMethod::PasskeyEntryInitiatorDisplays
            | PairingMethod::PasskeyEntryResponderDisplays
            | PairingMethod::PasskeyEntryBothInput => {
                self.passkey_round = 0;
                match self.method {
                    // This side displays: generate the passkey,
                    // notify the user, and start the rounds.
                    PairingMethod::PasskeyEntryInitiatorDisplays => {
                        let passkey = self.generate_display_passkey()?;
                        self.attention_pending = Some(SmpAttention::PasskeyNotify(passkey));
                        self.start_passkey_round()
                    }
                    // The passkey is typed in here: park until
                    // provide_passkey resumes the rounds.
                    _ => {
                        if self.passkey.is_some() {
                            self.start_passkey_round()
                        } else {
                            self.state = PairingState::WaitPasskey;
                            self.attention_pending = Some(SmpAttention::PasskeyRequest);
                            Ok(Vec::new())
                        }
                    }
                }
            }
            PairingMethod::OutOfBand => {
                // The peer's OOB hash binds its public key to
                // the randomizer we received out of band
                // (§2.3.5.6.4): `Cb_hash = f4(PKbx, PKbx, rb, 0)`.
                // A mismatch means the OOB data is not this
                // peer's — abort, do not authenticate.
                if let Some(oob) = self.peer_oob {
                    let want = confirm_value(
                        &self.crypto,
                        &self.peer_pub_x,
                        &self.peer_pub_x,
                        &oob.randomizer,
                        0,
                    );
                    if want != oob.hash {
                        self.state = PairingState::Failed;
                        return Err(PairingError::BadConfirm);
                    }
                }
                Ok(self.send_random())
            }
            // Authentication stage 1 (§2.3.5.6.2): the responder
            // commits to both public keys and Nb with Cb before Na
            // is revealed to it.
            _ => {
                self.state = PairingState::WaitConfirm;
                Ok(Vec::new())
            }
        }
    }

    /// One passkey round's confirm step (§2.3.5.6.3): the peer's
    /// round confirm arrived; commit our round random and send
    /// it, then wait for the peer's round random.
    fn on_passkey_confirm(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code != SMP_PAIRING_CONFIRM {
            return Err(PairingError::Protocol);
        }
        if rx.payload.len() < 16 {
            return Err(PairingError::InvalidParameters);
        }
        // Cbi cannot be checked yet — it commits the responder
        // to Nbi, revealed by the next PDU.
        self.peer_confirm.copy_from_slice(&rx.payload[..16]);
        self.state = PairingState::PasskeyWaitRandom;
        Ok(alloc::vec![Pdu {
            code: SMP_PAIRING_RANDOM,
            payload: self.na.to_vec(),
        }])
    }

    /// One passkey round's random step (§2.3.5.6.3): the peer's
    /// round random arrived; verify its round confirm against
    /// this round's passkey bit, then either start the next
    /// round or finish authentication stage 1 (Na = Na20,
    /// Nb = Nb20 for stage 2).
    fn on_passkey_random(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code != SMP_PAIRING_RANDOM {
            return Err(PairingError::Protocol);
        }
        if rx.payload.len() < 16 {
            return Err(PairingError::InvalidParameters);
        }
        self.nb.copy_from_slice(&rx.payload[..16]);
        let z = passkey_bit_z(self.passkey.unwrap_or(0), self.passkey_round);
        let want_cb = confirm_value(&self.crypto, &self.peer_pub_x, &self.pub_x, &self.nb, z);
        if self.peer_confirm != want_cb {
            self.state = PairingState::Failed;
            return Err(PairingError::BadConfirm);
        }
        if self.passkey_round < 19 {
            self.passkey_round += 1;
            return self.start_passkey_round();
        }
        // Round 19 done: Na20/Nb20 are already in na/nb. Derive
        // MacKey + LTK via f5 (§2.2.7), then the DHKey Check.
        self.derive_keys();
        Ok(self.send_dhkey_check())
    }

    /// The MacKey and LTK from both nonces ([`f5`]), the LTK as long as
    /// agreed.
    fn derive_keys(&mut self) {
        let (mac_key, ltk) = derive_mac_key_and_ltk(
            &self.crypto,
            &self.dh_key,
            &self.na,
            &self.nb,
            &self.iat_addr,
            &self.rat_addr,
        );
        self.mac_key = mac_key;
        self.link_key = self
            .cross_transport
            .map(|ct2| link_key_from_ltk(&self.crypto, &ltk, ct2));
        self.ltk = cut_to_size(ltk, self.key_size);
    }

    fn on_pairing_confirm(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code != SMP_PAIRING_CONFIRM {
            return Err(PairingError::Protocol);
        }
        if rx.payload.len() < 16 {
            return Err(PairingError::InvalidParameters);
        }
        // Cb cannot be checked yet — it commits the responder to
        // Nb, which it reveals in answer to Na.
        self.peer_confirm.copy_from_slice(&rx.payload[..16]);
        Ok(self.send_random())
    }

    fn on_pairing_random(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code != SMP_PAIRING_RANDOM {
            return Err(PairingError::Protocol);
        }
        if rx.payload.len() < 16 {
            return Err(PairingError::InvalidParameters);
        }
        self.nb.copy_from_slice(&rx.payload[..16]);

        // Verify Cb now that Nb is revealed (§2.2.6 table 2.1:
        // the responder's confirm takes the responder's key
        // first). A mismatch aborts the pairing — the caller maps
        // BadConfirm to Pairing Failed 0x04. With OOB there is no
        // Cb: the public key was checked when it came.
        if self.method != PairingMethod::OutOfBand {
            let want_cb = confirm_value(&self.crypto, &self.peer_pub_x, &self.pub_x, &self.nb, 0);
            if self.peer_confirm != want_cb {
                self.state = PairingState::Failed;
                return Err(PairingError::BadConfirm);
            }
        }
        self.derive_keys();
        // The out of band data said who the peer is.
        if self.method == PairingMethod::OutOfBand {
            return Ok(self.send_dhkey_check());
        }

        // Numeric Comparison (§2.3.5.6.2 steps 7–8): both sides
        // display the g2 value and the user confirms they match
        // BEFORE the DHKey Check leaves. Just Works proves nothing
        // about the peer, so it goes on only on the user's word too,
        // whichever side started the pairing (Linux
        // `smp_cmd_pairing_random`). Park here — the DHKey Check waits
        // for confirm_numeric_comparison.
        let value = numeric_comparison_value(
            &self.crypto,
            &self.pub_x,
            &self.peer_pub_x,
            &self.na,
            &self.nb,
        );
        self.state = PairingState::WaitUserConfirm;
        self.attention_pending = Some(if self.method == PairingMethod::JustWorks {
            SmpAttention::AuthorizePairing(value)
        } else {
            self.numeric_comparison = Some(value);
            SmpAttention::UserConfirm(value)
        });
        Ok(Vec::new())
    }

    fn on_dhkey_check(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code != SMP_PAIRING_DHKEY_CHECK {
            return Err(PairingError::Protocol);
        }
        if rx.payload.len() < 16 {
            return Err(PairingError::InvalidParameters);
        }
        // Verify Eb = f6(MacKey, Nb, Na, R, IOcapB, B, A)
        // (§2.2.8 table 2.2) — the responder's form swaps both
        // the nonce order and the address order, and R is our
        // own `r` (zero for Just Works / Numeric Comparison, our
        // OOB random for OOB, the passkey for Passkey Entry). A
        // mismatch aborts the pairing (Pairing Failed 0x0B at the
        // caller).
        let want_eb = dhkey_check_value(
            &self.crypto,
            &self.mac_key,
            &DhKeyCheckInputs {
                n1: &self.nb,
                n2: &self.na,
                r: &self.r_own,
                iocap: &iocap_bytes(&self.peer_features),
                a1: &self.rat_addr,
                a2: &self.iat_addr,
            },
        );
        if rx.payload[..16] != want_eb[..] {
            self.state = PairingState::Failed;
            return Err(PairingError::BadDhKeyCheck);
        }
        // Authentication is complete. The session parks until the pump
        // reports the link encrypted with the new LTK, which Phase 3
        // needs and without which the pairing gave nothing.
        self.state = PairingState::AuthComplete;
        Ok(Vec::new())
    }
}

// ── Numeric Comparison g2 helper (§2.2.9) ──────────────────────────

/// g2 (§2.2.9): the low 32 bits of `AES-CMAC_X(U ‖ V ‖ Y)`.
pub fn g2(crypto: &dyn SmpCrypto, u: &[u8; 32], v: &[u8; 32], x: &[u8; 16], y: &[u8; 16]) -> u32 {
    let mut data = Vec::with_capacity(80);
    data.extend_from_slice(u);
    data.extend_from_slice(v);
    data.extend_from_slice(y);
    let mac = crypto.aes_cmac(x, &data);
    u32::from_be_bytes([mac[12], mac[13], mac[14], mac[15]])
}

/// Numeric Comparison value derivation. Both sides display this
/// 6-digit decimal and the user confirms they match:
/// `g2(PKax, PKbx, Na, Nb) mod 1_000_000` ([`g2`]).
pub fn numeric_comparison_value(
    crypto: &dyn SmpCrypto,
    initiator_pk_x: &[u8; 32],
    responder_pk_x: &[u8; 32],
    initiator_nonce: &[u8; 16],
    responder_nonce: &[u8; 16],
) -> u32 {
    g2(
        crypto,
        &reversed(initiator_pk_x),
        &reversed(responder_pk_x),
        &reversed(initiator_nonce),
        &reversed(responder_nonce),
    ) % 1_000_000
}

// ── Responder-side state machine (Just Works LE-SC, §2.3.5.6) ─────
//
// Mirror of `Initiator`. The responder waits for Pairing_Request,
// emits Pairing_Response, swaps Public Keys, picks Nb, then exchanges
// Confirms / Randoms / DHKey-Checks.

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ResponderState {
    Idle,
    GotRequest,
    /// Our public key left, with the confirm value unless the public
    /// keys were bound out of band: waiting for Na.
    WaitRandom,
    WaitDhKeyCheck,
    /// Numeric Comparison value computed and displayed; the
    /// peer's DHKey Check must not be answered until the user
    /// confirms the values match (§2.3.5.6.2 steps 7–8).
    /// [`Responder::confirm_numeric_comparison`] resumes or
    /// aborts.
    WaitUserConfirm,
    /// Passkey entry needs the passkey typed in on this side
    /// (§2.3.5.3). [`Responder::provide_passkey`] resumes.
    WaitPasskey,
    /// Passkey round in flight (§2.3.5.6.3 steps 3–8): our
    /// round confirm left, waiting for the initiator's round
    /// random.
    PasskeyWaitRandom,
    /// Passkey round in flight: the initiator's round random
    /// arrived and our round random left, waiting for the
    /// initiator's next round confirm.
    PasskeyWaitConfirm,
    /// Legacy pairing: waiting for the initiator's confirm value.
    LegacyWaitConfirm,
    /// Legacy pairing: our confirm value left, waiting for the
    /// initiator's random.
    LegacyWaitRandom,
    /// Authentication (Phase 2) completed, but the link is not yet
    /// encrypted with the new LTK. Same
    /// parking state as [`PairingState::AuthComplete`]: the pump
    /// calls [`Responder::begin_distribution`] once encryption is
    /// reported. A responder at AuthComplete whose LTK Request
    /// arrives first is answered from the session itself (the bond
    /// is stored only when distribution finishes).
    AuthComplete,
    /// Our side's distribution PDUs (if any) are sent and the
    /// peer's are still arriving. [`Responder::on_distribution`]
    /// consumes them in §3.6.1 order.
    WaitDistribution,
    Done,
    Failed,
}

#[derive(Debug)]
pub struct Responder<C: SmpCrypto> {
    pub state: ResponderState,
    pub method: PairingMethod,
    crypto: C,
    /// `None` when the entropy source gave none; see
    /// [`Initiator`]'s field of this name.
    priv_key: Option<[u8; 32]>,
    pub pub_x: [u8; 32],
    pub pub_y: [u8; 32],
    peer_pub_x: [u8; 32],
    peer_pub_y: [u8; 32],
    pub nb: [u8; 16],
    pub na: [u8; 16],
    pub dh_key: [u8; 32],
    pub ltk: [u8; 16],
    /// MacKey half of f5 — keys the f6 DHKey checks.
    pub mac_key: [u8; 16],
    /// Peer's confirm value Cai of a passkey round (captured from
    /// Pairing_Confirm).
    peer_confirm: [u8; 16],
    iat_addr: [u8; 7],
    rat_addr: [u8; 7],
    features_local: PairingFeatureExchange,
    features_peer: PairingFeatureExchange,
    /// Numeric Comparison value (only meaningful when method ==
    /// NumericComparison). Application surfaces this to the user
    /// for confirmation.
    pub numeric_comparison: Option<u32>,
    /// The `BT_SECURITY_*` level the key has to give the link (Linux
    /// `pending_sec_level`): from HIGH on, the pairing ends with
    /// [`PairingError::AuthRequirements`] when it can only be Just Works.
    /// From the peer's public key on it is the one that the key gives.
    pub required_level: u8,
    /// How many octets of the key the two sides use.
    pub key_size: u8,
    /// The fewest that this side agrees to.
    min_key_size: u8,
    /// One of the two sides used the debug key pair.
    pub debug_key: bool,
    /// What the initiator sent while our user was still being asked: its
    /// DHKey Check, or the first confirm value of the passkey rounds. It
    /// does not wait for our user, so this is taken up once they have
    /// answered.
    held: Option<Pdu>,
    /// Passkey for Passkey Entry (typed in, or generated for
    /// display). `None` until supplied or generated.
    passkey: Option<u32>,
    /// Peer's OOB data (mgmt ADD_REMOTE_OOB_DATA), if any.
    peer_oob: Option<OobData>,
    /// What this side has handed out, in case the peer has it.
    local_oob: Option<LocalOob>,
    /// Our `r` for the f6 check values (§2.2.8 table 2.2): the
    /// passkey as a 128-bit integer for Passkey Entry, our OOB
    /// random for OOB, zero for Just Works / Numeric Comparison.
    /// The check we SEND (Eb) uses the peer's `r`
    /// ([`Self::r_peer`]); the peer's check we VERIFY (Ea) uses
    /// this.
    r_own: [u8; 16],
    /// Peer's `r` for the f6 check values: the passkey as a
    /// 128-bit integer for Passkey Entry, the peer's OOB
    /// randomizer for OOB, zero for Just Works / Numeric
    /// Comparison.
    r_peer: [u8; 16],
    /// Current passkey round (0..20, §2.3.5.6.3).
    passkey_round: u8,
    /// Attention raised exactly once when the session parks for
    /// the user or generates a display passkey; the pump drains
    /// it with [`Self::take_attention`].
    attention_pending: Option<SmpAttention>,
    /// True when both sides negotiated bonding. Same rule as
    /// [`Initiator::bonded`].
    pub bonded: bool,
    /// Keys this side sends in Phase 3, negotiated as (own byte) ∩
    /// (peer byte).
    dist_send: u8,
    /// Keys the peer sends in Phase 3, same negotiation.
    dist_expect: u8,
    /// The identity and the CSRK this side hands out in Phase 3.
    own_identity: Option<OwnIdentity>,
    dist_csrk: [u8; 16],
    /// The pairing gives a BR/EDR link key as well, and whether both sides
    /// know `h7` for it.
    cross_transport: Option<bool>,
    /// That link key (Linux `sc_generate_link_key`).
    pub link_key: Option<[u8; 16]>,
    /// This side takes no pairing without Secure Connections.
    secure_only: bool,
    /// The keys of a legacy pairing, once the features say that it is one.
    /// `ltk` is the short term key then.
    legacy: Option<LegacyKeys>,
    /// True after Identity Information arrived while expecting
    /// IdKey — the next PDU must be Identity Address Information.
    got_identity: bool,
    /// Peer's distributed keys, filled as Phase 3 PDUs arrive.
    pub peer_irk: Option<[u8; 16]>,
    pub peer_identity_addr: Option<[u8; 7]>,
    pub peer_csrk: Option<[u8; 16]>,
}

/// A pairing leaves none of its keys behind in memory that is used again
/// (Linux `smp_chan_destroy`).
impl<C: SmpCrypto> Drop for Responder<C> {
    fn drop(&mut self) {
        self.priv_key.zeroize();
        self.dh_key.zeroize();
        self.ltk.zeroize();
        self.mac_key.zeroize();
        self.passkey.zeroize();
        self.r_own.zeroize();
        self.r_peer.zeroize();
        if let Some(own) = self.own_identity.as_mut() {
            own.irk.zeroize();
        }
        self.dist_csrk.zeroize();
        self.link_key.zeroize();
        self.peer_irk.zeroize();
        self.peer_csrk.zeroize();
    }
}

impl<C: SmpCrypto> Responder<C> {
    /// Default responder: DisplayYesNo + MITM. Use
    /// [`Self::with_io_capability`] to advertise another
    /// capability.
    pub fn new(crypto: C, iat_addr: [u8; 7], rat_addr: [u8; 7]) -> Self {
        Self::with_io_capability(crypto, iat_addr, rat_addr, IoCapability::DisplayYesNo)
    }

    /// Responder advertising `io`: the MITM bit is set exactly
    /// when the capability can authenticate (anything but
    /// NoInputNoOutput); see [`Initiator::with_io_capability`].
    pub fn with_io_capability(
        crypto: C,
        iat_addr: [u8; 7],
        rat_addr: [u8; 7],
        io: IoCapability,
    ) -> Self {
        let (priv_key, nb, pub_x, pub_y, dist_csrk) = match SessionSecrets::draw(&crypto) {
            Some(s) => (Some(s.priv_key), s.nonce, s.pub_x, s.pub_y, s.csrk),
            None => (None, [0; 16], [0; 32], [0; 32], [0; 16]),
        };
        let mitm = io != IoCapability::NoInputNoOutput;
        Self {
            state: ResponderState::Idle,
            method: PairingMethod::JustWorks,
            crypto,
            priv_key,
            pub_x,
            pub_y,
            peer_pub_x: [0; 32],
            peer_pub_y: [0; 32],
            nb,
            na: [0; 16],
            dh_key: [0; 32],
            ltk: [0; 16],
            mac_key: [0; 16],
            peer_confirm: [0; 16],
            iat_addr,
            rat_addr,
            features_local: PairingFeatureExchange {
                io_capability: io as u8,
                oob_data_flag: 0,
                auth_req: AUTH_BONDING | AUTH_SC | if mitm { AUTH_MITM } else { 0 },
                max_encryption_key_size: MAX_ENC_KEY_SIZE,
                // As in KeyOffer::default().
                initiator_key_distribution: DIST_SIGN,
                responder_key_distribution: DIST_SIGN,
            },
            features_peer: PairingFeatureExchange {
                io_capability: 0,
                oob_data_flag: 0,
                auth_req: 0,
                max_encryption_key_size: 0,
                initiator_key_distribution: 0,
                responder_key_distribution: 0,
            },
            numeric_comparison: None,
            required_level: BT_SECURITY_LOW,
            key_size: MAX_ENC_KEY_SIZE,
            min_key_size: MIN_ENC_KEY_SIZE,
            debug_key: false,
            held: None,
            passkey: None,
            peer_oob: None,
            local_oob: None,
            r_own: [0; 16],
            r_peer: [0; 16],
            passkey_round: 0,
            attention_pending: None,
            bonded: false,
            dist_send: 0,
            dist_expect: 0,
            own_identity: None,
            dist_csrk,
            cross_transport: None,
            link_key: None,
            secure_only: false,
            legacy: None,
            got_identity: false,
            peer_irk: None,
            peer_identity_addr: None,
            peer_csrk: None,
        }
    }

    /// Say which keys this side hands out and asks for, in place of
    /// [`KeyOffer::default`]. Set before the Pairing Request arrives.
    pub fn offer(&mut self, offer: KeyOffer) {
        let (own, peers) = offer.distribution();
        self.features_local.auth_req = offer.auth_req(self.features_local.auth_req);
        self.features_local.responder_key_distribution = own;
        self.features_local.initiator_key_distribution = peers;
        (
            self.min_key_size,
            self.features_local.max_encryption_key_size,
        ) = offer.key_sizes;
        self.own_identity = offer.own_identity;
        self.secure_only = offer.secure == SecureConnections::Only;
    }

    /// Use the debug key pair (Linux `HCI_USE_DEBUG_KEYS`). Set before the
    /// Pairing Request arrives.
    pub fn use_debug_key(&mut self) {
        self.priv_key = self.priv_key.map(|_| DEBUG_PRIVATE);
        self.pub_x = DEBUG_PUBLIC_X;
        self.pub_y = DEBUG_PUBLIC_Y;
        self.debug_key = true;
    }

    /// See [`Initiator::set_local_oob`]. Set before the Pairing Request
    /// arrives.
    pub fn set_local_oob(&mut self, local: LocalOob) {
        self.local_oob = Some(local);
    }

    /// Record the peer's OOB data (from mgmt ADD_REMOTE_OOB_DATA)
    /// before the Pairing Request arrives: the Pairing Response
    /// advertises the OOB flag (§2.3.5.6.4).
    pub fn set_peer_oob(&mut self, data: OobData) {
        self.peer_oob = Some(data);
        self.features_local.oob_data_flag = 1;
    }

    /// Drain the attention raised when this session parked for the
    /// user or generated a display passkey. See
    /// [`Initiator::take_attention`].
    pub fn take_attention(&mut self) -> Option<SmpAttention> {
        self.attention_pending.take()
    }

    /// Supply the passkey (mgmt USER_PASSKEY_REPLY) and, when the
    /// session is parked in [`ResponderState::WaitPasskey`],
    /// resume it: the initiator's first round confirm is answered
    /// here if it came already. Values above 999999 are rejected
    /// (§2.3.5.3: six decimal digits).
    pub fn provide_passkey(&mut self, passkey: u32) -> Result<Vec<Pdu>, PairingError> {
        if passkey > 999_999 {
            return Err(PairingError::Protocol);
        }
        self.set_passkey(passkey);
        if self.state != ResponderState::WaitPasskey {
            return Ok(Vec::new());
        }
        if self.legacy.is_some() {
            return self.legacy_answered();
        }
        self.state = ResponderState::PasskeyWaitConfirm;
        match self.held.take() {
            Some(confirm) => self.on_passkey_confirm(&confirm),
            None => Ok(Vec::new()),
        }
    }

    /// Record a passkey and the f6 `r` values it implies (§2.2.8
    /// table 2.2 — both sides use the same passkey).
    fn set_passkey(&mut self, passkey: u32) {
        self.passkey = Some(passkey);
        let r = passkey_as_128(passkey);
        self.r_own = r;
        self.r_peer = r;
    }

    /// Generate the passkey this side displays (§2.3.5.3) and
    /// record it.
    fn generate_display_passkey(&mut self) -> Result<u32, PairingError> {
        let rand = self.crypto.rand128().ok_or(PairingError::NoEntropy)?;
        let passkey = u32::from_le_bytes([rand[0], rand[1], rand[2], rand[3]]) % 1_000_000;
        self.set_passkey(passkey);
        Ok(passkey)
    }

    /// Answer the parked Numeric Comparison (§2.3.5.6.2 steps 7–8),
    /// or the parked Just Works question. `accepted == true` moves the
    /// session to WaitDhKeyCheck so the peer's DHKey Check is accepted
    /// — and answers one that arrived while the user was being asked;
    /// `false` aborts with
    /// [`PairingError::NumericComparisonRejected`] (Pairing Failed
    /// 0x0C at the pump), or in legacy pairing with
    /// [`PairingError::PasskeyEntryFailed`]. Only valid from
    /// [`ResponderState::WaitUserConfirm`].
    pub fn confirm_numeric_comparison(&mut self, accepted: bool) -> Result<Vec<Pdu>, PairingError> {
        if self.state != ResponderState::WaitUserConfirm {
            return Err(PairingError::Protocol);
        }
        if !accepted {
            self.state = ResponderState::Failed;
            return Err(refused_by_user(self.legacy.is_some()));
        }
        if self.legacy.is_some() {
            return self.legacy_answered();
        }
        self.state = ResponderState::WaitDhKeyCheck;
        match self.held.take() {
            Some(check) => self.on_dhkey_check(&check),
            None => Ok(Vec::new()),
        }
    }

    pub fn feed(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code == SMP_PAIRING_FAILED {
            self.state = ResponderState::Failed;
            let reason = rx
                .payload
                .first()
                .copied()
                .unwrap_or(SMP_FAILED_UNSPECIFIED);
            return Err(PairingError::PeerFailed(reason));
        }
        match self.turn(rx.code) {
            Turn::Take => {}
            Turn::Drop => return Ok(Vec::new()),
            Turn::Reject => {
                self.state = ResponderState::Failed;
                return Err(PairingError::KeyRejected);
            }
        }
        match self.state {
            ResponderState::Idle => self.on_request(rx),
            // Some initiators copy bits from a Security Request that they do
            // not know, and are no more able to do Secure Connections for it
            // (Linux `fixup_sc_false_positive`).
            ResponderState::GotRequest if rx.code == SMP_PAIRING_CONFIRM => {
                self.fall_back_to_legacy(rx)
            }
            ResponderState::GotRequest => self.on_initiator_public_key(rx),
            ResponderState::PasskeyWaitConfirm => self.on_passkey_confirm(rx),
            ResponderState::WaitRandom => self.on_pairing_random(rx),
            ResponderState::PasskeyWaitRandom => self.on_passkey_random(rx),
            ResponderState::WaitDhKeyCheck => self.on_dhkey_check(rx),
            ResponderState::LegacyWaitConfirm => self.on_legacy_confirm(rx),
            ResponderState::LegacyWaitRandom => self.on_legacy_random(rx),
            ResponderState::WaitDistribution => self.on_distribution(rx),
            // The initiator's user may be quicker than ours. A DHKey Check
            // that is wrong ends the pairing at once.
            ResponderState::WaitUserConfirm | ResponderState::WaitPasskey => {
                if rx.payload.len() < 16 {
                    return Err(PairingError::InvalidParameters);
                }
                if rx.code == SMP_PAIRING_DHKEY_CHECK {
                    self.verify_dhkey_check(rx)?;
                }
                self.held = Some(rx.clone());
                Ok(Vec::new())
            }
            // No other step waits for the peer.
            _ => Err(PairingError::Protocol),
        }
    }

    /// What becomes of a PDU with `code` now. See [`Initiator::turn`]; the
    /// initiator does not wait for this side's user.
    pub fn turn(&self, code: u8) -> Turn {
        let early = self.held.is_none();
        let awaited = match self.state {
            ResponderState::Idle => [Some(SMP_PAIRING_REQUEST), None],
            ResponderState::GotRequest => [Some(SMP_PAIRING_PUBLIC_KEY), Some(SMP_PAIRING_CONFIRM)],
            ResponderState::PasskeyWaitConfirm | ResponderState::LegacyWaitConfirm => {
                [Some(SMP_PAIRING_CONFIRM), None]
            }
            ResponderState::WaitRandom
            | ResponderState::PasskeyWaitRandom
            | ResponderState::LegacyWaitRandom => [Some(SMP_PAIRING_RANDOM), None],
            ResponderState::WaitDhKeyCheck => [Some(SMP_PAIRING_DHKEY_CHECK), None],
            ResponderState::WaitUserConfirm => [early.then(|| self.comes_early()), None],
            ResponderState::WaitPasskey => [early.then_some(SMP_PAIRING_CONFIRM), None],
            ResponderState::WaitDistribution => {
                let key = next_key(self.legacy.as_ref(), self.dist_expect, self.got_identity);
                [key, None]
            }
            _ => [None, None],
        };
        Turn::of(code, awaited)
    }

    /// The PDU that the initiator may send while this side's user is still
    /// asked whether to pair.
    fn comes_early(&self) -> u8 {
        if self.legacy.is_some() {
            SMP_PAIRING_CONFIRM
        } else {
            SMP_PAIRING_DHKEY_CHECK
        }
    }

    /// The features agreed on Secure Connections, but a legacy pairing's
    /// Confirm came in place of a public key: go on with that, unless this
    /// side takes nothing but Secure Connections, or the pairing would then
    /// need another method than Just Works.
    fn fall_back_to_legacy(&mut self, confirm: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if confirm.payload.len() < 16 {
            return Err(PairingError::InvalidParameters);
        }
        let own = IoCapability::from_u8(self.features_local.io_capability);
        let peers = IoCapability::from_u8(self.features_peer.io_capability);
        let asked = self.features_peer.auth_req & AUTH_MITM != 0;
        use IoCapability::{DisplayOnly, DisplayYesNo, KeyboardOnly, NoInputNoOutput};
        let just_works = match (own, peers) {
            (Some(NoInputNoOutput), _) => true,
            (Some(DisplayOnly), Some(DisplayOnly | DisplayYesNo | NoInputNoOutput))
            | (Some(KeyboardOnly), Some(NoInputNoOutput)) => asked,
            _ => false,
        };
        if self.secure_only || !just_works {
            return Err(PairingError::Protocol);
        }
        self.method = PairingMethod::JustWorks;
        self.dist_expect = self.features_peer.initiator_key_distribution
            & self.features_local.responder_key_distribution
            & DIST_MASK;
        self.dist_send = self.features_local.responder_key_distribution
            & self.features_peer.responder_key_distribution
            & DIST_MASK;
        self.start_legacy()?;
        self.held = Some(confirm.clone());
        Ok(Vec::new())
    }

    /// The CSRK this side hands out in the pairing, if it does.
    pub fn own_csrk(&self) -> Option<[u8; 16]> {
        handed_out_csrk(&self.dist_csrk, self.dist_send)
    }

    /// Whether the pairing is one with Secure Connections.
    pub fn is_secure(&self) -> bool {
        self.legacy.is_none()
    }

    /// See [`Initiator::legacy_keys`].
    pub fn legacy_keys(&self) -> (Option<&EncKey>, Option<&EncKey>) {
        handed_out_keys(self.legacy.as_ref(), self.dist_send)
    }

    /// Start Phase 3 after the pump reports the link encrypted.
    /// The responder (Peripheral) distributes first (§3.6.1), so
    /// its own PDUs always leave here; when nothing is expected
    /// back the pairing completes immediately, otherwise it parks
    /// in WaitDistribution for the initiator's PDUs. Only valid
    /// from AuthComplete.
    pub fn begin_distribution(&mut self) -> Vec<Pdu> {
        if self.state != ResponderState::AuthComplete {
            return Vec::new();
        }
        let out = own_distribution_pdus(
            self.legacy.as_ref(),
            self.own_identity,
            &self.dist_csrk,
            self.dist_send,
        );
        if self.dist_expect == 0 {
            self.state = ResponderState::Done;
        } else {
            self.state = ResponderState::WaitDistribution;
        }
        out
    }

    fn on_distribution(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        let complete = consume_distribution_pdu(
            self.legacy.as_mut(),
            &mut self.dist_expect,
            &mut self.got_identity,
            &mut self.peer_irk,
            &mut self.peer_identity_addr,
            &mut self.peer_csrk,
            rx,
        )?;
        if !complete {
            return Ok(Vec::new());
        }
        self.state = ResponderState::Done;
        Ok(Vec::new())
    }

    fn on_request(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code != SMP_PAIRING_REQUEST {
            return Err(PairingError::Protocol);
        }
        let peer = PairingFeatureExchange::decode(rx).ok_or(PairingError::InvalidParameters)?;
        self.features_peer = peer;
        if self.priv_key.is_none() {
            self.state = ResponderState::Failed;
            return Err(PairingError::NoEntropy);
        }

        // In the order of Linux's `smp_cmd_pairing_req`: Secure
        // Connections where this side takes nothing else, a method that
        // gives the level that either side asks for, and the key's size.
        let own = self.features_local.auth_req;
        let asked = known_auth_req(own & AUTH_SC != 0, peer.auth_req);
        let secure = asked & AUTH_SC != 0;
        if self.secure_only && !secure {
            return Err(PairingError::AuthRequirements);
        }
        // The peer started this, so it says whether the key is to be
        // protected against a middleman, unless the link needs that
        // anyway.
        let mut mitm = asked & AUTH_MITM;
        self.required_level = self
            .required_level
            .max(level_asked_for(self.features_local.io_capability, asked));
        let by_io = method_by_io(
            peer.io_capability,
            self.features_local.io_capability,
            secure,
        );
        if self.required_level >= BT_SECURITY_HIGH {
            if by_io == PairingMethod::JustWorks {
                return Err(PairingError::AuthRequirements);
            }
            mitm = AUTH_MITM;
        }
        self.features_local.auth_req = (own & AUTH_BONDING) | (asked & !AUTH_BONDING) | mitm;
        self.key_size = agreed_key_size(
            self.required_level,
            (
                self.min_key_size,
                self.features_local.max_encryption_key_size,
            ),
            self.features_local.max_encryption_key_size,
            peer.max_encryption_key_size,
        )?;
        // OOB is selected when ONE OR BOTH sides have OOB data
        // (§2.3.5.1 table 2.7).
        if !secure {
            self.features_local.oob_data_flag = 0;
        }
        // See [`Initiator::on_response`].
        let local = self
            .local_oob
            .take()
            .filter(|_| secure && peer.oob_data_flag == 1);
        self.method = if (secure && self.features_local.oob_data_flag != 0) || local.is_some() {
            PairingMethod::OutOfBand
        } else if mitm != 0 {
            by_io
        } else {
            PairingMethod::JustWorks
        };

        if self.method == PairingMethod::OutOfBand {
            self.r_own = [0; 16];
            if let Some(local) = local {
                self.r_own = local.randomizer;
                self.priv_key = Some(local.priv_key);
                self.pub_x = local.pub_x;
                self.pub_y = local.pub_y;
                self.debug_key = local.debug;
            }
            self.r_peer = self.peer_oob.map(|o| o.randomizer).unwrap_or([0; 16]);
        }

        // Negotiate bonding and Phase 3 distribution (§3.6.1),
        // mirrored from the initiator side: the responder's send
        // set is its own responder byte ∩ the peer's responder
        // byte, its expect set its own initiator byte ∩ the peer's
        // initiator byte. The response names just these: "The
        // Peripheral shall not set to one any flag in the Response that
        // the Central has set to zero in the Request". What the kind of
        // pairing does not hand out is left out after that.
        self.bonded = peer.auth_req & self.features_local.auth_req & AUTH_BONDING != 0;
        if !secure {
            self.features_local.responder_key_distribution &= !DIST_LINKKEY;
            self.features_local.initiator_key_distribution &= !DIST_LINKKEY;
        }
        self.features_local.responder_key_distribution &= peer.responder_key_distribution;
        self.features_local.initiator_key_distribution &= peer.initiator_key_distribution;
        let handed_out = handed_out_in(secure);
        self.dist_send = self.features_local.responder_key_distribution & handed_out;
        self.dist_expect = self.features_local.initiator_key_distribution & handed_out;

        let rsp = self.features_local.encode(SMP_PAIRING_RESPONSE);
        if !secure {
            self.start_legacy()?;
            return Ok(alloc::vec![rsp]);
        }
        let own = self.features_local.responder_key_distribution;
        let ct2 = self.features_local.auth_req & AUTH_CT2 != 0;
        self.cross_transport = (own & DIST_LINKKEY != 0).then_some(ct2);
        self.state = ResponderState::GotRequest;
        Ok(alloc::vec![rsp])
    }

    fn on_initiator_public_key(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code != SMP_PAIRING_PUBLIC_KEY {
            return Err(PairingError::Protocol);
        }
        if rx.payload.len() < 64 {
            return Err(PairingError::InvalidParameters);
        }
        self.peer_pub_x.copy_from_slice(&rx.payload[0..32]);
        self.peer_pub_y.copy_from_slice(&rx.payload[32..64]);
        self.dh_key = match agree_dh_key(
            &self.crypto,
            self.priv_key.as_ref(),
            &self.pub_x,
            self.debug_key,
            &self.peer_pub_x,
            &self.peer_pub_y,
        ) {
            Ok(key) => key,
            Err(e) => {
                self.state = ResponderState::Failed;
                return Err(e);
            }
        };
        self.debug_key |= is_debug_key(&self.peer_pub_x, &self.peer_pub_y);
        self.required_level = level_of(self.method);

        if self.method == PairingMethod::OutOfBand {
            // The peer's OOB hash binds its public key to the
            // randomizer we received out of band (§2.3.5.6.4).
            if let Some(oob) = self.peer_oob {
                let want = confirm_value(
                    &self.crypto,
                    &self.peer_pub_x,
                    &self.peer_pub_x,
                    &oob.randomizer,
                    0,
                );
                if want != oob.hash {
                    self.state = ResponderState::Failed;
                    return Err(PairingError::BadConfirm);
                }
            }
        }

        let mut pk = alloc::vec::Vec::with_capacity(64);
        pk.extend_from_slice(&self.pub_x);
        pk.extend_from_slice(&self.pub_y);
        let out = Pdu {
            code: SMP_PAIRING_PUBLIC_KEY,
            payload: pk,
        };
        match self.method {
            PairingMethod::PasskeyEntryInitiatorDisplays
            | PairingMethod::PasskeyEntryResponderDisplays
            | PairingMethod::PasskeyEntryBothInput => {
                self.passkey_round = 0;
                self.state = ResponderState::PasskeyWaitConfirm;
                match self.method {
                    // This side displays: generate the passkey
                    // and notify the user; the rounds start when
                    // the initiator's round confirm arrives.
                    PairingMethod::PasskeyEntryResponderDisplays => {
                        let passkey = self.generate_display_passkey()?;
                        self.attention_pending = Some(SmpAttention::PasskeyNotify(passkey));
                    }
                    // The passkey is typed in here: park until
                    // provide_passkey resumes the rounds.
                    _ => {
                        if self.passkey.is_none() {
                            self.state = ResponderState::WaitPasskey;
                            self.attention_pending = Some(SmpAttention::PasskeyRequest);
                        }
                    }
                }
                Ok(alloc::vec![out])
            }
            // The peer's public key is as good as its OOB data, and the
            // initiator sends its nonce first.
            PairingMethod::OutOfBand => {
                self.state = ResponderState::WaitRandom;
                Ok(alloc::vec![out])
            }
            // Authentication stage 1 (§2.3.5.6.2): commit to both
            // public keys and Nb with Cb, which takes our own key
            // first (§2.2.6 table 2.1).
            _ => {
                let cb = confirm_value(&self.crypto, &self.pub_x, &self.peer_pub_x, &self.nb, 0);
                self.state = ResponderState::WaitRandom;
                Ok(alloc::vec![
                    out,
                    Pdu {
                        code: SMP_PAIRING_CONFIRM,
                        payload: cb.to_vec(),
                    },
                ])
            }
        }
    }

    /// One passkey round's confirm step (§2.3.5.6.3): the
    /// initiator's round confirm arrived; commit our round
    /// confirm and park until its round random arrives.
    fn on_passkey_confirm(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code != SMP_PAIRING_CONFIRM {
            return Err(PairingError::Protocol);
        }
        if rx.payload.len() < 16 {
            return Err(PairingError::InvalidParameters);
        }
        self.peer_confirm.copy_from_slice(&rx.payload[..16]);
        let z = passkey_bit_z(self.passkey.unwrap_or(0), self.passkey_round);
        self.nb = self.crypto.rand128().ok_or(PairingError::NoEntropy)?;
        let cb = confirm_value(&self.crypto, &self.pub_x, &self.peer_pub_x, &self.nb, z);
        self.state = ResponderState::PasskeyWaitRandom;
        Ok(alloc::vec![Pdu {
            code: SMP_PAIRING_CONFIRM,
            payload: cb.to_vec(),
        }])
    }

    /// One passkey round's random step (§2.3.5.6.3): the
    /// initiator's round random arrived; verify its round
    /// confirm against this round's passkey bit, reveal our
    /// round random, then either wait for the next round confirm
    /// or finish authentication stage 1 (Na = Na20, Nb = Nb20
    /// for stage 2).
    fn on_passkey_random(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code != SMP_PAIRING_RANDOM {
            return Err(PairingError::Protocol);
        }
        if rx.payload.len() < 16 {
            return Err(PairingError::InvalidParameters);
        }
        self.na.copy_from_slice(&rx.payload[..16]);
        let z = passkey_bit_z(self.passkey.unwrap_or(0), self.passkey_round);
        let want_ca = confirm_value(&self.crypto, &self.peer_pub_x, &self.pub_x, &self.na, z);
        if self.peer_confirm != want_ca {
            self.state = ResponderState::Failed;
            return Err(PairingError::BadConfirm);
        }
        if self.passkey_round < 19 {
            self.passkey_round += 1;
            self.state = ResponderState::PasskeyWaitConfirm;
            return Ok(alloc::vec![Pdu {
                code: SMP_PAIRING_RANDOM,
                payload: self.nb.to_vec(),
            }]);
        }
        // Round 19 done: Na20/Nb20 are already in na/nb. Derive
        // MacKey + LTK via f5 (§2.2.7) and wait for the
        // initiator's DHKey Check.
        self.derive_keys();
        self.state = ResponderState::WaitDhKeyCheck;
        Ok(alloc::vec![Pdu {
            code: SMP_PAIRING_RANDOM,
            payload: self.nb.to_vec(),
        }])
    }

    /// The MacKey and LTK from both nonces ([`f5`]), the LTK as long as
    /// agreed.
    fn derive_keys(&mut self) {
        let (mac_key, ltk) = derive_mac_key_and_ltk(
            &self.crypto,
            &self.dh_key,
            &self.na,
            &self.nb,
            &self.iat_addr,
            &self.rat_addr,
        );
        self.mac_key = mac_key;
        self.link_key = self
            .cross_transport
            .map(|ct2| link_key_from_ltk(&self.crypto, &ltk, ct2));
        self.ltk = cut_to_size(ltk, self.key_size);
    }

    fn on_pairing_random(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code != SMP_PAIRING_RANDOM {
            return Err(PairingError::Protocol);
        }
        if rx.payload.len() < 16 {
            return Err(PairingError::InvalidParameters);
        }
        self.na.copy_from_slice(&rx.payload[..16]);
        // Na is there: Nb may be revealed.
        let nb = alloc::vec![Pdu {
            code: SMP_PAIRING_RANDOM,
            payload: self.nb.to_vec(),
        }];

        // Derive MacKey + LTK via f5 (§2.2.7) before any park:
        // the MacKey must be live when the peer's DHKey Check
        // arrives after the user confirms.
        self.derive_keys();
        // The out of band data said who the peer is.
        if self.method == PairingMethod::OutOfBand {
            self.state = ResponderState::WaitDhKeyCheck;
            return Ok(nb);
        }

        // Park for the user, for Numeric Comparison (§2.3.5.6.2 steps
        // 7–8) and Just Works alike: the peer's DHKey Check must not be
        // answered until confirm_numeric_comparison runs.
        let value = numeric_comparison_value(
            &self.crypto,
            &self.peer_pub_x,
            &self.pub_x,
            &self.na,
            &self.nb,
        );
        // A peer that wants protection and names a capability nobody
        // knows may have a display: Linux has the user compare then.
        let may_display = self.features_local.auth_req & AUTH_MITM != 0
            && IoCapability::from_u8(self.features_peer.io_capability).is_none();
        self.state = ResponderState::WaitUserConfirm;
        self.attention_pending = Some(if self.method == PairingMethod::JustWorks && !may_display {
            SmpAttention::AuthorizePairing(value)
        } else {
            self.numeric_comparison = Some(value);
            SmpAttention::UserConfirm(value)
        });
        Ok(nb)
    }

    /// Verify Ea = f6(MacKey, Na, Nb, R, IOcapA, A, B) (§2.2.8 table
    /// 2.2), with R our own `r` (zero for Just Works / Numeric
    /// Comparison, our OOB random for OOB, the passkey for Passkey
    /// Entry). A mismatch aborts the pairing (Pairing Failed 0x0B at the
    /// caller).
    fn verify_dhkey_check(&mut self, rx: &Pdu) -> Result<(), PairingError> {
        if rx.payload.len() < 16 {
            return Err(PairingError::InvalidParameters);
        }
        let want_ea = dhkey_check_value(
            &self.crypto,
            &self.mac_key,
            &DhKeyCheckInputs {
                n1: &self.na,
                n2: &self.nb,
                r: &self.r_own,
                iocap: &iocap_bytes(&self.features_peer),
                a1: &self.iat_addr,
                a2: &self.rat_addr,
            },
        );
        if rx.payload[..16] != want_ea[..] {
            self.state = ResponderState::Failed;
            return Err(PairingError::BadDhKeyCheck);
        }
        Ok(())
    }

    fn on_dhkey_check(&mut self, rx: &Pdu) -> Result<Vec<Pdu>, PairingError> {
        if rx.code != SMP_PAIRING_DHKEY_CHECK {
            return Err(PairingError::Protocol);
        }
        self.verify_dhkey_check(rx)?;
        // Answer with Eb — the swapped form (§2.2.8 table 2.2),
        // with R the peer's `r`.
        let eb = dhkey_check_value(
            &self.crypto,
            &self.mac_key,
            &DhKeyCheckInputs {
                n1: &self.nb,
                n2: &self.na,
                r: &self.r_peer,
                iocap: &iocap_bytes(&self.features_local),
                a1: &self.rat_addr,
                a2: &self.iat_addr,
            },
        );
        // Authentication is complete. The session parks until the
        // central has encrypted the link with the new LTK.
        self.state = ResponderState::AuthComplete;
        Ok(alloc::vec![Pdu {
            code: SMP_PAIRING_DHKEY_CHECK,
            payload: eb.to_vec(),
        }])
    }
}
