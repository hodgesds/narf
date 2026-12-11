// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Linux kernel credits: see LICENSES.md.

//! SPDM common types.
//!
//! The type split in this module is the P1 honesty boundary for
//! #1864: bytes that came off the wire are *unverified* until the
//! certificate chain (P2), CHALLENGE_AUTH signature (P3), and signed
//! MEASUREMENTS (P4) have all been checked. [`VerifiedMeasurements`]
//! is the only type PCR extension accepts, and this crate currently
//! has no constructor for it — P4 adds the one construction site,
//! after signature verification. Until then no SPDM byte can reach
//! a PCR through the typed path.

use alloc::vec::Vec;
use narf_tpm::TpmError;

/// Negotiated session parameters after a successful VCA exchange
/// (GET_VERSION / GET_CAPABILITIES / NEGOTIATE_ALGORITHMS,
/// DSP0274 §10.2–§10.4 in the 1.2.0 numbering).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpdmCaps {
    /// Negotiated SPDM header version byte (`0x12` or `0x13`).
    pub version: u8,
    /// Responder capability flags (DSP0274 Table 14).
    pub capabilities: u32,
    /// Selected BaseAsymAlgo bit (exactly one bit set).
    pub base_asym_algo: u32,
    /// Selected BaseHashAlgo bit (exactly one bit set).
    pub base_hash_algo: u32,
    /// Selected MeasurementHashAlgo bit (Table 21 encoding, where
    /// SHA-256 is bit 1 — one higher than in BaseHashAlgo).
    pub measurement_hash_algo: u32,
}

/// One measurement block as returned by a responder. Unverified:
/// carrying this type proves nothing about the device. Retained for
/// the P4 signed-measurements path; nothing constructs it today.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measurement {
    pub index: u8,
    pub data: Vec<u8>,
}

/// Measurements whose MEASUREMENTS signature, certificate chain,
/// and challenge binding have all been verified. PCR extension
/// accepts only this type.
///
/// There is deliberately no constructor yet: P1–P3 cannot produce
/// verified measurements, so the type is unconstructible outside
/// this crate and the PCR path is unreachable for SPDM data until
/// P4 wires signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMeasurements {
    measurements: Vec<Measurement>,
}

impl VerifiedMeasurements {
    /// The verified measurement blocks, in responder order.
    pub fn measurements(&self) -> &[Measurement] {
        &self.measurements
    }
}

/// DIGESTS response contents (DSP0274 §10.7, Table 30): the slot
/// mask plus one SHA-256 digest per populated slot, in increasing
/// slot order. Each digest is over the whole certificate-chain
/// blob (Table 28), not over the root certificate alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotDigests {
    pub slot_mask: u8,
    /// `(slot_id, chain_digest)` pairs, increasing slot order.
    pub digests: Vec<(u8, [u8; 32])>,
}

impl SlotDigests {
    /// The chain digest recorded for `slot`, if populated.
    pub fn digest_for(&self, slot: u8) -> Option<[u8; 32]> {
        self.digests
            .iter()
            .find(|(s, _)| *s == slot)
            .map(|(_, d)| *d)
    }

    /// Lowest populated slot, if any.
    pub fn first_populated_slot(&self) -> Option<u8> {
        self.digests.first().map(|(s, _)| *s)
    }
}

/// A certificate chain retrieved via GET_CERTIFICATE and split
/// into its DER certificates, with the two P1 hash bindings
/// checked: `SHA-256(blob) == DIGESTS digest for the slot` and
/// `SHA-256(first DER) == RootHash` from the blob header.
///
/// Explicitly *unverified*: no chain signature has been checked
/// (P2), the root is not pinned to any trust anchor (P2), and the
/// device has not proven possession of the leaf key (P3). The
/// name says so at every use site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedCertChain {
    pub slot: u8,
    /// RootHash field from the chain blob (Table 28).
    pub root_hash: [u8; 32],
    /// DIGESTS digest for this slot; equals `SHA-256` of the
    /// assembled blob (checked before this value is returned).
    pub chain_digest: [u8; 32],
    /// DER-encoded certificates in chain order (root first under
    /// the P1 root-included requirement; leaf last).
    pub certs: Vec<Vec<u8>>,
}

/// SPDM session errors. Variants name the failing stage so callers
/// never have to guess whether a device is absent, too old,
/// incapable, or actively inconsistent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpdmError {
    /// Transport send/receive failed.
    Transport,
    /// Malformed or out-of-sequence message that fits no narrower
    /// variant.
    Protocol,
    /// Responder offered no SPDM version we support (1.2/1.3).
    /// Carries the highest version entry it offered, if any.
    NoCommonVersion(Option<u16>),
    /// Responder lacks capability bits attestation requires.
    /// Carries the missing-bits mask (Table 14 encoding; a wrong
    /// MEAS_CAP value reports both MEAS_CAP bits as missing).
    MissingCapability(u32),
    /// ALGORITHMS selected something we did not offer, selected
    /// more than one algorithm, or selected nothing. Carries the
    /// raw `(BaseAsymSel, BaseHashSel)` fields.
    UnsupportedAlgorithmSelection { asym: u32, hash: u32 },
    /// `SHA-256(certificate-chain blob)` does not equal the
    /// DIGESTS digest for the slot.
    DigestMismatch,
    /// `SHA-256(first DER certificate)` does not equal the blob's
    /// RootHash field. P1 requires the root certificate to be
    /// included as the first chain entry (fail closed); chains
    /// that omit the root are rejected here until P2 chain
    /// verification can tell the two cases apart.
    RootHashMismatch,
    /// A message or portion ended before its declared length.
    Truncated,
    /// Response code was not the one the request requires.
    UnexpectedResponse(u8),
    /// Responder returned an ERROR response (DSP0274 §10.12,
    /// Table 47): Param1 is the error code, Param2 the error data.
    ResponderError { code: u8, data: u8 },
    /// The requested certificate slot is not populated.
    SlotNotPopulated(u8),
    /// Certificate-chain blob is structurally invalid (bad Length
    /// field, no certificates, or a DER length walk that does not
    /// exactly consume the blob).
    InvalidCertificateChain,
    /// Recording the message transcript would exceed its bound.
    TranscriptOverflow,
    /// Operation requires an established (post-VCA) session.
    NotEstablished,
    /// TPM-side failure while extending verified measurements.
    Tpm(TpmError),
}
