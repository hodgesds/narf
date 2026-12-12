// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Linux kernel credits: see LICENSES.md.

//! SPDM handshake messages — clean-room.
//!
//! References (public-only):
//! - DMTF DSP0274 "Security Protocol and Data Model (SPDM)
//!   Specification". Public DMTF document. Section and table
//!   numbers cited in this crate are the 1.2.0 numbering:
//!   §10.2 GET_VERSION / VERSION, §10.3 GET_CAPABILITIES /
//!   CAPABILITIES, §10.4 NEGOTIATE_ALGORITHMS / ALGORITHMS,
//!   §10.7 GET_DIGESTS / DIGESTS, §10.8 GET_CERTIFICATE /
//!   CERTIFICATE, §10.9 CHALLENGE / CHALLENGE_AUTH, §10.11
//!   GET_MEASUREMENTS / MEASUREMENTS, §10.12 ERROR. SPDM 1.3
//!   renumbers clauses and adds optional fields (for example
//!   SupportedAlgorithms in CAPABILITIES, requested via Param1);
//!   this requester does not request them and parses only the
//!   core fields whose offsets are stable across 1.2/1.3.
//!   <https://www.dmtf.org/dsp/DSP0274>
//!
//! No GPL Linux source consulted.
//!
//! ## SPDM message header (§8.3)
//!
//! ```text
//!   byte 0  SPDMVersion        — 0x10 SPDM 1.0, 0x11 SPDM 1.1, 0x12 SPDM 1.2, 0x13 SPDM 1.3
//!   byte 1  RequestResponseCode — request/response opcode
//!   byte 2  Param1
//!   byte 3  Param2
//!   byte 4..N  payload (per opcode)
//! ```
//!
//! GET_VERSION must use SPDMVersion = 0x10 even when the eventual
//! negotiated version is higher. Subsequent messages echo the
//! negotiated version.

use alloc::vec::Vec;

use crate::messages::SpdmHeader;

// ── Request / response codes (DSP0274 Tables 4/5) ──────────────

pub const REQ_GET_DIGESTS: u8 = 0x81;
pub const REQ_GET_CERTIFICATE: u8 = 0x82;
pub const REQ_CHALLENGE: u8 = 0x83;
pub const REQ_GET_VERSION: u8 = 0x84;
pub const REQ_GET_CAPABILITIES: u8 = 0xE1;
pub const REQ_NEGOTIATE_ALGORITHMS: u8 = 0xE3;
pub const REQ_GET_MEASUREMENTS: u8 = 0xE0;

pub const RSP_DIGESTS: u8 = 0x01;
pub const RSP_CERTIFICATE: u8 = 0x02;
pub const RSP_CHALLENGE_AUTH: u8 = 0x03;
pub const RSP_VERSION: u8 = 0x04;
pub const RSP_CAPABILITIES: u8 = 0x61;
pub const RSP_ALGORITHMS: u8 = 0x63;
pub const RSP_MEASUREMENTS: u8 = 0x60;
pub const RSP_ERROR: u8 = 0x7F;

// ── SPDM versions (§8.3.1) ──────────────────────────────────────────

pub const SPDM_VERSION_10: u8 = 0x10;
pub const SPDM_VERSION_11: u8 = 0x11;
pub const SPDM_VERSION_12: u8 = 0x12;
pub const SPDM_VERSION_13: u8 = 0x13;

// ── NEGOTIATE_ALGORITHMS Base Asym + Hash bitmasks (§10.4, Table 15) ─────────

pub const ASYM_RSASSA_2048: u32 = 1 << 0;
pub const ASYM_RSAPSS_2048: u32 = 1 << 1;
pub const ASYM_RSASSA_3072: u32 = 1 << 2;
pub const ASYM_RSAPSS_3072: u32 = 1 << 3;
pub const ASYM_ECDSA_P256: u32 = 1 << 4;
pub const ASYM_RSASSA_4096: u32 = 1 << 5;
pub const ASYM_RSAPSS_4096: u32 = 1 << 6;
pub const ASYM_ECDSA_P384: u32 = 1 << 7;
pub const ASYM_ECDSA_P521: u32 = 1 << 8;
pub const ASYM_SM2_P256: u32 = 1 << 9;
pub const ASYM_EDDSA_25519: u32 = 1 << 10;
pub const ASYM_EDDSA_448: u32 = 1 << 11;

pub const HASH_SHA_256: u32 = 1 << 0;
pub const HASH_SHA_384: u32 = 1 << 1;
pub const HASH_SHA_512: u32 = 1 << 2;
pub const HASH_SHA3_256: u32 = 1 << 3;
pub const HASH_SHA3_384: u32 = 1 << 4;
pub const HASH_SHA3_512: u32 = 1 << 5;
pub const HASH_SM3_256: u32 = 1 << 6;

// ── Capability flags (DSP0274 §10.3, Tables 13/14) ─────────────────
//
// Byte 0 of the Flags field. CERT_CAP and CHAL_CAP sit at the
// same bit in the requester (Table 13) and responder (Table 14)
// tables. MEAS_CAP exists only in the responder table, as the
// two-bit field [4:3]: 00b = no measurements, 01b = measurements
// without signature, 10b = measurements with signature,
// 11b = reserved. The requester table reserves bits [5:3].

pub const CAP_CERT: u32 = 1 << 1;
pub const CAP_CHAL: u32 = 1 << 2;
pub const CAP_MEAS_MASK: u32 = 0b11 << 3;
/// MEAS_CAP = 10b: responder can sign MEASUREMENTS.
pub const CAP_MEAS_SIG: u32 = 0b10 << 3;

/// Capability bits a responder must present for attestation:
/// certificates, challenge, and signed measurements.
pub const REQUIRED_RESPONDER_CAPS: u32 = CAP_CERT | CAP_CHAL | CAP_MEAS_SIG;

// ── Algorithms this requester can verify today ─────────────────────
//
// Offered in NEGOTIATE_ALGORITHMS. Deliberately only what the
// in-tree crypto can check: ECDSA P-256, RSA-PSS 2048/3072/4096,
// Ed25519, and SHA-256. P-384/SHA-384 (a common device profile)
// is programme phase P5; offering it before the verifier exists
// would negotiate a profile we cannot check.

pub const OFFERED_ASYM: u32 =
    ASYM_RSAPSS_2048 | ASYM_RSAPSS_3072 | ASYM_ECDSA_P256 | ASYM_RSAPSS_4096 | ASYM_EDDSA_25519;
pub const OFFERED_HASH: u32 = HASH_SHA_256;
/// MeasurementSpecification bit 0 = DMTF (Table 15 / Table 44).
pub const MEAS_SPEC_DMTF: u8 = 1 << 0;
/// MeasurementHashAlgo encoding (Table 21) shifts hash bits by
/// one versus BaseHashAlgo: bit 0 is Raw Bit Stream Only, so
/// SHA-256 is bit 1 here.
pub const MEAS_HASH_SHA_256: u32 = 1 << 1;

/// Buffer sizes advertised in GET_CAPABILITIES (Table 11). The
/// largest single message this requester accepts is a CERTIFICATE
/// portion it asked for (≤ 1024 bytes of chain plus header), so
/// 4096 is an honest bound, comfortably above the 42-byte
/// MinDataTransferSize.
pub const REQUESTER_DATA_TRANSFER_SIZE: u32 = 4096;
pub const REQUESTER_MAX_SPDM_MSG_SIZE: u32 = 4096;

// ── Errors ─────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HandshakeError {
    Short,
    Truncated,
    BadCode(u8),
    BadVersion(u8),
}

// ── GET_VERSION / VERSION (§10.2) ──────────────────────────────────

/// Build the GET_VERSION request. Per §10.2 GET_VERSION fixes the
/// SPDM version field at 0x10 regardless of what the responder will
/// later negotiate.
pub fn build_get_version() -> Vec<u8> {
    let mut out = Vec::with_capacity(4);
    SpdmHeader {
        version: SPDM_VERSION_10,
        code: REQ_GET_VERSION,
        param1: 0,
        param2: 0,
    }
    .encode(&mut out);
    out
}

/// Build a VERSION response carrying the supplied version list. The
/// responder advertises which SPDM versions it supports; each entry
/// is a 16-bit value in the layout defined by Table 10.
pub fn build_version_response(versions: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + versions.len() * 2);
    SpdmHeader {
        version: SPDM_VERSION_10,
        code: RSP_VERSION,
        param1: 0,
        param2: 0,
    }
    .encode(&mut out);
    out.push(0); // reserved
    out.push(versions.len() as u8);
    for v in versions {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

/// Encode a VersionNumberEntry (Table 10): MajorVersion in bits
/// [15:12], MinorVersion in [11:8], UpdateVersionNumber in [7:4],
/// Alpha in [3:0]. SPDM 1.2 is therefore `0x1200`, whose
/// little-endian wire bytes are `00 12` — not `0x0012`.
pub fn version_entry(major: u8, minor: u8) -> u16 {
    ((major as u16) << 12) | ((minor as u16) << 8)
}

/// Header SPDMVersion byte for a VersionNumberEntry, if it names
/// a released version (Alpha = 0). The header byte packs
/// major/minor as nibbles (`0x12` for SPDM 1.2, §8.3.1); the
/// update nibble is informational and ignored for interop.
pub fn entry_header_version(entry: u16) -> Option<u8> {
    if entry & 0x000F != 0 {
        return None; // Alpha: pre-release, may not interoperate
    }
    let major = (entry >> 12) as u8;
    let minor = ((entry >> 8) & 0xF) as u8;
    Some((major << 4) | minor)
}

/// Decode a VERSION response → list of 16-bit version entries.
/// The buffer must hold exactly the declared entries; trailing
/// bytes are a framing error, not padding to ignore.
pub fn parse_version_response(buf: &[u8]) -> Result<Vec<u16>, HandshakeError> {
    if buf.len() < 6 {
        return Err(HandshakeError::Short);
    }
    if buf[1] != RSP_VERSION {
        return Err(HandshakeError::BadCode(buf[1]));
    }
    let count = buf[5] as usize;
    let need = 6 + count * 2;
    if buf.len() != need {
        return Err(HandshakeError::Truncated);
    }
    let mut versions = Vec::with_capacity(count);
    for chunk in buf[6..need].chunks_exact(2) {
        versions.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    Ok(versions)
}

// ── GET_CAPABILITIES / CAPABILITIES (§10.3) ────────────────────────

/// Build a GET_CAPABILITIES request. `ct_exponent` is the requester's
/// cryptographic-operation timeout exponent. `flags` carries the
/// requester capability bitmap (CERT_CAP, CHAL_CAP, MEAS_CAP_SIG,
/// CHUNK_CAP, etc. per Table 13).
pub fn build_get_capabilities(version: u8, ct_exponent: u8, flags: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    SpdmHeader {
        version,
        code: REQ_GET_CAPABILITIES,
        param1: 0,
        param2: 0,
    }
    .encode(&mut out);
    out.push(0); // reserved
    out.push(ct_exponent);
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&flags.to_le_bytes());
    if version >= SPDM_VERSION_12 {
        // SPDM 1.2 added DataTransferSize + MaxSPDMmsgSize (Table 11).
        out.extend_from_slice(&REQUESTER_DATA_TRANSFER_SIZE.to_le_bytes());
        out.extend_from_slice(&REQUESTER_MAX_SPDM_MSG_SIZE.to_le_bytes());
    }
    out
}

// ── NEGOTIATE_ALGORITHMS / ALGORITHMS (§10.4) ──────────────────────

/// Build a NEGOTIATE_ALGORITHMS request body (Table 15).
/// `measurement_specification` is a bit mask (bit 0 = DMTF),
/// `base_asym_algo` and `base_hash_algo` carry bitmaps the
/// requester supports. Param1 (AlgStruct count) is 0: this
/// requester offers no DHE/AEAD/ReqBaseAsymAlg/KeySchedule
/// structures, because it establishes no secure session and does
/// no mutual authentication. OtherParamsSupport is 0: no opaque
/// data format is offered, so OpaqueData fields must be absent.
/// ExtAsymCount/ExtHashCount are 0 (no extended algorithms).
pub fn build_negotiate_algorithms(
    version: u8,
    measurement_specification: u8,
    base_asym_algo: u32,
    base_hash_algo: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    SpdmHeader {
        version,
        code: REQ_NEGOTIATE_ALGORITHMS,
        param1: 0, // Number of AlgStructs: none offered.
        param2: 0,
    }
    .encode(&mut out);
    // Length placeholder (filled at end). Length is the *total* size
    // of the request including header.
    out.extend_from_slice(&0u16.to_le_bytes());
    out.push(measurement_specification);
    out.push(0); // reserved
    out.extend_from_slice(&base_asym_algo.to_le_bytes());
    out.extend_from_slice(&base_hash_algo.to_le_bytes());
    out.extend_from_slice(&[0u8; 12]); // reserved
    out.push(0); // ExtAsymCount
    out.push(0); // ExtHashCount
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved

    // Patch length field at offset 4..6.
    let len = out.len() as u16;
    out[4..6].copy_from_slice(&len.to_le_bytes());
    out
}

// ── GET_DIGESTS / DIGESTS (§10.7) ──────────────────────────────────

/// Build a GET_DIGESTS request. SPDM 1.0 has no operands beyond the
/// header.
pub fn build_get_digests(version: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(4);
    SpdmHeader {
        version,
        code: REQ_GET_DIGESTS,
        param1: 0,
        param2: 0,
    }
    .encode(&mut out);
    out
}

// ── GET_CERTIFICATE / CERTIFICATE (§10.8) ──────────────────────────

/// Build a GET_CERTIFICATE request. `slot_id` selects the certificate
/// chain (0..7), `offset` is the byte offset within the chain, and
/// `length` is the number of bytes to return (capped at 0xFFFF).
pub fn build_get_certificate(version: u8, slot_id: u8, offset: u16, length: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    SpdmHeader {
        version,
        code: REQ_GET_CERTIFICATE,
        param1: slot_id & 0x0F,
        param2: 0,
    }
    .encode(&mut out);
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&length.to_le_bytes());
    out
}

/// Decode a CERTIFICATE response →
/// (`slot_id`, `portion_length`, `remainder_length`, `portion_bytes`).
pub fn parse_certificate_response(buf: &[u8]) -> Result<(u8, u16, u16, Vec<u8>), HandshakeError> {
    if buf.len() < 8 {
        return Err(HandshakeError::Short);
    }
    if buf[1] != RSP_CERTIFICATE {
        return Err(HandshakeError::BadCode(buf[1]));
    }
    let slot_id = buf[2] & 0x0F;
    let portion_length = u16::from_le_bytes([buf[4], buf[5]]);
    let remainder_length = u16::from_le_bytes([buf[6], buf[7]]);
    let need = 8 + portion_length as usize;
    if buf.len() != need {
        return Err(HandshakeError::Truncated);
    }
    let portion = buf[8..need].to_vec();
    Ok((slot_id, portion_length, remainder_length, portion))
}

// ── CHALLENGE / CHALLENGE_AUTH (§10.9) ─────────────────────────────

/// Build a CHALLENGE request. `slot_id` selects the cert-chain
/// the requester wants the responder to authenticate with;
/// `measurement_summary_hash_type` per §10.9 (0 = none,
/// 1 = TCB, 0xFF = all).
pub fn build_challenge(
    version: u8,
    slot_id: u8,
    measurement_summary_hash_type: u8,
    nonce: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    SpdmHeader {
        version,
        code: REQ_CHALLENGE,
        param1: slot_id & 0x0F,
        param2: measurement_summary_hash_type,
    }
    .encode(&mut out);
    out.extend_from_slice(nonce);
    out
}

// ── Response parsers ───────────────────────────────────────────────

fn le_u16(buf: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([buf[at], buf[at + 1]])
}

fn le_u32(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

/// Decode a CAPABILITIES response (Table 12) → responder flags.
/// SPDM 1.2+ responses are 20 bytes (size fields at offsets
/// 12/16); a shorter response at a negotiated 1.2+ version is
/// truncated, not a 1.1-style reply to accept silently.
pub fn parse_capabilities_response(buf: &[u8]) -> Result<u32, HandshakeError> {
    if buf.len() < 4 {
        return Err(HandshakeError::Short);
    }
    if buf[1] != RSP_CAPABILITIES {
        return Err(HandshakeError::BadCode(buf[1]));
    }
    if buf.len() < 20 {
        return Err(HandshakeError::Truncated);
    }
    Ok(le_u32(buf, 8))
}

/// Selected algorithms from an ALGORITHMS response (Table 21).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AlgorithmsSelection {
    pub measurement_specification_sel: u8,
    pub other_params_selection: u8,
    pub measurement_hash_algo: u32,
    pub base_asym_sel: u32,
    pub base_hash_sel: u32,
    pub ext_asym_sel_count: u8,
    pub ext_hash_sel_count: u8,
    pub alg_struct_count: u8,
}

/// Decode an ALGORITHMS response. The fixed core is 36 bytes;
/// the Length field (offset 4) must cover at least the core and
/// must not exceed the buffer. Extended-algorithm selections and
/// AlgStructs are reported, not skipped: the session rejects
/// them because it offered neither.
pub fn parse_algorithms_response(buf: &[u8]) -> Result<AlgorithmsSelection, HandshakeError> {
    if buf.len() < 4 {
        return Err(HandshakeError::Short);
    }
    if buf[1] != RSP_ALGORITHMS {
        return Err(HandshakeError::BadCode(buf[1]));
    }
    if buf.len() < 36 {
        return Err(HandshakeError::Truncated);
    }
    let length = le_u16(buf, 4) as usize;
    if length < 36 || length > buf.len() {
        return Err(HandshakeError::Truncated);
    }
    Ok(AlgorithmsSelection {
        measurement_specification_sel: buf[6],
        other_params_selection: buf[7],
        measurement_hash_algo: le_u32(buf, 8),
        base_asym_sel: le_u32(buf, 12),
        base_hash_sel: le_u32(buf, 16),
        ext_asym_sel_count: buf[32],
        ext_hash_sel_count: buf[33],
        alg_struct_count: buf[2],
    })
}

/// Decoded DIGESTS response: `(slot_mask, digests)`, where each
/// digest is a `(slot_id, digest)` pair in increasing slot order.
pub type DigestsResponse = (u8, Vec<(u8, Vec<u8>)>);

/// Decode a DIGESTS response (Table 30) → `(slot_mask, digests)`.
/// Param2 is the slot mask; one `hash_len`-byte digest follows
/// per set bit, in increasing slot order. The buffer must hold
/// exactly the declared digests.
pub fn parse_digests_response(
    buf: &[u8],
    hash_len: usize,
) -> Result<DigestsResponse, HandshakeError> {
    if buf.len() < 4 {
        return Err(HandshakeError::Short);
    }
    if buf[1] != RSP_DIGESTS {
        return Err(HandshakeError::BadCode(buf[1]));
    }
    let slot_mask = buf[3];
    let count = slot_mask.count_ones() as usize;
    if buf.len() != 4 + count * hash_len {
        return Err(HandshakeError::Truncated);
    }
    let mut digests = Vec::with_capacity(count);
    let mut at = 4;
    for slot in 0..8u8 {
        if slot_mask & (1 << slot) != 0 {
            digests.push((slot, buf[at..at + hash_len].to_vec()));
            at += hash_len;
        }
    }
    Ok((slot_mask, digests))
}

/// Split a certificate-chain blob (Table 28:
/// `Length || Reserved || RootHash || Certificates`) into the
/// root hash and the individual DER certificates. `hash_len` is
/// the negotiated hash output size (32 for SHA-256). The Length
/// field must equal the blob size, and the DER SEQUENCE length
/// walk must exactly consume the certificate area with at least
/// one certificate — a walk that stops early or overruns means
/// the blob is not the chain it claims to be.
pub fn split_certificate_chain(
    blob: &[u8],
    hash_len: usize,
) -> Result<(Vec<u8>, Vec<Vec<u8>>), HandshakeError> {
    if blob.len() < 4 + hash_len {
        return Err(HandshakeError::Truncated);
    }
    if le_u16(blob, 0) as usize != blob.len() {
        return Err(HandshakeError::Truncated);
    }
    let root_hash = blob[4..4 + hash_len].to_vec();
    let mut certs = Vec::new();
    let mut at = 4 + hash_len;
    while at < blob.len() {
        let der_len = der_sequence_len(&blob[at..]).ok_or(HandshakeError::Truncated)?;
        if der_len == 0 || at + der_len > blob.len() {
            return Err(HandshakeError::Truncated);
        }
        certs.push(blob[at..at + der_len].to_vec());
        at += der_len;
    }
    if certs.is_empty() {
        return Err(HandshakeError::Truncated);
    }
    Ok((root_hash, certs))
}

/// Total length of one DER SEQUENCE (tag `0x30`) at the start of
/// `buf`, header included. Definite lengths only: short form, or
/// long form with 1–4 length bytes. Indefinite form (`0x80`) is
/// not DER and is rejected, as is a non-SEQUENCE tag — every
/// X.509 certificate is a SEQUENCE.
fn der_sequence_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 2 || buf[0] != 0x30 {
        return None;
    }
    let first = buf[1];
    if first < 0x80 {
        return Some(2 + first as usize);
    }
    let n = (first & 0x7F) as usize;
    if n == 0 || n > 4 || buf.len() < 2 + n {
        return None;
    }
    let mut len: usize = 0;
    for &b in &buf[2..2 + n] {
        len = (len << 8) | b as usize;
    }
    Some(2 + n + len)
}
