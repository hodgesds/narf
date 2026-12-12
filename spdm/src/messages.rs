// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Linux kernel credits: see LICENSES.md.

//! SPDM message definitions.
//!
//! Based on DSP0274: Security Protocol and Data Model (SPDM)
//! Specification. Clean-room implementation following the wire
//! format. <https://www.dmtf.org/dsp/DSP0274>
//!
//! Request/response codes are DSP0274 Table 4 / Table 5 (1.2.0
//! numbering). Note GET_MEASUREMENTS is `0xE0` and MEASUREMENTS
//! is `0x60`; an earlier revision of this module carried
//! `0xE5`/`0x65`, which no responder implements.

use alloc::vec::Vec;

use crate::handshake::{
    build_get_capabilities, CAP_CERT, CAP_CHAL, REQ_CHALLENGE, REQ_GET_CAPABILITIES,
    REQ_GET_CERTIFICATE, REQ_GET_DIGESTS, REQ_GET_MEASUREMENTS, REQ_GET_VERSION,
    REQ_NEGOTIATE_ALGORITHMS, RSP_ALGORITHMS, RSP_CAPABILITIES, RSP_CERTIFICATE,
    RSP_CHALLENGE_AUTH, RSP_DIGESTS, RSP_ERROR, RSP_MEASUREMENTS, RSP_VERSION, SPDM_VERSION_10,
};

pub const SPDM_VERSION_12: u8 = 0x12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestCode {
    GetDigests = REQ_GET_DIGESTS as isize,
    GetCertificate = REQ_GET_CERTIFICATE as isize,
    Challenge = REQ_CHALLENGE as isize,
    GetVersion = REQ_GET_VERSION as isize,
    GetMeasurements = REQ_GET_MEASUREMENTS as isize,
    GetCapabilities = REQ_GET_CAPABILITIES as isize,
    NegotiateAlgs = REQ_NEGOTIATE_ALGORITHMS as isize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseCode {
    Digests = RSP_DIGESTS as isize,
    Certificate = RSP_CERTIFICATE as isize,
    ChallengeAuth = RSP_CHALLENGE_AUTH as isize,
    Version = RSP_VERSION as isize,
    Measurements = RSP_MEASUREMENTS as isize,
    Capabilities = RSP_CAPABILITIES as isize,
    Algorithms = RSP_ALGORITHMS as isize,
    Error = RSP_ERROR as isize,
}

/// ERROR response codes (DSP0274 §10.12, Table 48). Only the
/// codes this requester distinguishes are named; unknown codes
/// travel as raw bytes in `SpdmError::ResponderError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    InvalidRequest = 0x01,
    Busy = 0x03,
    UnexpectedRequest = 0x04,
    Unspecified = 0x05,
    DecryptError = 0x06,
    UnsupportedRequest = 0x07,
    RequestInFlight = 0x08,
    VersionMismatch = 0x41,
    ResponseNotReady = 0x42,
    RequestResynch = 0x43,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpdmHeader {
    pub version: u8,
    pub code: u8,
    pub param1: u8,
    pub param2: u8,
}

impl SpdmHeader {
    pub fn encode(&self, buf: &mut Vec<u8>) {
        buf.push(self.version);
        buf.push(self.code);
        buf.push(self.param1);
        buf.push(self.param2);
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 4 {
            return None;
        }
        Some(Self {
            version: buf[0],
            code: buf[1],
            param1: buf[2],
            param2: buf[3],
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetVersionRequest;

impl GetVersionRequest {
    pub fn encode() -> Vec<u8> {
        let mut buf = Vec::with_capacity(4);
        SpdmHeader {
            version: SPDM_VERSION_10, // GET_VERSION pins 0x10 (Table 8)
            code: RequestCode::GetVersion as u8,
            param1: 0,
            param2: 0,
        }
        .encode(&mut buf);
        buf
    }
}

/// Requester flags we honestly advertise (DSP0274 Table 13):
/// CERT_CAP (bit 1, we consume DIGESTS/CERTIFICATE) and CHAL_CAP
/// (bit 2, we will consume CHALLENGE_AUTH in P3). Table 13 has no
/// MEAS_CAP — that field exists only in the responder table
/// (Table 14, bits [4:3]); bits [5:3] of the requester flags are
/// reserved and stay zero.
pub const REQUESTER_FLAGS: u32 = CAP_CERT | CAP_CHAL;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetCapabilitiesRequest {
    pub ct_exponent: u8,
    pub flags: u32,
}

impl GetCapabilitiesRequest {
    /// 20-byte SPDM 1.2+ form (Table 11): header, reserved,
    /// CTExponent, reserved, flags, DataTransferSize,
    /// MaxSPDMmsgSize. CTExponent is 0: this requester performs
    /// no cryptographic operation a responder must wait on in P1.
    pub fn encode(version: u8) -> Vec<u8> {
        build_get_capabilities(version, 0, REQUESTER_FLAGS)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetMeasurementsRequest {
    pub measurement_attributes: u8,
    pub measurement_operation: u8,
}

impl GetMeasurementsRequest {
    /// Unsigned form only (Param1 attributes = 0, zero nonce).
    /// This encoder exists so the wire layout stays pinned by
    /// tests; the session never sends it. Signed measurements
    /// with a fresh nonce are P4 — an unsigned response must
    /// never be treated as attestation.
    pub fn encode(version: u8, index: u8) -> Vec<u8> {
        let mut buf = Vec::with_capacity(36);
        SpdmHeader {
            version,
            code: RequestCode::GetMeasurements as u8,
            param1: 0, // MeasurementAttributes: no signature requested
            param2: index,
        }
        .encode(&mut buf);
        buf.extend_from_slice(&[0u8; 32]); // Nonce (unused unsigned)
        buf
    }
}
