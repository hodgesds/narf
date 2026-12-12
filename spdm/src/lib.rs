// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SPDM requester session (DSP0274), programme phase P1 (#1864).
//!
//! What exists: the VCA foundation — GET_VERSION with real
//! version negotiation (1.2/1.3, refuse below 1.2),
//! GET_CAPABILITIES with honest requester flags and required
//! responder capabilities, NEGOTIATE_ALGORITHMS offering only
//! algorithms the in-tree crypto can verify, transcript
//! recording, GET_DIGESTS, and GET_CERTIFICATE portion assembly
//! with the chain-blob hash bindings checked. The retrieved
//! chain is returned as [`UnverifiedCertChain`]: no signature
//! has been checked yet.
//!
//! What does not exist yet: chain signature verification and
//! trust-anchor pinning (P2), CHALLENGE/CHALLENGE_AUTH (P3),
//! signed MEASUREMENTS (P4), P-384/SHA-384 (P5), and any
//! DOE/MCTP transport (P6). Nothing here produces
//! [`VerifiedMeasurements`], so no SPDM byte can reach a PCR.
//!
//! Clean-room from the public DSP0274 specification; no GPL
//! Linux source consulted.

#![no_std]

extern crate alloc;

pub mod handshake;
pub mod messages;
pub mod types;

use alloc::boxed::Box;
use alloc::vec::Vec;
use async_trait::async_trait;
use handshake::{
    build_get_capabilities, build_get_certificate, build_get_digests, build_negotiate_algorithms,
    entry_header_version, parse_algorithms_response, parse_capabilities_response,
    parse_certificate_response, parse_digests_response, parse_version_response,
    split_certificate_chain, HandshakeError, CAP_CERT, CAP_CHAL, CAP_MEAS_MASK, CAP_MEAS_SIG,
    HASH_SHA_256, MEAS_HASH_SHA_256, MEAS_SPEC_DMTF, OFFERED_ASYM, OFFERED_HASH, RSP_ALGORITHMS,
    RSP_CAPABILITIES, RSP_CERTIFICATE, RSP_DIGESTS, RSP_ERROR, RSP_VERSION, SPDM_VERSION_12,
    SPDM_VERSION_13,
};
use messages::{GetVersionRequest, SpdmHeader, REQUESTER_FLAGS};
use narf_capabilities::{CapKind, CapType};
use narf_crypto::sha256::Sha256;

pub use types::{
    Measurement, SlotDigests, SpdmCaps, SpdmError, UnverifiedCertChain, VerifiedMeasurements,
};

/// Capability type for SPDM attestation.
#[derive(Copy, Clone, Debug)]
pub struct SpdmCapType;

impl CapType for SpdmCapType {
    const KIND: CapKind = CapKind::Spdm;
}

/// Trait for devices that support SPDM attestation. The
/// transport (PCIe DOE, MCTP, …) is P6; no implementor exists
/// in-tree yet, so the registry is empty on every boot today.
#[async_trait]
pub trait AttestationDevice: Send + Sync {
    /// Performs a raw SPDM send/receive of one whole message.
    async fn send_receive(&self, request: &[u8]) -> Result<Vec<u8>, SpdmError>;
}

/// Bound on the recorded message transcript. VCA plus digests
/// plus a full certificate chain (Length is a u16, so ≤ 64 KiB)
/// fits comfortably; anything beyond is a responder trying to
/// make the requester buffer without limit.
pub const MAX_TRANSCRIPT_BYTES: usize = 256 * 1024;

/// Certificate-chain bytes requested per GET_CERTIFICATE portion.
const CERT_PORTION_REQUEST: u16 = 1024;

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

fn map_handshake_err(e: HandshakeError) -> SpdmError {
    match e {
        HandshakeError::Short | HandshakeError::Truncated => SpdmError::Truncated,
        HandshakeError::BadCode(code) => SpdmError::UnexpectedResponse(code),
        HandshakeError::BadVersion(_) => SpdmError::Protocol,
    }
}

/// A session manager for driving the SPDM protocol.
///
/// State advances in one direction: constructed → VCA established
/// ([`SpdmSession::establish`]) → digests/chain retrieval. Every
/// request and response byte string is appended to the
/// transcript in wire order, starting with GET_VERSION, so P3/P4
/// can hash M1/L1 exactly as DSP0274 defines them.
pub struct SpdmSession<'a> {
    device: &'a dyn AttestationDevice,
    /// Negotiated header version byte; 0 until GET_VERSION lands.
    version: u8,
    caps: Option<SpdmCaps>,
    digests: Option<SlotDigests>,
    transcript: Vec<u8>,
}

impl<'a> core::fmt::Debug for SpdmSession<'a> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SpdmSession")
            .field("version", &self.version)
            .field("caps", &self.caps)
            .field("transcript_len", &self.transcript.len())
            .finish_non_exhaustive()
    }
}

impl<'a> SpdmSession<'a> {
    pub fn new(device: &'a dyn AttestationDevice) -> Self {
        Self {
            device,
            version: 0,
            caps: None,
            digests: None,
            transcript: Vec::new(),
        }
    }

    /// Negotiated header version byte (`0x12`/`0x13`), or 0
    /// before GET_VERSION completes.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Negotiated parameters, once VCA has completed.
    pub fn caps(&self) -> Option<SpdmCaps> {
        self.caps
    }

    /// Every request/response byte string exchanged so far, in
    /// wire order. This is the raw material for the M1/L1
    /// transcript hashes (P3/P4); it is not itself a proof of
    /// anything until a signature over its hash verifies.
    pub fn transcript(&self) -> &[u8] {
        &self.transcript
    }

    fn record(&mut self, bytes: &[u8]) -> Result<(), SpdmError> {
        if self.transcript.len() + bytes.len() > MAX_TRANSCRIPT_BYTES {
            return Err(SpdmError::TranscriptOverflow);
        }
        self.transcript.extend_from_slice(bytes);
        Ok(())
    }

    /// Send one request, record both directions, and validate the
    /// response header: ERROR responses surface as
    /// [`SpdmError::ResponderError`] with the responder's code,
    /// any other unexpected code as
    /// [`SpdmError::UnexpectedResponse`].
    async fn exchange(&mut self, request: &[u8], expected_code: u8) -> Result<Vec<u8>, SpdmError> {
        self.record(request)?;
        let resp = self.device.send_receive(request).await?;
        self.record(&resp)?;
        let hdr = SpdmHeader::decode(&resp).ok_or(SpdmError::Truncated)?;
        if hdr.code == RSP_ERROR {
            return Err(SpdmError::ResponderError {
                code: hdr.param1,
                data: hdr.param2,
            });
        }
        if hdr.code != expected_code {
            return Err(SpdmError::UnexpectedResponse(hdr.code));
        }
        Ok(resp)
    }

    /// Run VCA: GET_VERSION, GET_CAPABILITIES,
    /// NEGOTIATE_ALGORITHMS (DSP0274 §10.2–§10.4).
    ///
    /// Fails closed at each step: no common version ≥ 1.2, a
    /// responder without CERT_CAP + CHAL_CAP + MEAS_CAP=10b, or
    /// an algorithm selection outside the offered set all abort
    /// the session with a named error.
    pub async fn establish(&mut self) -> Result<SpdmCaps, SpdmError> {
        // 1. GET_VERSION (pinned to 0x10, Table 8). Parse the
        //    entry list (Table 10 nibble packing) and take the
        //    highest released version we support.
        let req = GetVersionRequest::encode();
        let resp = self.exchange(&req, RSP_VERSION).await?;
        let entries = parse_version_response(&resp).map_err(map_handshake_err)?;
        let mut best: Option<u8> = None;
        for entry in &entries {
            if let Some(v) = entry_header_version(*entry) {
                if (SPDM_VERSION_12..=SPDM_VERSION_13).contains(&v) {
                    best = Some(best.map_or(v, |b: u8| b.max(v)));
                }
            }
        }
        let version = best.ok_or(SpdmError::NoCommonVersion(entries.iter().copied().max()))?;
        self.version = version;

        // 2. GET_CAPABILITIES (Table 11, 20-byte 1.2+ form) with
        //    honest requester flags (Table 13: CERT_CAP|CHAL_CAP;
        //    there is no requester MEAS_CAP). Require the
        //    responder bits attestation needs (Table 14).
        let req = build_get_capabilities(version, 0, REQUESTER_FLAGS);
        let resp = self.exchange(&req, RSP_CAPABILITIES).await?;
        let flags = parse_capabilities_response(&resp).map_err(map_handshake_err)?;
        let mut missing = 0u32;
        if flags & CAP_CERT == 0 {
            missing |= CAP_CERT;
        }
        if flags & CAP_CHAL == 0 {
            missing |= CAP_CHAL;
        }
        if flags & CAP_MEAS_MASK != CAP_MEAS_SIG {
            missing |= CAP_MEAS_MASK;
        }
        if missing != 0 {
            return Err(SpdmError::MissingCapability(missing));
        }

        // 3. NEGOTIATE_ALGORITHMS (Table 15), offering only what
        //    we can verify today. Parse ALGORITHMS (Table 21) and
        //    require single-bit selections inside the offered set.
        let req = build_negotiate_algorithms(version, MEAS_SPEC_DMTF, OFFERED_ASYM, OFFERED_HASH);
        let resp = self.exchange(&req, RSP_ALGORITHMS).await?;
        let sel = parse_algorithms_response(&resp).map_err(map_handshake_err)?;
        let asym_ok = sel.base_asym_sel != 0
            && sel.base_asym_sel.count_ones() == 1
            && sel.base_asym_sel & !OFFERED_ASYM == 0;
        let hash_ok = sel.base_hash_sel == HASH_SHA_256;
        let meas_ok = sel.measurement_specification_sel == MEAS_SPEC_DMTF
            && sel.measurement_hash_algo == MEAS_HASH_SHA_256;
        let ext_ok = sel.ext_asym_sel_count == 0
            && sel.ext_hash_sel_count == 0
            && sel.alg_struct_count == 0
            && sel.other_params_selection == 0;
        if !asym_ok || !hash_ok || !meas_ok || !ext_ok {
            return Err(SpdmError::UnsupportedAlgorithmSelection {
                asym: sel.base_asym_sel,
                hash: sel.base_hash_sel,
            });
        }

        let caps = SpdmCaps {
            version,
            capabilities: flags,
            base_asym_algo: sel.base_asym_sel,
            base_hash_algo: sel.base_hash_sel,
            measurement_hash_algo: sel.measurement_hash_algo,
        };
        self.caps = Some(caps);
        Ok(caps)
    }

    /// GET_DIGESTS (§10.7): slot mask plus one SHA-256 chain
    /// digest per populated slot. Requires an established
    /// session (the digest hash is the negotiated BaseHashAlgo,
    /// which P1 pins to SHA-256).
    pub async fn get_digests(&mut self) -> Result<SlotDigests, SpdmError> {
        if self.caps.is_none() {
            return Err(SpdmError::NotEstablished);
        }
        let req = build_get_digests(self.version);
        let resp = self.exchange(&req, RSP_DIGESTS).await?;
        let (slot_mask, raw) = parse_digests_response(&resp, 32).map_err(map_handshake_err)?;
        let mut digests = Vec::with_capacity(raw.len());
        for (slot, digest) in raw {
            let mut d = [0u8; 32];
            d.copy_from_slice(&digest);
            digests.push((slot, d));
        }
        let out = SlotDigests { slot_mask, digests };
        self.digests = Some(out.clone());
        Ok(out)
    }

    /// Retrieve and split the certificate chain in `slot`
    /// (§10.8 portion loop, Table 28 blob format).
    ///
    /// Checks both P1 hash bindings before returning:
    /// `SHA-256(blob)` against the DIGESTS digest for the slot
    /// (fetching digests first if needed), and
    /// `SHA-256(first DER)` against the blob RootHash. The
    /// second check makes P1 accept only chains that include
    /// the root certificate as the first entry — fail closed
    /// until P2 chain verification can distinguish a rootless
    /// chain from a substituted one.
    ///
    /// The result is [`UnverifiedCertChain`]: signatures and
    /// trust anchors are P2, key possession is P3.
    pub async fn get_certificate_chain(
        &mut self,
        slot: u8,
    ) -> Result<UnverifiedCertChain, SpdmError> {
        if self.caps.is_none() {
            return Err(SpdmError::NotEstablished);
        }
        if slot > 7 {
            return Err(SpdmError::SlotNotPopulated(slot));
        }
        if self.digests.is_none() {
            self.get_digests().await?;
        }
        let digests = self.digests.clone().expect("digests just fetched");
        let chain_digest = digests
            .digest_for(slot)
            .ok_or(SpdmError::SlotNotPopulated(slot))?;

        // Portion loop: Offset advances by PortionLength;
        // RemainderLength must agree with the total the first
        // response declared, every step.
        let mut blob: Vec<u8> = Vec::new();
        let mut expected_total: Option<usize> = None;
        loop {
            let offset = blob.len();
            let want = match expected_total {
                Some(total) => (total - offset).min(CERT_PORTION_REQUEST as usize),
                None => CERT_PORTION_REQUEST as usize,
            };
            let req = build_get_certificate(self.version, slot, offset as u16, want as u16);
            let resp = self.exchange(&req, RSP_CERTIFICATE).await?;
            let (resp_slot, portion_len, remainder, portion) =
                parse_certificate_response(&resp).map_err(map_handshake_err)?;
            if resp_slot != slot {
                return Err(SpdmError::Protocol);
            }
            let portion_len = portion_len as usize;
            if portion_len > want || portion.len() != portion_len {
                return Err(SpdmError::Truncated);
            }
            let total = offset + portion_len + remainder as usize;
            match expected_total {
                None => expected_total = Some(total),
                Some(t) if t != total => return Err(SpdmError::Truncated),
                _ => {}
            }
            if portion_len == 0 && remainder > 0 {
                // No progress: the responder would loop us forever.
                return Err(SpdmError::Truncated);
            }
            blob.extend_from_slice(&portion);
            if remainder == 0 {
                break;
            }
        }

        if sha256(&blob) != chain_digest {
            return Err(SpdmError::DigestMismatch);
        }
        let (root_hash_raw, certs) =
            split_certificate_chain(&blob, 32).map_err(|_| SpdmError::InvalidCertificateChain)?;
        let mut root_hash = [0u8; 32];
        root_hash.copy_from_slice(&root_hash_raw);
        if sha256(&certs[0]) != root_hash {
            return Err(SpdmError::RootHashMismatch);
        }
        Ok(UnverifiedCertChain {
            slot,
            root_hash,
            chain_digest,
            certs,
        })
    }
}

pub mod registry {
    use super::*;
    use alloc::sync::Arc;
    use narf_lib::sync::IrqSafeSpinLock;

    static REGISTRY: IrqSafeSpinLock<Vec<Arc<dyn AttestationDevice>>> =
        IrqSafeSpinLock::new(Vec::new());

    pub fn register(device: Arc<dyn AttestationDevice>) {
        REGISTRY.lock().push(device);
    }

    pub fn list() -> Vec<Arc<dyn AttestationDevice>> {
        REGISTRY.lock().clone()
    }
}

/// Force-link hook.
pub fn register_initcalls() {}

// ── Smoke Tests ───────────────────────────────────────────────────
//
// The responder fixture below is built from DSP0274 wire layouts
// directly (raw opcodes, offsets, and bit positions written out
// in the fixture), not by calling the session's builders or
// parsers — a fixture derived from the code under test would
// agree with its bugs, which is how 0xE5/0x65 and the 0x0012
// version entry survived. SHA-256 itself comes from narf-crypto
// (a FIPS 180-4 primitive with its own known-vector smokes).

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    /// Two DER SEQUENCEs (root with long-form length, leaf with
    /// short-form) so the chain walk is exercised on a
    /// multi-certificate blob, not a single entry that any tail
    /// slice would accidentally satisfy.
    fn fixture_certs() -> (Vec<u8>, Vec<u8>) {
        let mut root = alloc::vec![0x30, 0x81, 40];
        root.extend_from_slice(&[0xA0u8; 40]);
        let mut leaf = alloc::vec![0x30, 24];
        leaf.extend_from_slice(&[0xB0u8; 24]);
        (root, leaf)
    }

    /// Table 28 blob: Length || Reserved || RootHash || certs.
    fn fixture_blob(corrupt_root_hash: bool) -> Vec<u8> {
        let (root, leaf) = fixture_certs();
        let mut root_hash = sha256(&root);
        if corrupt_root_hash {
            root_hash[0] ^= 0xFF;
        }
        let total = 4 + 32 + root.len() + leaf.len();
        let mut blob = Vec::with_capacity(total);
        blob.extend_from_slice(&(total as u16).to_le_bytes());
        blob.extend_from_slice(&[0, 0]);
        blob.extend_from_slice(&root_hash);
        blob.extend_from_slice(&root);
        blob.extend_from_slice(&leaf);
        blob
    }

    struct SpecResponder {
        versions: Vec<u16>,
        caps_flags: u32,
        asym_sel: u32,
        hash_sel: u32,
        meas_hash: u32,
        error_on: Option<u8>,
        truncate_cert: bool,
        corrupt_digest: bool,
        corrupt_root_hash: bool,
        requests: Arc<IrqSafeSpinLock<Vec<Vec<u8>>>>,
    }

    impl SpecResponder {
        fn new() -> Self {
            Self {
                // Table 10 entries: 1.0, 1.1, 1.2, 1.3.
                versions: alloc::vec![0x1000, 0x1100, 0x1200, 0x1300],
                // Table 14: CERT_CAP bit1, CHAL_CAP bit2,
                // MEAS_CAP bits[4:3] = 10b (signing).
                caps_flags: (1 << 1) | (1 << 2) | (0b10 << 3),
                asym_sel: 1 << 4,  // ECDSA P-256 (Table 15)
                hash_sel: 1 << 0,  // SHA-256 (Table 15)
                meas_hash: 1 << 1, // SHA-256 (Table 21 encoding)
                error_on: None,
                truncate_cert: false,
                corrupt_digest: false,
                corrupt_root_hash: false,
                requests: Arc::new(IrqSafeSpinLock::new(Vec::new())),
            }
        }
    }

    #[async_trait]
    impl AttestationDevice for SpecResponder {
        async fn send_receive(&self, request: &[u8]) -> Result<Vec<u8>, SpdmError> {
            self.requests.lock().push(request.to_vec());
            if request.len() < 4 {
                return Err(SpdmError::Protocol);
            }
            let (version, code) = (request[0], request[1]);
            if self.error_on == Some(code) {
                // ERROR (Table 47): Param1 = UnexpectedRequest.
                return Ok(alloc::vec![version, 0x7F, 0x04, 0x00]);
            }
            let mut resp = Vec::new();
            match code {
                0x84 => {
                    // VERSION (Table 9), header pinned to 0x10.
                    resp.extend_from_slice(&[0x10, 0x04, 0, 0, 0]);
                    resp.push(self.versions.len() as u8);
                    for v in &self.versions {
                        resp.extend_from_slice(&v.to_le_bytes());
                    }
                }
                0xE1 => {
                    // CAPABILITIES (Table 12), 20 bytes at 1.2+.
                    resp.extend_from_slice(&[version, 0x61, 0, 0, 0, 0]);
                    resp.extend_from_slice(&0u16.to_le_bytes());
                    resp.extend_from_slice(&self.caps_flags.to_le_bytes());
                    resp.extend_from_slice(&4096u32.to_le_bytes());
                    resp.extend_from_slice(&4096u32.to_le_bytes());
                }
                0xE3 => {
                    // ALGORITHMS (Table 21), 36-byte fixed core.
                    resp.extend_from_slice(&[version, 0x63, 0, 0]);
                    resp.extend_from_slice(&36u16.to_le_bytes());
                    resp.push(1); // MeasurementSpecificationSel: DMTF
                    resp.push(0); // OtherParamsSelection
                    resp.extend_from_slice(&self.meas_hash.to_le_bytes());
                    resp.extend_from_slice(&self.asym_sel.to_le_bytes());
                    resp.extend_from_slice(&self.hash_sel.to_le_bytes());
                    resp.extend_from_slice(&[0u8; 12]); // reserved
                    resp.push(0); // ExtAsymSelCount
                    resp.push(0); // ExtHashSelCount
                    resp.extend_from_slice(&[0, 0]); // reserved
                }
                0x81 => {
                    // DIGESTS (Table 30): slots 0 and 2 populated,
                    // digests in increasing slot order.
                    let blob = fixture_blob(self.corrupt_root_hash);
                    let mut d0 = sha256(&blob);
                    if self.corrupt_digest {
                        d0[0] ^= 0xFF;
                    }
                    resp.extend_from_slice(&[version, 0x01, 0, 0b101]);
                    resp.extend_from_slice(&d0);
                    resp.extend_from_slice(&sha256(b"slot-2 chain"));
                }
                0x82 => {
                    // CERTIFICATE (Table 32): at most 16 chain
                    // bytes per portion, forcing the loop.
                    let slot = request[2] & 0x0F;
                    let offset = u16::from_le_bytes([request[4], request[5]]) as usize;
                    let length = u16::from_le_bytes([request[6], request[7]]) as usize;
                    let blob = fixture_blob(self.corrupt_root_hash);
                    if offset >= blob.len() {
                        return Ok(alloc::vec![version, 0x7F, 0x01, 0x00]);
                    }
                    let portion_len = length.min(16).min(blob.len() - offset);
                    let remainder = blob.len() - offset - portion_len;
                    resp.extend_from_slice(&[version, 0x02, slot, 0]);
                    let declared = if self.truncate_cert {
                        portion_len + 8
                    } else {
                        portion_len
                    };
                    resp.extend_from_slice(&(declared as u16).to_le_bytes());
                    resp.extend_from_slice(&(remainder as u16).to_le_bytes());
                    resp.extend_from_slice(&blob[offset..offset + portion_len]);
                }
                _ => return Err(SpdmError::Protocol),
            }
            Ok(resp)
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct FlowOut {
        caps: SpdmCaps,
        chain_certs: usize,
        transcript_len: usize,
    }

    #[derive(Copy, Clone, PartialEq, Eq)]
    enum Flow {
        EstablishOnly,
        Chain(u8),
    }

    fn run_flow(
        responder: SpecResponder,
        flow: Flow,
    ) -> (Result<FlowOut, SpdmError>, Vec<Vec<u8>>) {
        narf_scheduler::__reset_queues_for_test();
        let requests = responder.requests.clone();
        let slot: Arc<IrqSafeSpinLock<Option<Result<FlowOut, SpdmError>>>> =
            Arc::new(IrqSafeSpinLock::new(None));
        let out = slot.clone();
        narf_scheduler::spawn(async move {
            let mut session = SpdmSession::new(&responder);
            let result = async {
                let caps = session.establish().await?;
                let mut chain_certs = 0;
                if let Flow::Chain(slot_id) = flow {
                    chain_certs = session.get_certificate_chain(slot_id).await?.certs.len();
                }
                Ok(FlowOut {
                    caps,
                    chain_certs,
                    transcript_len: session.transcript().len(),
                })
            }
            .await;
            *out.lock() = Some(result);
        });
        narf_scheduler::run_until_empty();
        let result = slot.lock().take().expect("flow did not run");
        let recorded = requests.lock().clone();
        (result, recorded)
    }

    fn smoke_spdm_session_flow() -> TestResult {
        let (result, requests) = run_flow(SpecResponder::new(), Flow::Chain(0));
        let out = match result {
            Ok(out) => out,
            Err(_) => return TestResult::Fail("full P1 flow failed"),
        };
        // Highest common version wins: responder offered 1.2+1.3.
        if out.caps.version != 0x13 {
            return TestResult::Fail("did not negotiate SPDM 1.3");
        }
        if out.caps.base_asym_algo != 1 << 4 || out.caps.base_hash_algo != 1 {
            return TestResult::Fail("selected algorithms not recorded");
        }
        if out.chain_certs != 2 {
            return TestResult::Fail("chain did not split into root+leaf");
        }
        if out.transcript_len == 0 {
            return TestResult::Fail("transcript not recorded");
        }
        // Wire order: V, C, A, digests, then certificate portions.
        let codes: Vec<u8> = requests.iter().map(|r| r[1]).collect();
        if codes.len() < 6 || codes[..4] != [0x84, 0xE1, 0xE3, 0x81] {
            return TestResult::Fail("request sequence is not VCA+digests");
        }
        if codes[4..].iter().any(|&c| c != 0x82) {
            return TestResult::Fail("certificate portions missing");
        }
        // Pin the GET_CAPABILITIES request frame byte-for-byte
        // (Table 11): version, opcode, params, reserved,
        // CTExponent, reserved, flags CERT|CHAL, sizes.
        let caps_req = &requests[1];
        let mut want = alloc::vec![0x13, 0xE1, 0, 0, 0, 0, 0, 0];
        want.extend_from_slice(&((1u32 << 1) | (1u32 << 2)).to_le_bytes());
        want.extend_from_slice(&4096u32.to_le_bytes());
        want.extend_from_slice(&4096u32.to_le_bytes());
        if *caps_req != want {
            return TestResult::Fail("GET_CAPABILITIES frame drifted");
        }
        // Pin NEGOTIATE_ALGORITHMS offered masks (Table 15):
        // asym at offset 8, hash at offset 12, length 32.
        let alg_req = &requests[2];
        if alg_req.len() != 32
            || u16::from_le_bytes([alg_req[4], alg_req[5]]) != 32
            || alg_req[6] != 1
        {
            return TestResult::Fail("NEGOTIATE_ALGORITHMS header drifted");
        }
        let offered_asym = u32::from_le_bytes([alg_req[8], alg_req[9], alg_req[10], alg_req[11]]);
        let want_asym = (1 << 1) | (1 << 3) | (1 << 4) | (1 << 6) | (1 << 10);
        if offered_asym != want_asym {
            return TestResult::Fail("offered asym mask drifted");
        }
        let offered_hash = u32::from_le_bytes([alg_req[12], alg_req[13], alg_req[14], alg_req[15]]);
        if offered_hash != 1 {
            return TestResult::Fail("offered hash mask is not SHA-256 only");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm", smoke_spdm_session_flow);

    fn smoke_spdm_rejects_below_12() -> TestResult {
        let mut r = SpecResponder::new();
        r.versions = alloc::vec![0x1000, 0x1100];
        let (result, _) = run_flow(r, Flow::EstablishOnly);
        if result != Err(SpdmError::NoCommonVersion(Some(0x1100))) {
            return TestResult::Fail("sub-1.2 responder not refused by name");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm", smoke_spdm_rejects_below_12);

    fn smoke_spdm_rejects_missing_cert_cap() -> TestResult {
        let mut r = SpecResponder::new();
        r.caps_flags &= !(1 << 1);
        let (result, _) = run_flow(r, Flow::EstablishOnly);
        if result != Err(SpdmError::MissingCapability(1 << 1)) {
            return TestResult::Fail("missing CERT_CAP not refused by name");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm", smoke_spdm_rejects_missing_cert_cap);

    fn smoke_spdm_rejects_unsigned_measurements_cap() -> TestResult {
        let mut r = SpecResponder::new();
        // MEAS_CAP = 01b: measurements, but cannot sign.
        r.caps_flags = (r.caps_flags & !(0b11 << 3)) | (0b01 << 3);
        let (result, _) = run_flow(r, Flow::EstablishOnly);
        if result != Err(SpdmError::MissingCapability(0b11 << 3)) {
            return TestResult::Fail("MEAS_CAP=01b not refused by name");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm", smoke_spdm_rejects_unsigned_measurements_cap);

    fn smoke_spdm_rejects_unoffered_asym() -> TestResult {
        let mut r = SpecResponder::new();
        r.asym_sel = 1 << 7; // ECDSA P-384: not offered until P5
        let (result, _) = run_flow(r, Flow::EstablishOnly);
        match result {
            Err(SpdmError::UnsupportedAlgorithmSelection { asym, .. }) if asym == 1 << 7 => {}
            _ => return TestResult::Fail("unoffered asym selection accepted"),
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm", smoke_spdm_rejects_unoffered_asym);

    fn smoke_spdm_rejects_unoffered_hash() -> TestResult {
        let mut r = SpecResponder::new();
        r.hash_sel = 1 << 1; // SHA-384: not offered until P5
        let (result, _) = run_flow(r, Flow::EstablishOnly);
        match result {
            Err(SpdmError::UnsupportedAlgorithmSelection { hash, .. }) if hash == 1 << 1 => {}
            _ => return TestResult::Fail("unoffered hash selection accepted"),
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm", smoke_spdm_rejects_unoffered_hash);

    fn smoke_spdm_rejects_digest_mismatch() -> TestResult {
        let mut r = SpecResponder::new();
        r.corrupt_digest = true;
        let (result, _) = run_flow(r, Flow::Chain(0));
        if result != Err(SpdmError::DigestMismatch) {
            return TestResult::Fail("chain digest mismatch accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm", smoke_spdm_rejects_digest_mismatch);

    fn smoke_spdm_rejects_root_hash_mismatch() -> TestResult {
        let mut r = SpecResponder::new();
        r.corrupt_root_hash = true;
        let (result, _) = run_flow(r, Flow::Chain(0));
        if result != Err(SpdmError::RootHashMismatch) {
            return TestResult::Fail("root hash mismatch accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm", smoke_spdm_rejects_root_hash_mismatch);

    fn smoke_spdm_rejects_truncated_certificate() -> TestResult {
        let mut r = SpecResponder::new();
        r.truncate_cert = true;
        let (result, _) = run_flow(r, Flow::Chain(0));
        if result != Err(SpdmError::Truncated) {
            return TestResult::Fail("truncated certificate portion accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm", smoke_spdm_rejects_truncated_certificate);

    fn smoke_spdm_surfaces_responder_error() -> TestResult {
        let mut r = SpecResponder::new();
        r.error_on = Some(0xE3); // ERROR instead of ALGORITHMS
        let (result, _) = run_flow(r, Flow::EstablishOnly);
        if result
            != Err(SpdmError::ResponderError {
                code: 0x04,
                data: 0,
            })
        {
            return TestResult::Fail("responder ERROR not surfaced with code");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm", smoke_spdm_surfaces_responder_error);

    fn smoke_spdm_rejects_unpopulated_slot() -> TestResult {
        let (result, _) = run_flow(SpecResponder::new(), Flow::Chain(1));
        if result != Err(SpdmError::SlotNotPopulated(1)) {
            return TestResult::Fail("unpopulated slot not refused by name");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm", smoke_spdm_rejects_unpopulated_slot);

    // ── Handshake-codec smokes ────────────────────────────────────

    fn smoke_spdm_get_version_pins_to_v10() -> TestResult {
        use crate::handshake::{build_get_version, REQ_GET_VERSION, SPDM_VERSION_10};
        let bytes = build_get_version();
        if bytes.len() != 4 {
            return TestResult::Fail("GET_VERSION = 4-byte header");
        }
        if bytes[0] != SPDM_VERSION_10 {
            return TestResult::Fail("GET_VERSION must be sent at SPDM 1.0");
        }
        if bytes[1] != REQ_GET_VERSION {
            return TestResult::Fail("opcode mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm/handshake", smoke_spdm_get_version_pins_to_v10);

    fn smoke_spdm_version_response_round_trip() -> TestResult {
        use crate::handshake::{
            build_version_response, entry_header_version, parse_version_response, version_entry,
        };
        // Table 10 nibble packing: 1.2 = 0x1200, wire bytes 00 12.
        if version_entry(1, 2) != 0x1200 {
            return TestResult::Fail("VersionNumberEntry packing drifted");
        }
        let versions = [0x1000u16, 0x1100, 0x1200, 0x1300];
        let bytes = build_version_response(&versions);
        if bytes[6..8] != [0x00, 0x10] || bytes[10..12] != [0x00, 0x12] {
            return TestResult::Fail("VERSION entry wire bytes drifted");
        }
        let parsed = parse_version_response(&bytes).expect("parse");
        if parsed != versions {
            return TestResult::Fail("VERSION list round-trip");
        }
        if entry_header_version(0x1200) != Some(0x12)
            || entry_header_version(0x1300) != Some(0x13)
            || entry_header_version(0x1201).is_some()
        {
            return TestResult::Fail("entry to header version mapping drifted");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm/handshake", smoke_spdm_version_response_round_trip);

    fn smoke_spdm_get_capabilities_v12_includes_size_fields() -> TestResult {
        use crate::handshake::{build_get_capabilities, SPDM_VERSION_12};
        let req = build_get_capabilities(SPDM_VERSION_12, 0x0A, 0xCAFE_BEEF);
        // 4 hdr + 8 (resv + ct + resv + flags) + 8 (transfer-size + max-msg) = 20.
        if req.len() != 20 {
            return TestResult::Fail("SPDM 1.2 GET_CAPABILITIES = 20 bytes");
        }
        let flags = u32::from_le_bytes([req[8], req[9], req[10], req[11]]);
        if flags != 0xCAFE_BEEF {
            return TestResult::Fail("flags should round-trip");
        }
        let sizes = u32::from_le_bytes([req[12], req[13], req[14], req[15]]);
        if sizes != 4096 {
            return TestResult::Fail("DataTransferSize drifted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "spdm/handshake",
        smoke_spdm_get_capabilities_v12_includes_size_fields
    );

    fn smoke_spdm_negotiate_algorithms_length_field_self_consistent() -> TestResult {
        use crate::handshake::{
            build_negotiate_algorithms, ASYM_ECDSA_P256, HASH_SHA_256, REQ_NEGOTIATE_ALGORITHMS,
            SPDM_VERSION_12,
        };
        let req = build_negotiate_algorithms(SPDM_VERSION_12, 1, ASYM_ECDSA_P256, HASH_SHA_256);
        if req[1] != REQ_NEGOTIATE_ALGORITHMS {
            return TestResult::Fail("opcode mismatch");
        }
        let length = u16::from_le_bytes([req[4], req[5]]);
        if length as usize != req.len() || req.len() != 32 {
            return TestResult::Fail("length field must equal byte count");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "spdm/handshake",
        smoke_spdm_negotiate_algorithms_length_field_self_consistent
    );

    fn smoke_spdm_get_certificate_layout() -> TestResult {
        use crate::handshake::{build_get_certificate, REQ_GET_CERTIFICATE, SPDM_VERSION_12};
        let req = build_get_certificate(SPDM_VERSION_12, 1, 0x40, 0x80);
        if req[1] != REQ_GET_CERTIFICATE {
            return TestResult::Fail("opcode mismatch");
        }
        if req[2] != 1 {
            return TestResult::Fail("slot id lives in Param1");
        }
        let offset = u16::from_le_bytes([req[4], req[5]]);
        let length = u16::from_le_bytes([req[6], req[7]]);
        if offset != 0x40 || length != 0x80 {
            return TestResult::Fail("offset/length operands wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm/handshake", smoke_spdm_get_certificate_layout);

    fn smoke_spdm_certificate_response_parses() -> TestResult {
        use crate::handshake::{parse_certificate_response, RSP_CERTIFICATE, SPDM_VERSION_12};
        let mut buf = alloc::vec![SPDM_VERSION_12, RSP_CERTIFICATE, 0x02, 0];
        let portion: alloc::vec::Vec<u8> = (0..32u8).collect();
        buf.extend_from_slice(&(portion.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0x100u16.to_le_bytes()); // remainder
        buf.extend_from_slice(&portion);
        let (slot, plen, rem, body) = parse_certificate_response(&buf).expect("parse");
        if slot != 0x02 || plen != 32 || rem != 0x100 || body != portion {
            return TestResult::Fail("CERTIFICATE response decode");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm/handshake", smoke_spdm_certificate_response_parses);

    fn smoke_spdm_challenge_carries_nonce() -> TestResult {
        use crate::handshake::{build_challenge, REQ_CHALLENGE, SPDM_VERSION_12};
        let nonce = [0x42u8; 32];
        let req = build_challenge(SPDM_VERSION_12, 0, 1, &nonce);
        if req.len() != 36 {
            return TestResult::Fail("CHALLENGE = 4 hdr + 32 nonce");
        }
        if req[1] != REQ_CHALLENGE {
            return TestResult::Fail("opcode mismatch");
        }
        if req[4..36] != nonce {
            return TestResult::Fail("nonce should follow header");
        }
        if req[3] != 1 {
            return TestResult::Fail("measurement summary type lives in Param2");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm/handshake", smoke_spdm_challenge_carries_nonce);

    fn smoke_spdm_digests_and_chain_split_multi_entry() -> TestResult {
        use crate::handshake::{parse_digests_response, split_certificate_chain};
        // Two populated slots (0 and 2): a single-entry fixture
        // cannot distinguish slot order from a tail slice.
        let blob = fixture_blob(false);
        let mut resp = alloc::vec![0x12, 0x01, 0, 0b101];
        resp.extend_from_slice(&sha256(&blob));
        resp.extend_from_slice(&sha256(b"slot-2 chain"));
        let (mask, digests) = parse_digests_response(&resp, 32).expect("parse");
        if mask != 0b101 || digests.len() != 2 {
            return TestResult::Fail("DIGESTS slot mask decode");
        }
        if digests[0].0 != 0 || digests[1].0 != 2 {
            return TestResult::Fail("DIGESTS slot order drifted");
        }
        if digests[0].1 != sha256(&blob) {
            return TestResult::Fail("DIGESTS digest bytes drifted");
        }
        let (root_hash, certs) = split_certificate_chain(&blob, 32).expect("split");
        let (root, leaf) = fixture_certs();
        if certs.len() != 2 || certs[0] != root || certs[1] != leaf {
            return TestResult::Fail("chain split is not root+leaf");
        }
        if root_hash != sha256(&root) {
            return TestResult::Fail("RootHash field drifted");
        }
        // Tampered Length field must fail the split.
        let mut bad = blob.clone();
        bad[0] ^= 0xFF;
        if split_certificate_chain(&bad, 32).is_ok() {
            return TestResult::Fail("bad chain Length accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "spdm/handshake",
        smoke_spdm_digests_and_chain_split_multi_entry
    );

    // ── deep spdm/messages coverage ──────────────────────────────────

    fn smoke_spdm_messages_header_encode_decode_round_trip() -> TestResult {
        use crate::messages::SpdmHeader;
        let h = SpdmHeader {
            version: 0x12,
            code: 0x84,
            param1: 0xAA,
            param2: 0xBB,
        };
        let mut buf = alloc::vec::Vec::new();
        h.encode(&mut buf);
        if buf.len() != 4 {
            return TestResult::Fail("header encode != 4 bytes");
        }
        if buf[0] != 0x12 || buf[1] != 0x84 || buf[2] != 0xAA || buf[3] != 0xBB {
            return TestResult::Fail("encoded header byte order drifted");
        }
        let d = SpdmHeader::decode(&buf).expect("decode");
        if d != h {
            return TestResult::Fail("decode didn't round-trip");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "spdm/messages",
        smoke_spdm_messages_header_encode_decode_round_trip
    );

    fn smoke_spdm_messages_header_short_buf_rejected() -> TestResult {
        use crate::messages::SpdmHeader;
        if SpdmHeader::decode(&[0u8; 3]).is_some() {
            return TestResult::Fail("3-byte buf should not decode");
        }
        if SpdmHeader::decode(&[0x12, 0x84, 0, 0]).is_none() {
            return TestResult::Fail("4-byte buf should decode");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "spdm/messages",
        smoke_spdm_messages_header_short_buf_rejected
    );

    fn smoke_spdm_messages_request_response_codes_distinct() -> TestResult {
        use crate::messages::{ErrorCode, RequestCode, ResponseCode};
        // DSP0274 Tables 4/5 values, pinned — not just distinct.
        if RequestCode::GetMeasurements as u8 != 0xE0
            || ResponseCode::Measurements as u8 != 0x60
            || RequestCode::GetDigests as u8 != 0x81
            || ResponseCode::Digests as u8 != 0x01
            || RequestCode::GetCertificate as u8 != 0x82
            || ResponseCode::Certificate as u8 != 0x02
            || RequestCode::Challenge as u8 != 0x83
            || ResponseCode::ChallengeAuth as u8 != 0x03
        {
            return TestResult::Fail("request/response opcode values drifted");
        }
        let reqs = [
            RequestCode::GetVersion as u8,
            RequestCode::GetCapabilities as u8,
            RequestCode::NegotiateAlgs as u8,
            RequestCode::GetMeasurements as u8,
            RequestCode::GetDigests as u8,
            RequestCode::GetCertificate as u8,
            RequestCode::Challenge as u8,
        ];
        for (i, a) in reqs.iter().enumerate() {
            for (j, b) in reqs.iter().enumerate() {
                if i != j && a == b {
                    return TestResult::Fail("RequestCode discriminants collapsed");
                }
            }
        }
        let rsps = [
            ResponseCode::Version as u8,
            ResponseCode::Capabilities as u8,
            ResponseCode::Algorithms as u8,
            ResponseCode::Measurements as u8,
            ResponseCode::Digests as u8,
            ResponseCode::Certificate as u8,
            ResponseCode::ChallengeAuth as u8,
            ResponseCode::Error as u8,
        ];
        for (i, a) in rsps.iter().enumerate() {
            for (j, b) in rsps.iter().enumerate() {
                if i != j && a == b {
                    return TestResult::Fail("ResponseCode discriminants collapsed");
                }
            }
        }
        let errs = [
            ErrorCode::InvalidRequest as u8,
            ErrorCode::Busy as u8,
            ErrorCode::UnexpectedRequest as u8,
            ErrorCode::Unspecified as u8,
            ErrorCode::DecryptError as u8,
            ErrorCode::UnsupportedRequest as u8,
            ErrorCode::RequestInFlight as u8,
            ErrorCode::VersionMismatch as u8,
            ErrorCode::ResponseNotReady as u8,
            ErrorCode::RequestResynch as u8,
        ];
        for (i, a) in errs.iter().enumerate() {
            for (j, b) in errs.iter().enumerate() {
                if i != j && a == b {
                    return TestResult::Fail("ErrorCode discriminants collapsed");
                }
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "spdm/messages",
        smoke_spdm_messages_request_response_codes_distinct
    );

    fn smoke_spdm_messages_get_capabilities_layout() -> TestResult {
        use crate::messages::GetCapabilitiesRequest;
        // 20-byte 1.2 form: header + reserved + CT + reserved +
        // flags + DataTransferSize + MaxSPDMmsgSize.
        let buf = GetCapabilitiesRequest::encode(0x12);
        if buf.len() != 20 {
            return TestResult::Fail("GetCapabilities length != 20");
        }
        if buf[0] != 0x12 {
            return TestResult::Fail("version byte drifted");
        }
        if buf[1] != 0xE1 {
            return TestResult::Fail("code byte != REQ_GET_CAPABILITIES");
        }
        let flags = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        // Table 13 requester flags: CERT_CAP bit1 | CHAL_CAP bit2.
        if flags != (1 << 1) | (1 << 2) {
            return TestResult::Fail("requester flags != CERT_CAP|CHAL_CAP");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm/messages", smoke_spdm_messages_get_capabilities_layout);

    fn smoke_spdm_messages_get_measurements_carries_zero_nonce() -> TestResult {
        use crate::messages::GetMeasurementsRequest;
        let buf = GetMeasurementsRequest::encode(0x12, 7);
        if buf.len() != 36 {
            return TestResult::Fail("GetMeasurements length != 36");
        }
        if buf[0] != 0x12 {
            return TestResult::Fail("version byte drifted");
        }
        if buf[1] != 0xE0 {
            return TestResult::Fail("code byte != GET_MEASUREMENTS 0xE0");
        }
        if buf[3] != 7 {
            return TestResult::Fail("index should live in Param2");
        }
        if buf[4..36].iter().any(|&b| b != 0) {
            return TestResult::Fail("nonce should be zero-filled by encoder");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "spdm/messages",
        smoke_spdm_messages_get_measurements_carries_zero_nonce
    );

    fn smoke_spdm_messages_get_version_pins_to_v10() -> TestResult {
        use crate::messages::GetVersionRequest;
        let buf = GetVersionRequest::encode();
        if buf.len() != 4 {
            return TestResult::Fail("GET_VERSION should be exactly 4 bytes");
        }
        if buf[0] != 0x10 {
            return TestResult::Fail("GET_VERSION must carry version 0x10");
        }
        if buf[1] != 0x84 {
            return TestResult::Fail("GET_VERSION code byte drifted");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm/messages", smoke_spdm_messages_get_version_pins_to_v10);

    // ── deep spdm/types coverage ─────────────────────────────────────

    fn smoke_spdm_types_error_variants_distinct() -> TestResult {
        use crate::types::SpdmError;
        use narf_tpm::TpmError;
        let all = [
            SpdmError::Transport,
            SpdmError::Protocol,
            SpdmError::NoCommonVersion(Some(0x1100)),
            SpdmError::MissingCapability(1 << 1),
            SpdmError::UnsupportedAlgorithmSelection { asym: 0, hash: 0 },
            SpdmError::DigestMismatch,
            SpdmError::RootHashMismatch,
            SpdmError::Truncated,
            SpdmError::UnexpectedResponse(0x60),
            SpdmError::ResponderError { code: 4, data: 0 },
            SpdmError::SlotNotPopulated(1),
            SpdmError::InvalidCertificateChain,
            SpdmError::TranscriptOverflow,
            SpdmError::NotEstablished,
            SpdmError::Tpm(TpmError::NotPresent),
        ];
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                if i != j && a == b {
                    return TestResult::Fail("SpdmError variants collapsed");
                }
            }
        }
        if SpdmError::Tpm(TpmError::NotPresent) == SpdmError::Tpm(TpmError::HardwareError) {
            return TestResult::Fail("SpdmError::Tpm Eq ignored inner");
        }
        TestResult::Pass
    }
    kernel_test_in!("spdm/types", smoke_spdm_types_error_variants_distinct);
}
