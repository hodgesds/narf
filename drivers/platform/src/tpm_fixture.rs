// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Register-level TPM 2.0 device model + production-seam fixtures
//! (#946).
//!
//! The round-1 TPM audit found the fixture situation inverted: the
//! orphaned `drivers/tpm` stack had a stateful fake and a full
//! suite, while the seams that actually run — the production
//! transport in `crate::tpm`, the ACPI discovery decision, and the
//! registry dispatch `frame::measure` consults — had no
//! simulated-hardware coverage at all. The keystone chain
//! (#969/#970/#972/#973) closed the probe-core and wire-encoding
//! holes; this module closes the remaining ones:
//!
//! - [`FakeTpmDevice`]: a swtpm-shaped register-level model of a
//!   TPM 2.0 — a CRB control area (PTP rev 1.05 §6) or a TIS
//!   register block (TIS v1.21 §5.6) in front of a stateful
//!   command core (PCR banks applying the real extend formula,
//!   Startup gating, deterministic RNG). The production probe core
//!   and both production submit paths (`submit_crb_over` /
//!   `submit_tis_over`) drive it through the same `CrbRegs` seam
//!   they use against MMIO, so the conversation a fixture runs is
//!   the conversation silicon would see.
//! - Fixtures composing the full boot path end to end: synthetic
//!   TPM2 ACPI table → `parse_tpm2` → `discovered_base` →
//!   identify/acquire over the model → registry registration →
//!   dispatch → hardware PCR state.
//!
//! ## Model fidelity — what is modelled, what is not
//!
//! Modelled per spec: CRB locality grant on LOC_CTRL request,
//! host-programmed buffer registers fetched at GO time, CMD_READY
//! → GO → self-clearing START discipline, CANCEL of a wedged
//! command, go-idle returning the device to `CTRL_STS.tpmIdle`
//! and locality relinquish clearing `LOC_STATE.locAssigned`
//! (PTP §6.5.2 — the per-command release the production submit
//! path performs, #942); TIS locality request/grant, burstCount,
//! EXPECT until a command's last byte, a chip that loses bytes,
//! GO execution, DATA_AVAIL drain, the commandReady
//! discipline (the TPM clears commandReady when a command is
//! taken; the host must re-assert it before the next command —
//! TIS §5.6, and the behaviour Linux's `tpm_tis_ready`
//! implements), and locality relinquish on `TPM_ACCESS`
//! activeLocality after every command (#942). Commands other
//! than TPM2_Startup are rejected with `TPM_RC_INITIALIZE` until
//! Startup, exactly as a powered-on TPM behaves. `TPM2_SelfTest`
//! (Part 3 §9.5) answers success for both operand forms and
//! `TPM_RC_FAILURE` in failure mode (entered only through the
//! `set_self_test_failure` test hook). PCR_Extend
//! parses the sessions-tagged frame of Part 3 §22.2 (TPM_RS_PW
//! authorization area included) and applies
//! `PCR = SHA256(PCR || digest)` (Part 1 §17.4).
//!
//! Documented simplifications (each is a place the model is
//! *narrower* than silicon, never a place it excuses the driver):
//! - Only the SHA-256 PCR bank is implemented; a digest list or
//!   selection naming another bank is answered `TPM_RC_VALUE`, as
//!   a TPM without that bank allocated would.
//! - All 24 PCRs reset to zero on Startup(CLEAR). Silicon sets
//!   the DRTM PCRs (17–22) to their locality-defined reset values;
//!   no production path or fixture measures into them.
//! - Startup(STATE) is accepted like CLEAR (the model keeps no
//!   saved state to restore).
//! - GetRandom bytes come from a fixed-seed xorshift PRNG:
//!   determinism is a fixture requirement, and fixtures assert
//!   framing/length only, never entropy.
//! - GetCapability (#941) serves the capabilities the command
//!   core actually implements — TPM_PROPERTIES (the model's
//!   identity: manufacturer "NARF", vendor string "NARF fixture
//!   TPM", firmware 1.0, spec revision 159, TPMA_PERMANENT = 0 —
//!   no hierarchy auth is set), PCRS (the SHA-256 bank), ALGS
//!   (SHA-256 + ECDSA + ECC), ECC_CURVES (NIST P-256), COMMANDS
//!   (the implemented command codes), HANDLES (the loaded /
//!   persistent object handles, filtered by the property's
//!   handle-type byte). Any other capability is answered
//!   `TPM_RC_VALUE`, as a TPM without it would.
//! - Attestation (#945): the command core holds an object store
//!   — CreatePrimary derives an ECC P-256 primary
//!   deterministically from (hierarchy, template), EvictControl
//!   persists it, ReadPublic reports its public area + names,
//!   FlushContext unloads it, and Quote builds a real TPMS_ATTEST
//!   over the model's PCR bank and signs it with the object's
//!   key, so the production attestation composition and the
//!   canonical verifier converse with the model end to end.
//!   Documented narrowings: ECC P-256 primaries only (RSA /
//!   P-384 templates draw `TPM_RC_VALUE`), primary derivation is
//!   a single SHA-256 over a domain string + hierarchy + template
//!   rather than Part 1 Annex B's KDFa over the hierarchy proof
//!   (the property fixtures rely on — same template, same key —
//!   is preserved), the creation ticket's digest is a stand-in
//!   (TPM2_VerifyCreation is not modelled), and the model clock
//!   advances a fixed 1 s per executed command.
//! - `CTRL_STS.error` is never set for ordinary command RCs (it
//!   signals a fatal device state on silicon, not a rejection).

#![cfg(target_arch = "x86_64")]

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use async_trait::async_trait;
use core::future::Future;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::task::{Context, Poll, Waker};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_tpm::{TpmDevice, TpmError as HighLevelTpmError, TpmInfo};

use crate::tpm::{self, CrbRegs};

// ── Device-side register bits ──────────────────────────────────────
// The model plays the TPM, so it defines the bits from the device
// side of the same documents the production register map cites
// (PTP rev 1.05 §6, TIS v1.21 §5.6).

const CRB_CTRL_REQ_CMD_READY: u32 = 1 << 0;
const CRB_CTRL_REQ_GO_IDLE: u32 = 1 << 1;
const CRB_CTRL_STS_TPM_IDLE: u32 = 1 << 1;
const CRB_CTRL_START_GO: u32 = 1 << 0;

const TIS_ACCESS_REQUEST_USE: u8 = 1 << 1;
const TIS_ACCESS_ACTIVE: u8 = 1 << 5;
const TIS_ACCESS_VALID: u8 = 1 << 7;
const TIS_STS_CMD_READY: u8 = 1 << 6;
const TIS_STS_GO: u8 = 1 << 5;
const TIS_STS_DATA_AVAIL: u8 = 1 << 4;
const TIS_STS_EXPECT: u8 = 1 << 3;
const TIS_STS_VALID: u8 = 1 << 7;
/// `TPM_STS.burstCount`: the bytes the model's FIFO takes at once.
const TIS_BURST_COUNT: u32 = 8;

// ── TPM_RC values (Part 1 §39, Part 2 §6.6) ───────────────────────

const RC_INITIALIZE: u32 = 0x0000_0100;
const RC_FAILURE: u32 = 0x0000_0101;
const RC_COMMAND_CODE: u32 = 0x0000_0143;
const RC_AUTH_MISSING: u32 = 0x0000_012A;
const RC_VALUE: u32 = 0x0000_0184;
const RC_SIZE: u32 = 0x0000_0195;
// FMT1 handle/attribute/session errors (Part 1 §39.4): base code
// with the format bit (0x80), the parameter/handle/session marker,
// and the offending slot's number in bits 8..11.
const RC_HANDLE_1: u32 = 0x0000_018B; // TPM_RC_HANDLE, handle 1
const RC_ATTRIBUTES_1: u32 = 0x0000_0182; // TPM_RC_ATTRIBUTES, handle 1
const RC_AUTH_FAIL_1: u32 = 0x0000_098E; // TPM_RC_AUTH_FAIL, session 1

const TPM_RS_PW: u32 = 0x4000_0009;

// ── SHA-256 (FIPS 180-4 §6.2.2) ────────────────────────────────────
//
// The model needs the real extend formula, which needs SHA-256.
// Same algorithm as `narf-crypto/src/sha256.rs`, copied here for
// the same reason `drivers/tpm`'s e2e fixtures copied it: the
// platform crate takes no crypto dependency for its test code.
// `smoke_tpm_fixture_sha256_fips_vectors` pins it to the FIPS
// vectors so a transcription error fails loudly, and the frame
// fixtures cross-check this model's PCR state against `frame`'s
// independent implementation.

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    const H0: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let pad_len = {
        let mut l = data.len() + 1;
        while l % 64 != 56 {
            l += 1;
        }
        l + 8
    };
    let mut msg = alloc::vec![0u8; pad_len];
    msg[..data.len()].copy_from_slice(data);
    msg[data.len()] = 0x80;
    msg[pad_len - 8..].copy_from_slice(&bit_len.to_be_bytes());

    let mut h = H0;
    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] =
            [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]];
        for t in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[t])
                .wrapping_add(w[t]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..(i + 1) * 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// PCR extend formula: `new_pcr = SHA256(old_pcr || digest)`.
/// TCG Part 1 §17.4.
fn pcr_extend_value(old: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(old);
    input[32..].copy_from_slice(digest);
    sha256(&input)
}

// ── Command parsing helpers (object commands, #945) ────────────────

/// Bounds-checked big-endian cursor over a command's handle +
/// parameter area. A `None` read maps to `TPM_RC_SIZE` at the call
/// sites — the model's answer to any structurally short frame.
struct CmdReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> CmdReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.pos + n > self.buf.len() {
            return None;
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Some(out)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Read a TPM2B (u16 size + bytes), returning the inner bytes.
    fn tpm2b(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }

    fn at_end(&self) -> bool {
        self.pos == self.buf.len()
    }
}

/// The pieces of an ECC `TPMT_PUBLIC` template CreatePrimary
/// needs: its attributes, its signing scheme, and the offset at
/// which `unique` begins (so the derived point can be spliced in).
struct EccTemplate {
    attributes: u32,
    scheme: (u16, u16),
    unique_offset: usize,
}

/// Walk a `TPMT_PUBLIC` template for an ECC key. Only the model's
/// implemented shape parses: SHA-256 nameAlg, NIST P-256, a NULL
/// or AES symmetric definition, a NULL or signing scheme, a NULL
/// or MGF1 KDF — anything else (RSA templates, P-384, keyed-hash
/// objects) is a model narrowing answered `TPM_RC_VALUE` by the
/// caller, never a silently mis-derived key.
fn parse_ecc_template(public: &[u8]) -> Option<EccTemplate> {
    let mut r = CmdReader::new(public);
    if r.u16()? != narf_tpm::tpm2::TPM_ALG_ECC {
        return None;
    }
    if r.u16()? != narf_tpm::tpm2::TPM_ALG_SHA256 {
        return None;
    }
    let attributes = r.u32()?;
    let _auth_policy = r.tpm2b()?;
    // TPMT_SYM_DEF_OBJECT: NULL, or AES + keyBits + mode.
    match r.u16()? {
        x if x == narf_tpm::tpm2::TPM_ALG_NULL => {}
        x if x == narf_tpm::tpm2::TPM_ALG_AES => {
            r.u16()?;
            r.u16()?;
        }
        _ => return None,
    }
    // TPMT_ECC_SCHEME: NULL, or a signing scheme + its hash.
    let scheme = match r.u16()? {
        x if x == narf_tpm::tpm2::TPM_ALG_NULL => (x, x),
        x if matches!(x, 0x0014 | 0x0016 | 0x0018 | 0x001A | 0x001B | 0x001C) => (x, r.u16()?),
        _ => return None,
    };
    if r.u16()? != narf_tpm::tpm2::TPM_ECC_NIST_P256 {
        return None;
    }
    // TPMT_KDF_SCHEME: NULL, or MGF1 (0x0007) + hash.
    match r.u16()? {
        x if x == narf_tpm::tpm2::TPM_ALG_NULL => {}
        0x0007 => {
            r.u16()?;
        }
        _ => return None,
    }
    let unique_offset = r.pos;
    let _x = r.tpm2b()?;
    let _y = r.tpm2b()?;
    if !r.at_end() {
        return None;
    }
    Some(EccTemplate {
        attributes,
        scheme,
        unique_offset,
    })
}

// ── The device model ───────────────────────────────────────────────

/// One object in the model's store (#945): a primary created by
/// TPM2_CreatePrimary, optionally persisted by TPM2_EvictControl.
/// The model derives ECC P-256 primaries only, so the sensitive
/// area is the scalar itself; `public` is the full TPMT_PUBLIC
/// with the derived point in `unique`, and the names are computed
/// over it per Part 1 §16 at creation time.
struct ModelObject {
    /// The transient handle CreatePrimary returned.
    handle: u32,
    /// The persistent handle, once EvictControl binds one.
    persistent: Option<u32>,
    /// False after FlushContext / Startup until the object is
    /// re-created; a persistent object still resolves through its
    /// persistent handle (the TPM loads it from NV on use).
    loaded: bool,
    /// TPMT_PUBLIC bytes (unique filled with the derived point).
    public: Vec<u8>,
    /// Part 1 §16 name / qualified name.
    name: Vec<u8>,
    qualified_name: Vec<u8>,
    /// The ECC scalar (the model's sensitive area).
    scalar: [u8; 32],
    /// The auth value from CreatePrimary's inSensitive.
    auth_value: Vec<u8>,
    /// Object attributes from the template (Quote requires SIGN).
    attributes: u32,
    /// The template's signing scheme `(algorithm, hash)`.
    scheme: (u16, u16),
}

struct DeviceState {
    /// The register file: one locality-0 window, byte-addressed. On the
    /// heap, so that a helper that builds the model stays within the
    /// kernel's 8192 bytes of stack for a frame.
    regs: Vec<u8>,
    /// SHA-256 PCR bank.
    pcrs: [[u8; 32]; 24],
    started: bool,
    /// PCR update counter. Part 3 §22.6 puts it on the wire as a
    /// UINT32 in PCR_Read responses, so the model keeps it at wire
    /// width (it once kept a u64 and emitted all 8 bytes — #1065).
    update_counter: u32,
    rng: u64,
    // Attestation state (#945).
    objects: Vec<ModelObject>,
    next_transient: u32,
    /// TPMS_CLOCK_INFO state: the model clock (advances a fixed
    /// 1 s per executed command), reset and restart counters.
    clock_ms: u64,
    reset_count: u32,
    restart_count: u32,
    // Observations for fixture assertions.
    cancel_seen: bool,
    cmd_ready_seen: bool,
    go_count: u32,
    dropped_fifo_bytes: u32,
    bad_buffer_addr: bool,
    /// Whether `TPM2_SelfTest` has run in this power cycle
    /// (Part 3 §9.5).
    self_test_done: bool,
    /// Failure mode (Part 1 §11), entered only through the
    /// `set_self_test_failure` test hook: while set, SelfTest
    /// answers `TPM_RC_FAILURE`.
    self_test_failure: bool,
    // TIS conversation state.
    tis_cmd_ready: bool,
    tis_locality: bool,
    tis_rx: Vec<u8>,
    tis_tx: Vec<u8>,
    tis_tx_pos: usize,
    /// Transfers of a command left that the chip loses a part of: it
    /// expects no more bytes after the first ones.
    tis_lossy: u32,
    /// Transfers of a command left whose first byte takes STS.VALID away
    /// until the transfer is aborted.
    tis_no_valid: u32,
}

impl DeviceState {
    fn get32(&self, offset: u64) -> u32 {
        let o = offset as usize;
        u32::from_le_bytes([
            self.regs[o],
            self.regs[o + 1],
            self.regs[o + 2],
            self.regs[o + 3],
        ])
    }
    fn set32(&mut self, offset: u64, value: u32) {
        let o = offset as usize;
        self.regs[o..o + 4].copy_from_slice(&value.to_le_bytes());
    }
}

/// A register-level TPM 2.0 model. Construct with
/// [`FakeTpmDevice::crb`] or [`FakeTpmDevice::tis`], attach the
/// host buffers the fixture will program into the device, then
/// drive it with the production `CrbRegs` consumers (`identify`,
/// `crb_acquire_and_program`, `submit_crb_over`, `submit_tis_over`).
struct FakeTpmDevice {
    state: IrqSafeSpinLock<DeviceState>,
    tis: bool,
    /// Host command-buffer memory (fixture-owned). The device
    /// fetches commands from the address the host programmed into
    /// CMD_PA — in fixture space that address is this pointer,
    /// exactly as a DMA-capable device reads host RAM.
    cmd_mem: *mut u8,
    cmd_mem_len: usize,
    rsp_mem: *mut u8,
    rsp_mem_len: usize,
}

// SAFETY: all mutable state sits behind `IrqSafeSpinLock` or an
// atomic; the buffer pointers are set once by `attach_buffers`
// before the device is shared, and only read afterwards.
unsafe impl Send for FakeTpmDevice {}
// SAFETY: the same argument as the `Send` impl above — shared
// references only ever reach the lock/atomic-guarded state and
// the set-once buffer pointers.
unsafe impl Sync for FakeTpmDevice {}

impl FakeTpmDevice {
    fn new(tis: bool) -> Self {
        let mut st = DeviceState {
            regs: alloc::vec![0; 0x1000],
            pcrs: [[0; 32]; 24],
            started: false,
            update_counter: 0,
            rng: 0x9E37_79B9_7F4A_7C15,
            objects: Vec::new(),
            next_transient: 0x8000_0000,
            clock_ms: 0,
            reset_count: 0,
            restart_count: 0,
            cancel_seen: false,
            cmd_ready_seen: false,
            go_count: 0,
            dropped_fifo_bytes: 0,
            bad_buffer_addr: false,
            self_test_done: false,
            self_test_failure: false,
            tis_cmd_ready: true,
            tis_locality: false,
            tis_rx: Vec::new(),
            tis_tx: Vec::new(),
            tis_tx_pos: 0,
            tis_lossy: 0,
            tis_no_valid: 0,
        };
        if tis {
            // INTF_ID: type 0xF (TIS-only), version 1. DID_VID:
            // a sane vendor/device pair (identify requires one).
            st.set32(tpm::REG_INTERFACE_ID, 0x1F);
            st.set32(tpm::REG_TIS_DID_VID, 0x15D1_0001);
        } else {
            // INTF_ID: type 0 (CRB), version 1 — the encoding is
            // type in bits[3:0], version in bits[7:4], i.e. 0x10.
            st.set32(tpm::REG_INTERFACE_ID, 0x10);
            // A powered-on CRB TPM sits in TPM_IDLE until the host
            // requests command-ready.
            st.set32(tpm::REG_CRB_CTRL_STS, CRB_CTRL_STS_TPM_IDLE);
        }
        Self {
            state: IrqSafeSpinLock::new(st),
            tis,
            cmd_mem: core::ptr::null_mut(),
            cmd_mem_len: 0,
            rsp_mem: core::ptr::null_mut(),
            rsp_mem_len: 0,
        }
    }

    fn crb() -> Self {
        Self::new(false)
    }

    fn tis() -> Self {
        Self::new(true)
    }

    /// Attach the fixture-owned host buffers. Must be called
    /// before any submit; the addresses are what the fixture
    /// programs into the CMD_PA / RSP_PA registers.
    fn attach_buffers(&mut self, cmd: *mut u8, cmd_len: usize, rsp: *mut u8, rsp_len: usize) {
        self.cmd_mem = cmd;
        self.cmd_mem_len = cmd_len;
        self.rsp_mem = rsp;
        self.rsp_mem_len = rsp_len;
    }

    fn cancel_seen(&self) -> bool {
        self.state.lock().cancel_seen
    }
    fn cmd_ready_seen(&self) -> bool {
        self.state.lock().cmd_ready_seen
    }
    fn go_count(&self) -> u32 {
        self.state.lock().go_count
    }
    fn dropped_fifo_bytes(&self) -> u32 {
        self.state.lock().dropped_fifo_bytes
    }
    fn bad_buffer_addr(&self) -> bool {
        self.state.lock().bad_buffer_addr
    }
    fn pcr(&self, idx: u32) -> [u8; 32] {
        self.state.lock().pcrs[idx as usize]
    }
    /// Number of objects in the model's store (#945: provisioning
    /// fixtures assert re-entry creates no second AK).
    fn object_count(&self) -> usize {
        self.state.lock().objects.len()
    }
    fn is_started(&self) -> bool {
        self.state.lock().started
    }
    /// Whether the CRB locality is currently assigned to the host
    /// (PTP §6 `LOC_STATE.locAssigned`).
    fn loc_assigned(&self) -> bool {
        self.state.lock().get32(tpm::REG_LOC_STATE) & tpm::LOC_STATE_LOC_ASSIGNED != 0
    }
    /// Whether the CRB device currently reports idle
    /// (`CTRL_STS.tpmIdle`).
    fn ctrl_idle(&self) -> bool {
        self.state.lock().get32(tpm::REG_CRB_CTRL_STS) & CRB_CTRL_STS_TPM_IDLE != 0
    }
    /// Whether the TIS locality is currently held by the host.
    fn tis_locality(&self) -> bool {
        self.state.lock().tis_locality
    }
    /// Lose a part of the next `transfers` commands on their way.
    fn set_tis_lossy(&self, transfers: u32) {
        self.state.lock().tis_lossy = transfers;
    }
    fn tis_lossy(&self) -> u32 {
        self.state.lock().tis_lossy
    }
    /// Lose STS.VALID in the next `transfers` commands, on a chip of
    /// `vendor`.
    fn set_tis_no_valid(&self, transfers: u32, vendor: u16) {
        let mut st = self.state.lock();
        st.tis_no_valid = transfers;
        st.set32(tpm::REG_TIS_DID_VID, 0x0001_0000 | u32::from(vendor));
    }
    fn tis_no_valid(&self) -> u32 {
        self.state.lock().tis_no_valid
    }
    /// Whether `TPM2_SelfTest` has run in this power cycle.
    fn self_test_done(&self) -> bool {
        self.state.lock().self_test_done
    }
    /// Put the model into / out of failure mode for SelfTest
    /// (test hook — on silicon the mode is entered by a failed
    /// self-test and cleared only by a TPM Reset).
    fn set_self_test_failure(&self, failure: bool) {
        self.state.lock().self_test_failure = failure;
    }

    // ── Command core ─────────────────────────────────────────────

    /// Execute one command frame against the TPM core and return
    /// the response frame. Transport-independent: the CRB and TIS
    /// front ends both land here, as they do on silicon.
    fn execute(&self, cmd: &[u8]) -> Vec<u8> {
        // Error responses are always TPM_ST_NO_SESSIONS / 10 bytes
        // (Part 1 §18: error responses carry no session area).
        let err = |rc: u32| -> Vec<u8> {
            let mut out = alloc::vec![0u8; 10];
            out[0..2].copy_from_slice(&narf_tpm::tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
            out[2..6].copy_from_slice(&10u32.to_be_bytes());
            out[6..10].copy_from_slice(&rc.to_be_bytes());
            out
        };
        if cmd.len() < 10 {
            return err(RC_SIZE);
        }
        let tag = u16::from_be_bytes([cmd[0], cmd[1]]);
        let size = u32::from_be_bytes([cmd[2], cmd[3], cmd[4], cmd[5]]) as usize;
        let cc = u32::from_be_bytes([cmd[6], cmd[7], cmd[8], cmd[9]]);
        if size != cmd.len() {
            return err(RC_SIZE);
        }
        let ok = |body: &[u8]| -> Vec<u8> {
            let mut out = alloc::vec![0u8; 10 + body.len()];
            out[0..2].copy_from_slice(&tag.to_be_bytes());
            out[2..6].copy_from_slice(&((10 + body.len()) as u32).to_be_bytes());
            out[10..].copy_from_slice(body);
            out
        };

        // TPM2_Startup is the only command a powered-on TPM
        // accepts before it is started (Part 3 §9.3).
        if cc == narf_tpm::tpm2::TPM_CC_STARTUP {
            if cmd.len() != 12 {
                return err(RC_SIZE);
            }
            let mut st = self.state.lock();
            if st.started {
                return err(RC_VALUE);
            }
            st.started = true;
            // Startup(CLEAR) reset values (documented
            // simplification: all-zero, DRTM PCRs included).
            st.pcrs = [[0; 32]; 24];
            st.update_counter = 0;
            // Transient objects are flushed across a startup;
            // persistent objects survive in NV and still resolve
            // through their persistent handles (#945).
            for obj in st.objects.iter_mut() {
                obj.loaded = false;
            }
            st.objects.retain(|o| o.persistent.is_some());
            st.reset_count += 1;
            return ok(&[]);
        }
        if !self.state.lock().started {
            return err(RC_INITIALIZE);
        }
        // The model clock advances a fixed 1 s per executed
        // command — deterministic TPMS_CLOCK_INFO for Quote.
        self.state.lock().clock_ms += 1_000;

        match cc {
            x if x == narf_tpm::tpm2::TPM_CC_SHUTDOWN => {
                if cmd.len() != 12 {
                    return err(RC_SIZE);
                }
                self.state.lock().started = false;
                ok(&[])
            }
            x if x == narf_tpm::tpm2::TPM_CC_SELF_TEST => {
                // Part 3 §9.5: one TPMI_YES_NO byte follows the
                // header (11-byte frame). `fullTest=YES` runs the
                // full test, `NO` runs only the tests not yet run;
                // both answer SUCCESS when the tests pass, and a
                // TPM in failure mode answers TPM_RC_FAILURE.
                if cmd.len() != 11 {
                    return err(RC_SIZE);
                }
                if cmd[10] > 1 {
                    return err(RC_VALUE);
                }
                if self.state.lock().self_test_failure {
                    return err(RC_FAILURE);
                }
                self.state.lock().self_test_done = true;
                ok(&[])
            }
            x if x == narf_tpm::tpm2::TPM_CC_PCR_EXTEND => self.exec_pcr_extend(tag, cmd),
            x if x == narf_tpm::tpm2::TPM_CC_PCR_READ => self.exec_pcr_read(cmd),
            x if x == narf_tpm::tpm2::TPM_CC_CREATE_PRIMARY => self.exec_create_primary(tag, cmd),
            x if x == narf_tpm::tpm2::TPM_CC_EVICT_CONTROL => self.exec_evict_control(tag, cmd),
            x if x == narf_tpm::tpm2::TPM_CC_READ_PUBLIC => self.exec_read_public(tag, cmd),
            x if x == narf_tpm::tpm2::TPM_CC_FLUSH_CONTEXT => self.exec_flush_context(tag, cmd),
            x if x == narf_tpm::tpm2::TPM_CC_QUOTE => self.exec_quote(tag, cmd),
            x if x == narf_tpm::tpm2::TPM_CC_GET_CAPABILITY => self.exec_get_capability(tag, cmd),
            x if x == narf_tpm::tpm2::TPM_CC_GET_RANDOM => {
                if cmd.len() != 12 {
                    return err(RC_SIZE);
                }
                let n = u16::from_be_bytes([cmd[10], cmd[11]]) as usize;
                let mut body = alloc::vec![0u8; 2 + n];
                body[0..2].copy_from_slice(&(n as u16).to_be_bytes());
                let mut st = self.state.lock();
                for chunk in body[2..].chunks_mut(8) {
                    // xorshift64* — deterministic fixture bytes.
                    let mut s = st.rng;
                    s ^= s >> 12;
                    s ^= s << 25;
                    s ^= s >> 27;
                    st.rng = s;
                    let v = s.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
                    chunk.copy_from_slice(&v[..chunk.len()]);
                }
                drop(st);
                ok(&body)
            }
            _ => err(RC_COMMAND_CODE),
        }
    }

    /// TPM2_PCR_Extend (Part 3 §22.2): sessions-tagged frame with
    /// a TPM_RS_PW authorization area, then a TPML_DIGEST_VALUES.
    fn exec_pcr_extend(&self, tag: u16, cmd: &[u8]) -> Vec<u8> {
        let err = |rc: u32| -> Vec<u8> {
            let mut out = alloc::vec![0u8; 10];
            out[0..2].copy_from_slice(&narf_tpm::tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
            out[2..6].copy_from_slice(&10u32.to_be_bytes());
            out[6..10].copy_from_slice(&rc.to_be_bytes());
            out
        };
        // The PCR handle is an authorization handle: a
        // NO_SESSIONS frame carries no authorization area and a
        // real TPM rejects it with TPM_RC_AUTH_MISSING.
        if tag != narf_tpm::tpm2::TPM_ST_SESSIONS {
            return err(RC_AUTH_MISSING);
        }
        if cmd.len() < 18 {
            return err(RC_SIZE);
        }
        let pcr = u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]);
        if pcr >= 24 {
            return err(RC_VALUE);
        }
        let auth_size = u32::from_be_bytes([cmd[14], cmd[15], cmd[16], cmd[17]]) as usize;
        let auth_end = 18 + auth_size;
        if auth_size < 9 || auth_end > cmd.len() {
            return err(RC_SIZE);
        }
        // Authorization area: sessionHandle(4) + nonce(TPM2B) +
        // sessionAttributes(1) + hmac(TPM2B). Only the password
        // session is modelled; anything else is a value error, as
        // an unopened session handle would be on silicon.
        let session = u32::from_be_bytes([cmd[18], cmd[19], cmd[20], cmd[21]]);
        if session != TPM_RS_PW {
            return err(RC_VALUE);
        }
        let mut pos = 22;
        let read_tpm2b = |pos: &mut usize| -> Option<()> {
            if *pos + 2 > auth_end {
                return None;
            }
            let n = u16::from_be_bytes([cmd[*pos], cmd[*pos + 1]]) as usize;
            *pos += 2 + n;
            if *pos > auth_end {
                return None;
            }
            Some(())
        };
        if read_tpm2b(&mut pos).is_none() {
            return err(RC_SIZE);
        }
        if pos + 1 > auth_end {
            return err(RC_SIZE);
        }
        pos += 1; // sessionAttributes
        if read_tpm2b(&mut pos).is_none() || pos != auth_end {
            return err(RC_SIZE);
        }
        // TPML_DIGEST_VALUES: count(4), then per entry
        // hashAlg(2) + digest.
        if auth_end + 4 > cmd.len() {
            return err(RC_SIZE);
        }
        let count = u32::from_be_bytes([
            cmd[auth_end],
            cmd[auth_end + 1],
            cmd[auth_end + 2],
            cmd[auth_end + 3],
        ]);
        let mut p = auth_end + 4;
        let mut st = self.state.lock();
        for _ in 0..count {
            if p + 2 > cmd.len() {
                return err(RC_SIZE);
            }
            let alg = u16::from_be_bytes([cmd[p], cmd[p + 1]]);
            p += 2;
            if alg != narf_tpm::tpm2::TPM_ALG_SHA256 {
                // A bank this model does not implement is answered
                // as an unallocated bank would be.
                return err(RC_VALUE);
            }
            if p + 32 > cmd.len() {
                return err(RC_SIZE);
            }
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&cmd[p..p + 32]);
            p += 32;
            let idx = pcr as usize;
            st.pcrs[idx] = pcr_extend_value(&st.pcrs[idx], &digest);
        }
        st.update_counter += 1;
        drop(st);
        // No response parameters. The five-byte authorization area follows
        // parameterSize; it is not included in that field (Part 3 §22.2).
        Self::sessions_ok(None, &[])
    }

    /// TPM2_PCR_Read (Part 3 §22.6) over the SHA-256 bank.
    fn exec_pcr_read(&self, cmd: &[u8]) -> Vec<u8> {
        let err = |rc: u32| -> Vec<u8> {
            let mut out = alloc::vec![0u8; 10];
            out[0..2].copy_from_slice(&narf_tpm::tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
            out[2..6].copy_from_slice(&10u32.to_be_bytes());
            out[6..10].copy_from_slice(&rc.to_be_bytes());
            out
        };
        if cmd.len() < 14 {
            return err(RC_SIZE);
        }
        let sel_count = u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]) as usize;
        let mut pos = 14;
        let st = self.state.lock();
        let mut selections: Vec<(u16, u8, [u8; 3])> = Vec::new();
        let mut digests: Vec<[u8; 32]> = Vec::new();
        for _ in 0..sel_count {
            if pos + 3 > cmd.len() {
                return err(RC_SIZE);
            }
            let alg = u16::from_be_bytes([cmd[pos], cmd[pos + 1]]);
            let size_of_select = cmd[pos + 2] as usize;
            pos += 3;
            if pos + size_of_select > cmd.len() || size_of_select > 3 {
                return err(RC_SIZE);
            }
            if alg != narf_tpm::tpm2::TPM_ALG_SHA256 {
                return err(RC_VALUE);
            }
            let mut mask = [0u8; 3];
            mask[..size_of_select].copy_from_slice(&cmd[pos..pos + size_of_select]);
            pos += size_of_select;
            for (byte, &mask_byte) in mask.iter().enumerate() {
                for bit in 0..8 {
                    if mask_byte & (1 << bit) != 0 {
                        digests.push(st.pcrs[byte * 8 + bit]);
                    }
                }
            }
            selections.push((alg, size_of_select as u8, mask));
        }
        // Part 3 §22.6 response framing: pcrUpdateCounter (UINT32),
        // pcrSelectionOut echoing the request, then pcrValues as a
        // TPML_DIGEST — each digest a TPM2B_DIGEST with its own u16
        // size prefix. (This model once emitted an 8-byte counter
        // and unprefixed digests; only the tail-reading parsers
        // could converse with that — #1065.)
        let mut body = Vec::new();
        body.extend_from_slice(&st.update_counter.to_be_bytes());
        body.extend_from_slice(&(selections.len() as u32).to_be_bytes());
        for (alg, sos, mask) in &selections {
            body.extend_from_slice(&alg.to_be_bytes());
            body.push(*sos);
            body.extend_from_slice(&mask[..*sos as usize]);
        }
        body.extend_from_slice(&(digests.len() as u32).to_be_bytes());
        for d in &digests {
            body.extend_from_slice(&(d.len() as u16).to_be_bytes());
            body.extend_from_slice(d);
        }
        drop(st);
        let mut out = alloc::vec![0u8; 10 + body.len()];
        out[0..2].copy_from_slice(&narf_tpm::tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
        out[2..6].copy_from_slice(&((10 + body.len()) as u32).to_be_bytes());
        out[10..].copy_from_slice(&body);
        out
    }

    // ── Attestation command core (#945) ─────────────────────────

    /// A sessions success response: header + (optional response
    /// handle) + parameterSize + parameters + the 5-byte
    /// password-session response area (empty nonce, attributes 0,
    /// empty HMAC). parameterSize counts only response parameters, including
    /// zero for PCR_Extend, and never includes the authorization area.
    fn sessions_ok(handle: Option<u32>, params: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&narf_tpm::tpm2::TPM_ST_SESSIONS.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // size, patched below
        out.extend_from_slice(&0u32.to_be_bytes()); // rc = SUCCESS
        if let Some(h) = handle {
            out.extend_from_slice(&h.to_be_bytes());
        }
        out.extend_from_slice(&(params.len() as u32).to_be_bytes());
        out.extend_from_slice(params);
        out.extend_from_slice(&[0u8; 5]);
        let n = out.len() as u32;
        out[2..6].copy_from_slice(&n.to_be_bytes());
        out
    }

    /// Parse the password-session authorization area at the
    /// reader's position: authorizationSize + TPM_RS_PW session
    /// (nonce TPM2B, attributes, auth TPM2B — for TPM_RS_PW the
    /// "hmac" field carries the presented auth value). Returns the
    /// presented auth value. The model's hierarchy and object auth
    /// values are compared against it by the callers.
    fn parse_pw_auth(r: &mut CmdReader<'_>) -> Option<Vec<u8>> {
        let auth_size = r.u32()? as usize;
        let area = r.take(auth_size)?;
        let mut ar = CmdReader::new(area);
        if ar.u32()? != TPM_RS_PW {
            return None;
        }
        let _nonce = ar.tpm2b()?;
        let _attrs = ar.u8()?;
        let auth = ar.tpm2b()?.to_vec();
        if !ar.at_end() {
            return None;
        }
        Some(auth)
    }

    /// Resolve a handle to an object index: a loaded transient
    /// handle, or a persistent handle (persistent objects resolve
    /// whether or not the transient copy is loaded).
    fn find_object(st: &DeviceState, handle: u32) -> Option<usize> {
        st.objects
            .iter()
            .position(|o| (o.loaded && o.handle == handle) || o.persistent == Some(handle))
    }

    /// TPM2_CreatePrimary (Part 3 §12.2) for ECC P-256 templates:
    /// derive the primary deterministically from (hierarchy,
    /// template), fill the template's `unique` with the derived
    /// point, and answer with the §12.2 parameter layout.
    fn exec_create_primary(&self, tag: u16, cmd: &[u8]) -> Vec<u8> {
        let err = |rc: u32| -> Vec<u8> {
            let mut out = alloc::vec![0u8; 10];
            out[0..2].copy_from_slice(&narf_tpm::tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
            out[2..6].copy_from_slice(&10u32.to_be_bytes());
            out[6..10].copy_from_slice(&rc.to_be_bytes());
            out
        };
        if tag != narf_tpm::tpm2::TPM_ST_SESSIONS {
            return err(RC_AUTH_MISSING);
        }
        let mut r = CmdReader::new(&cmd[10..]);
        let Some(hierarchy) = r.u32() else {
            return err(RC_SIZE);
        };
        if !matches!(
            hierarchy,
            0x4000_0001 | 0x4000_000B | 0x4000_000C // OWNER | ENDORSEMENT | PLATFORM
        ) {
            return err(RC_HANDLE_1);
        }
        // The model's hierarchy auth values are all empty.
        match Self::parse_pw_auth(&mut r) {
            Some(auth) if auth.is_empty() => {}
            Some(_) => return err(RC_AUTH_FAIL_1),
            None => return err(RC_SIZE),
        }
        let Some(in_sensitive) = r.tpm2b() else {
            return err(RC_SIZE);
        };
        let Some(in_public) = r.tpm2b() else {
            return err(RC_SIZE);
        };
        let Some(_outside_info) = r.tpm2b() else {
            return err(RC_SIZE);
        };
        // creationPCR: a TPML_PCR_SELECTION, bounds-walked only.
        let Some(count) = r.u32() else {
            return err(RC_SIZE);
        };
        for _ in 0..count {
            if r.u16().is_none() {
                return err(RC_SIZE);
            }
            let Some(size) = r.u8() else {
                return err(RC_SIZE);
            };
            if r.take(size as usize).is_none() {
                return err(RC_SIZE);
            }
        }
        if !r.at_end() {
            return err(RC_SIZE);
        }
        // inSensitive: userAuth TPM2B + data TPM2B — the userAuth
        // becomes the object's auth value.
        let mut sr = CmdReader::new(in_sensitive);
        let (Some(user_auth), Some(_data)) = (sr.tpm2b(), sr.tpm2b()) else {
            return err(RC_SIZE);
        };
        if !sr.at_end() {
            return err(RC_SIZE);
        }
        let auth_value = user_auth.to_vec();
        // The template: ECC P-256 only (module doc narrowing).
        let Some(template) = parse_ecc_template(in_public) else {
            return err(RC_VALUE);
        };
        // Deterministic primary derivation (module doc): same
        // (hierarchy, template) → same key, as on silicon.
        let mut preimage = Vec::new();
        preimage.extend_from_slice(b"narf-tpm-model primary derivation v1");
        preimage.extend_from_slice(&hierarchy.to_be_bytes());
        preimage.extend_from_slice(in_public);
        let mut counter = 0u8;
        let scalar = loop {
            let mut pre = preimage.clone();
            if counter > 0 {
                pre.push(counter);
            }
            let s = narf_crypto::p256::Scalar::from_bytes_be_reduce(&sha256(&pre));
            if !s.is_zero() {
                break s;
            }
            counter += 1;
        };
        let scalar_bytes = scalar.to_bytes_be();
        let point = narf_crypto::p256::point::scalar_mul_base(&scalar);
        let Some(encoded) = point.to_encoded() else {
            return err(RC_FAILURE);
        };
        let mut out_public = in_public[..template.unique_offset].to_vec();
        out_public.extend_from_slice(&32u16.to_be_bytes());
        out_public.extend_from_slice(&encoded[..32]);
        out_public.extend_from_slice(&32u16.to_be_bytes());
        out_public.extend_from_slice(&encoded[32..]);
        // Names per Part 1 §16, computed by the canonical helpers;
        // the attestation fixture recomputes them independently.
        let Some(name) = narf_tpm::attest::object_name(&out_public) else {
            return err(RC_FAILURE);
        };
        let Some(qualified_name) = narf_tpm::attest::primary_qualified_name(hierarchy, &name)
        else {
            return err(RC_FAILURE);
        };
        // TPMS_CREATION_DATA: empty pcrSelect, empty pcrDigest,
        // locality 0, the hierarchy as parent (its name is its
        // handle value), empty outsideInfo.
        let mut creation_data = Vec::new();
        creation_data.extend_from_slice(&0u32.to_be_bytes());
        creation_data.extend_from_slice(&0u16.to_be_bytes());
        creation_data.push(0u8);
        creation_data.extend_from_slice(&narf_tpm::tpm2::TPM_ALG_SHA256.to_be_bytes());
        creation_data.extend_from_slice(&4u16.to_be_bytes());
        creation_data.extend_from_slice(&hierarchy.to_be_bytes());
        creation_data.extend_from_slice(&4u16.to_be_bytes());
        creation_data.extend_from_slice(&hierarchy.to_be_bytes());
        creation_data.extend_from_slice(&0u16.to_be_bytes());
        let creation_hash = sha256(&creation_data);
        // TPMT_TK_CREATION — the digest is a model stand-in
        // (VerifyCreation is not modelled; module doc).
        let mut ticket = Vec::new();
        ticket.extend_from_slice(&0x8021u16.to_be_bytes()); // TPM_ST_CREATION
        ticket.extend_from_slice(&hierarchy.to_be_bytes());
        let mut ticket_pre = Vec::new();
        ticket_pre.extend_from_slice(b"narf-tpm-model creation ticket");
        ticket_pre.extend_from_slice(&creation_hash);
        let ticket_digest = sha256(&ticket_pre);
        ticket.extend_from_slice(&(ticket_digest.len() as u16).to_be_bytes());
        ticket.extend_from_slice(&ticket_digest);

        let mut st = self.state.lock();
        let handle = st.next_transient;
        st.next_transient += 1;
        st.objects.push(ModelObject {
            handle,
            persistent: None,
            loaded: true,
            public: out_public.clone(),
            name: name.clone(),
            qualified_name,
            scalar: scalar_bytes,
            auth_value,
            attributes: template.attributes,
            scheme: template.scheme,
        });
        drop(st);

        let mut params = Vec::new();
        params.extend_from_slice(&(out_public.len() as u16).to_be_bytes());
        params.extend_from_slice(&out_public);
        params.extend_from_slice(&(creation_data.len() as u16).to_be_bytes());
        params.extend_from_slice(&creation_data);
        params.extend_from_slice(&(creation_hash.len() as u16).to_be_bytes());
        params.extend_from_slice(&creation_hash);
        params.extend_from_slice(&ticket);
        params.extend_from_slice(&(name.len() as u16).to_be_bytes());
        params.extend_from_slice(&name);
        Self::sessions_ok(Some(handle), &params)
    }

    /// TPM2_EvictControl (Part 3 §27.2): bind a persistent handle
    /// to a loaded object, or — when `objectHandle` names an
    /// existing persistent handle and `persistentHandle` repeats
    /// it — remove the persistence.
    fn exec_evict_control(&self, tag: u16, cmd: &[u8]) -> Vec<u8> {
        let err = |rc: u32| -> Vec<u8> {
            let mut out = alloc::vec![0u8; 10];
            out[0..2].copy_from_slice(&narf_tpm::tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
            out[2..6].copy_from_slice(&10u32.to_be_bytes());
            out[6..10].copy_from_slice(&rc.to_be_bytes());
            out
        };
        if tag != narf_tpm::tpm2::TPM_ST_SESSIONS {
            return err(RC_AUTH_MISSING);
        }
        let mut r = CmdReader::new(&cmd[10..]);
        let (Some(auth_handle), Some(object_handle)) = (r.u32(), r.u32()) else {
            return err(RC_SIZE);
        };
        if !matches!(auth_handle, 0x4000_0001 | 0x4000_000C) {
            // OWNER | PLATFORM are the EvictControl authorities.
            return err(RC_HANDLE_1);
        }
        match Self::parse_pw_auth(&mut r) {
            Some(auth) if auth.is_empty() => {}
            Some(_) => return err(RC_AUTH_FAIL_1),
            None => return err(RC_SIZE),
        }
        let Some(persistent_handle) = r.u32() else {
            return err(RC_SIZE);
        };
        if !r.at_end() {
            return err(RC_SIZE);
        }
        let mut st = self.state.lock();
        // Evict form: objectHandle is a persistent handle and
        // persistentHandle repeats it.
        if persistent_handle == object_handle {
            if let Some(obj) = st
                .objects
                .iter_mut()
                .find(|o| o.persistent == Some(object_handle))
            {
                obj.persistent = None;
                return Self::sessions_ok(None, &[]);
            }
        }
        let Some(idx) = Self::find_object(&st, object_handle) else {
            return err(RC_HANDLE_1);
        };
        if st
            .objects
            .iter()
            .enumerate()
            .any(|(i, o)| i != idx && o.persistent == Some(persistent_handle))
        {
            return err(RC_HANDLE_1);
        }
        st.objects[idx].persistent = Some(persistent_handle);
        Self::sessions_ok(None, &[])
    }

    /// TPM2_ReadPublic (Part 3 §23): the object's public area and
    /// both name forms, no authorization.
    fn exec_read_public(&self, tag: u16, cmd: &[u8]) -> Vec<u8> {
        let err = |rc: u32| -> Vec<u8> {
            let mut out = alloc::vec![0u8; 10];
            out[0..2].copy_from_slice(&narf_tpm::tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
            out[2..6].copy_from_slice(&10u32.to_be_bytes());
            out[6..10].copy_from_slice(&rc.to_be_bytes());
            out
        };
        if tag != narf_tpm::tpm2::TPM_ST_NO_SESSIONS || cmd.len() != 14 {
            return err(RC_SIZE);
        }
        let handle = u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]);
        let st = self.state.lock();
        let Some(idx) = Self::find_object(&st, handle) else {
            return err(RC_HANDLE_1);
        };
        let obj = &st.objects[idx];
        let mut body = Vec::new();
        body.extend_from_slice(&(obj.public.len() as u16).to_be_bytes());
        body.extend_from_slice(&obj.public);
        body.extend_from_slice(&(obj.name.len() as u16).to_be_bytes());
        body.extend_from_slice(&obj.name);
        body.extend_from_slice(&(obj.qualified_name.len() as u16).to_be_bytes());
        body.extend_from_slice(&obj.qualified_name);
        drop(st);
        let mut out = alloc::vec![0u8; 10 + body.len()];
        out[0..2].copy_from_slice(&narf_tpm::tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
        out[2..6].copy_from_slice(&((10 + body.len()) as u32).to_be_bytes());
        out[10..].copy_from_slice(&body);
        out
    }

    /// TPM2_FlushContext (Part 3 §11.4): unload a transient
    /// object. A persistent object survives (it resolves through
    /// its persistent handle afterwards); a non-persistent one is
    /// gone entirely.
    fn exec_flush_context(&self, tag: u16, cmd: &[u8]) -> Vec<u8> {
        let err = |rc: u32| -> Vec<u8> {
            let mut out = alloc::vec![0u8; 10];
            out[0..2].copy_from_slice(&narf_tpm::tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
            out[2..6].copy_from_slice(&10u32.to_be_bytes());
            out[6..10].copy_from_slice(&rc.to_be_bytes());
            out
        };
        if tag != narf_tpm::tpm2::TPM_ST_NO_SESSIONS || cmd.len() != 14 {
            return err(RC_SIZE);
        }
        let handle = u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]);
        let mut st = self.state.lock();
        let Some(pos) = st
            .objects
            .iter()
            .position(|o| o.loaded && o.handle == handle)
        else {
            return err(RC_HANDLE_1);
        };
        if st.objects[pos].persistent.is_some() {
            st.objects[pos].loaded = false;
        } else {
            st.objects.remove(pos);
        }
        let mut out = alloc::vec![0u8; 10];
        out[0..2].copy_from_slice(&narf_tpm::tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
        out[2..6].copy_from_slice(&10u32.to_be_bytes());
        out
    }

    /// TPM2_Quote (Part 3 §18): build the TPMS_ATTEST over the
    /// selected PCRs of the SHA-256 bank and sign it with the
    /// signing object's key (ECDSA, RFC 6979 via narf-crypto).
    fn exec_quote(&self, tag: u16, cmd: &[u8]) -> Vec<u8> {
        let err = |rc: u32| -> Vec<u8> {
            let mut out = alloc::vec![0u8; 10];
            out[0..2].copy_from_slice(&narf_tpm::tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
            out[2..6].copy_from_slice(&10u32.to_be_bytes());
            out[6..10].copy_from_slice(&rc.to_be_bytes());
            out
        };
        if tag != narf_tpm::tpm2::TPM_ST_SESSIONS {
            return err(RC_AUTH_MISSING);
        }
        let mut r = CmdReader::new(&cmd[10..]);
        let Some(sign_handle) = r.u32() else {
            return err(RC_SIZE);
        };
        let Some(presented_auth) = Self::parse_pw_auth(&mut r) else {
            return err(RC_SIZE);
        };
        let Some(qualifying) = r.tpm2b() else {
            return err(RC_SIZE);
        };
        if qualifying.len() > 32 {
            return err(RC_SIZE);
        }
        // inScheme: TPM_ALG_NULL is a lone word; a signing scheme
        // adds its hash.
        let Some(scheme_alg) = r.u16() else {
            return err(RC_SIZE);
        };
        let scheme_hash = if scheme_alg == narf_tpm::tpm2::TPM_ALG_NULL {
            narf_tpm::tpm2::TPM_ALG_NULL
        } else {
            let Some(h) = r.u16() else {
                return err(RC_SIZE);
            };
            h
        };
        let Some(count) = r.u32() else {
            return err(RC_SIZE);
        };
        let mut selections: Vec<(u16, Vec<u8>)> = Vec::new();
        for _ in 0..count {
            let Some(alg) = r.u16() else {
                return err(RC_SIZE);
            };
            let Some(size) = r.u8() else {
                return err(RC_SIZE);
            };
            if size > 3 {
                return err(RC_SIZE);
            }
            let Some(mask) = r.take(size as usize) else {
                return err(RC_SIZE);
            };
            if alg != narf_tpm::tpm2::TPM_ALG_SHA256 {
                return err(RC_VALUE);
            }
            selections.push((alg, mask.to_vec()));
        }
        if !r.at_end() {
            return err(RC_SIZE);
        }

        let st = self.state.lock();
        let Some(idx) = Self::find_object(&st, sign_handle) else {
            return err(RC_HANDLE_1);
        };
        let obj = &st.objects[idx];
        if obj.attributes & (1 << 18) == 0 {
            // OBJ_SIGN — Quote requires a signing key.
            return err(RC_ATTRIBUTES_1);
        }
        if presented_auth != obj.auth_value {
            return err(RC_AUTH_FAIL_1);
        }
        let effective = if scheme_alg == narf_tpm::tpm2::TPM_ALG_NULL {
            obj.scheme
        } else {
            (scheme_alg, scheme_hash)
        };
        if effective != obj.scheme || effective.0 != narf_tpm::tpm2::TPM_ALG_ECDSA {
            return err(RC_VALUE);
        }
        // pcrDigest: H of the selected PCR values concatenated in
        // selection order (Part 3, TPM2_Quote).
        let mut concat = Vec::new();
        for (_, mask) in &selections {
            for (byte_idx, byte) in mask.iter().enumerate() {
                for bit in 0..8 {
                    if byte & (1 << bit) != 0 {
                        concat.extend_from_slice(&st.pcrs[byte_idx * 8 + bit]);
                    }
                }
            }
        }
        let pcr_digest = sha256(&concat);
        // TPMS_ATTEST (Part 2 §10.12.8).
        let mut attest = Vec::new();
        attest.extend_from_slice(&narf_tpm::tpm2::TPM_GENERATED_VALUE.to_be_bytes());
        attest.extend_from_slice(&narf_tpm::tpm2::TPM_ST_ATTEST_QUOTE.to_be_bytes());
        attest.extend_from_slice(&(obj.qualified_name.len() as u16).to_be_bytes());
        attest.extend_from_slice(&obj.qualified_name);
        attest.extend_from_slice(&(qualifying.len() as u16).to_be_bytes());
        attest.extend_from_slice(qualifying);
        attest.extend_from_slice(&st.clock_ms.to_be_bytes());
        attest.extend_from_slice(&st.reset_count.to_be_bytes());
        attest.extend_from_slice(&st.restart_count.to_be_bytes());
        attest.push(1u8); // clockInfo.safe = TPM_YES
        let firmware_version: u64 = 0x0001_0000u64 << 32; // PT_FIRMWARE_VERSION_1
        attest.extend_from_slice(&firmware_version.to_be_bytes());
        attest.extend_from_slice(&(selections.len() as u32).to_be_bytes());
        for (alg, mask) in &selections {
            attest.extend_from_slice(&alg.to_be_bytes());
            attest.push(mask.len() as u8);
            attest.extend_from_slice(mask);
        }
        attest.extend_from_slice(&(pcr_digest.len() as u16).to_be_bytes());
        attest.extend_from_slice(&pcr_digest);
        let scalar = obj.scalar;
        drop(st);

        let digest = sha256(&attest);
        let Some((sig_r, sig_s)) = narf_crypto::p256::ecdsa::sign_p256(&scalar, &digest) else {
            return err(RC_FAILURE);
        };
        // TPMT_SIGNATURE: ECDSA + hash + r/s TPM2B_ECC_PARAMETERs.
        let mut signature = Vec::new();
        signature.extend_from_slice(&narf_tpm::tpm2::TPM_ALG_ECDSA.to_be_bytes());
        signature.extend_from_slice(&narf_tpm::tpm2::TPM_ALG_SHA256.to_be_bytes());
        signature.extend_from_slice(&(sig_r.len() as u16).to_be_bytes());
        signature.extend_from_slice(&sig_r);
        signature.extend_from_slice(&(sig_s.len() as u16).to_be_bytes());
        signature.extend_from_slice(&sig_s);
        let mut params = Vec::new();
        params.extend_from_slice(&(attest.len() as u16).to_be_bytes());
        params.extend_from_slice(&attest);
        params.extend_from_slice(&signature);
        Self::sessions_ok(None, &params)
    }

    /// The model's TPM_PT property table (Part 2 §6.12–§6.15),
    /// ascending by tag: the fixed group first, then
    /// TPM_PT_PERMANENT from the variable group. The identity is
    /// deliberately legible in fixtures — vendor string pieces
    /// concatenate to "NARF fixture TPM" through the sysfs
    /// `description` attribute.
    fn model_properties() -> &'static [(u32, u32)] {
        use narf_tpm::tpm2::*;
        &[
            (TPM_PT_FAMILY_INDICATOR, 0x322E_3000), // "2.0\0"
            (TPM_PT_LEVEL, 0),
            (TPM_PT_REVISION, 159),
            (TPM_PT_MANUFACTURER, 0x4E41_5246),    // "NARF"
            (TPM_PT_VENDOR_STRING_1, 0x4E41_5246), // "NARF"
            (TPM_PT_VENDOR_STRING_2, 0x2066_6978), // " fix"
            (TPM_PT_VENDOR_STRING_3, 0x7475_7265), // "ture"
            (TPM_PT_VENDOR_STRING_4, 0x2054_504D), // " TPM"
            (TPM_PT_VENDOR_TPM_TYPE, 0),
            (TPM_PT_FIRMWARE_VERSION_1, 0x0001_0000),
            (TPM_PT_FIRMWARE_VERSION_2, 0),
            (TPM_PT_INPUT_BUFFER, 1024),
            (TPM_PT_HR_TRANSIENT_MIN, 3),
            (TPM_PT_PCR_COUNT, 24),
            // TPMA_PERMANENT = 0: no hierarchy auth value is set,
            // dictionary-attack lockout is not engaged.
            (TPM_PT_PERMANENT, 0),
        ]
    }

    /// TPM2_GetCapability (Part 3 §30): no handles, no sessions;
    /// parameters are capability(4) + property(4) +
    /// propertyCount(4). The response mirrors the request tag and
    /// carries moreData(1) + capability(4) + capabilityData.
    fn exec_get_capability(&self, tag: u16, cmd: &[u8]) -> Vec<u8> {
        let err = |rc: u32| -> Vec<u8> {
            let mut out = alloc::vec![0u8; 10];
            out[0..2].copy_from_slice(&narf_tpm::tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
            out[2..6].copy_from_slice(&10u32.to_be_bytes());
            out[6..10].copy_from_slice(&rc.to_be_bytes());
            out
        };
        if cmd.len() != 22 {
            return err(RC_SIZE);
        }
        let capability = u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]);
        let property = u32::from_be_bytes([cmd[14], cmd[15], cmd[16], cmd[17]]);
        let count = u32::from_be_bytes([cmd[18], cmd[19], cmd[20], cmd[21]]) as usize;

        let mut data = Vec::new();
        let more_data: u8 = match capability {
            x if x == narf_tpm::tpm2::TPM_CAP_TPM_PROPERTIES => {
                // TPML_TAGGED_TPM_PROPERTY, paged by tag: entries
                // at or after `property`, ascending, at most
                // `count` of them; moreData reports whether the
                // table continues past the page.
                let table = Self::model_properties();
                let eligible: Vec<&(u32, u32)> =
                    table.iter().filter(|(t, _)| *t >= property).collect();
                let page = &eligible[..eligible.len().min(count)];
                data.extend_from_slice(&(page.len() as u32).to_be_bytes());
                for (t, v) in page {
                    data.extend_from_slice(&t.to_be_bytes());
                    data.extend_from_slice(&v.to_be_bytes());
                }
                u8::from(eligible.len() > page.len())
            }
            x if x == narf_tpm::tpm2::TPM_CAP_PCRS => {
                // TPML_PCR_SELECTION: the one implemented bank,
                // all 24 PCRs allocated.
                data.extend_from_slice(&1u32.to_be_bytes());
                data.extend_from_slice(&narf_tpm::tpm2::TPM_ALG_SHA256.to_be_bytes());
                data.push(3u8);
                data.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
                0
            }
            x if x == narf_tpm::tpm2::TPM_CAP_ALGS => {
                // TPML_ALG_PROPERTY with TPMA_ALGORITHM words
                // (Part 2 §10.1: asymmetric = bit 0, hash = bit 2,
                // object = bit 3, signing = bit 8): SHA-256 (the
                // hash), ECDSA (the signing scheme), ECC (the
                // object algorithm) — the set the command core
                // implements after #945.
                const MODEL_ALGS: [(u16, u32); 3] = [
                    (narf_tpm::tpm2::TPM_ALG_SHA256, 0x0000_0004),
                    (narf_tpm::tpm2::TPM_ALG_ECDSA, 0x0000_0101),
                    (narf_tpm::tpm2::TPM_ALG_ECC, 0x0000_0009),
                ];
                data.extend_from_slice(&(MODEL_ALGS.len() as u32).to_be_bytes());
                for (alg, tpma) in MODEL_ALGS {
                    data.extend_from_slice(&alg.to_be_bytes());
                    data.extend_from_slice(&tpma.to_be_bytes());
                }
                0
            }
            x if x == narf_tpm::tpm2::TPM_CAP_ECC_CURVES => {
                // TPML_ECC_CURVE: NIST P-256, the one curve the
                // object core derives and signs with.
                data.extend_from_slice(&1u32.to_be_bytes());
                data.extend_from_slice(&narf_tpm::tpm2::TPM_ECC_NIST_P256.to_be_bytes());
                0
            }
            x if x == narf_tpm::tpm2::TPM_CAP_COMMANDS => {
                // TPML_CCA: one attribute word per 32 command
                // codes, indexed from TPM_CC_FIRST (0x11F). Four
                // words cover every code the core implements.
                const MODEL_COMMANDS: [u32; 11] = [
                    narf_tpm::tpm2::TPM_CC_STARTUP,
                    narf_tpm::tpm2::TPM_CC_SHUTDOWN,
                    narf_tpm::tpm2::TPM_CC_GET_CAPABILITY,
                    narf_tpm::tpm2::TPM_CC_GET_RANDOM,
                    narf_tpm::tpm2::TPM_CC_PCR_READ,
                    narf_tpm::tpm2::TPM_CC_PCR_EXTEND,
                    narf_tpm::tpm2::TPM_CC_CREATE_PRIMARY,
                    narf_tpm::tpm2::TPM_CC_EVICT_CONTROL,
                    narf_tpm::tpm2::TPM_CC_READ_PUBLIC,
                    narf_tpm::tpm2::TPM_CC_FLUSH_CONTEXT,
                    narf_tpm::tpm2::TPM_CC_QUOTE,
                ];
                let mut words = [0u32; 4];
                for cc in MODEL_COMMANDS {
                    let idx = (cc - 0x0000_011F) as usize;
                    words[idx / 32] |= 1 << (idx % 32);
                }
                data.extend_from_slice(&(words.len() as u32).to_be_bytes());
                for w in words {
                    data.extend_from_slice(&w.to_be_bytes());
                }
                0
            }
            x if x == narf_tpm::tpm2::TPM_CAP_HANDLES => {
                // TPML_HANDLE filtered by the property's
                // handle-type byte (Part 3 §30.2: the property is
                // the handle value to start from; handles of the
                // named type at or after it are reported): loaded
                // transient handles and persistent handles from
                // the object store (#945). A fresh model — and any
                // property naming a type the model never holds,
                // like the audit fixture's property 0 — reports
                // the empty list.
                let st = self.state.lock();
                let mut handles: Vec<u32> = Vec::new();
                for obj in &st.objects {
                    if obj.loaded {
                        handles.push(obj.handle);
                    }
                    if let Some(p) = obj.persistent {
                        handles.push(p);
                    }
                }
                handles.sort_unstable();
                let type_byte = property & 0xFF00_0000;
                let mut selected: Vec<u32> = handles
                    .into_iter()
                    .filter(|h| h & 0xFF00_0000 == type_byte && *h >= property)
                    .collect();
                if count > 0 && selected.len() > count {
                    selected.truncate(count);
                }
                data.extend_from_slice(&(selected.len() as u32).to_be_bytes());
                for h in selected {
                    data.extend_from_slice(&h.to_be_bytes());
                }
                0
            }
            _ => return err(RC_VALUE),
        };

        let mut body = Vec::new();
        body.push(more_data);
        body.extend_from_slice(&capability.to_be_bytes());
        body.extend_from_slice(&data);
        let mut out = alloc::vec![0u8; 10 + body.len()];
        out[0..2].copy_from_slice(&tag.to_be_bytes());
        out[2..6].copy_from_slice(&((10 + body.len()) as u32).to_be_bytes());
        out[10..].copy_from_slice(&body);
        out
    }

    // ── CRB front end ────────────────────────────────────────────

    /// Execute the command sitting in the host command buffer and
    /// leave the response in the host response buffer, fetching
    /// both through the addresses the host programmed — the CRB
    /// contract (PTP §6), not through fixture side channels.
    fn crb_execute_from_buffers(&self) {
        let (cmd_pa, cmd_size, rsp_pa, rsp_size) = {
            let st = self.state.lock();
            (
                ((st.get32(tpm::REG_CRB_CMD_HI) as u64) << 32)
                    | st.get32(tpm::REG_CRB_CMD_LO) as u64,
                st.get32(tpm::REG_CRB_CMD_SIZE) as usize,
                ((st.get32(tpm::REG_CRB_RSP_HI) as u64) << 32)
                    | st.get32(tpm::REG_CRB_RSP_LO) as u64,
                st.get32(tpm::REG_CRB_RSP_SIZE) as usize,
            )
        };
        if cmd_pa != self.cmd_mem as u64 || rsp_pa != self.rsp_mem as u64 {
            // The host programmed addresses this device cannot
            // resolve to its attached memory: a real device would
            // fetch from the wrong place and fail. Record it (the
            // fixture asserts this never happens) and answer
            // TPM_RC_FAILURE at the response address if that one
            // at least is ours.
            self.state.lock().bad_buffer_addr = true;
            if rsp_pa == self.rsp_mem as u64 {
                let mut resp = alloc::vec![0u8; 10];
                resp[0..2].copy_from_slice(&narf_tpm::tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
                resp[2..6].copy_from_slice(&10u32.to_be_bytes());
                resp[6..10].copy_from_slice(&RC_FAILURE.to_be_bytes());
                self.write_rsp(&resp, rsp_size);
            }
            return;
        }
        // The transfer length is the command's own header size,
        // bounded by the programmed buffer size.
        // SAFETY: `cmd_mem` is the fixture-owned buffer attached
        // at construction; reads stay inside the programmed size.
        let cmd = unsafe {
            let avail = cmd_size.min(self.cmd_mem_len);
            if avail < 10 {
                &[][..]
            } else {
                let declared = u32::from_be_bytes([
                    *self.cmd_mem.add(2),
                    *self.cmd_mem.add(3),
                    *self.cmd_mem.add(4),
                    *self.cmd_mem.add(5),
                ]) as usize;
                let n = declared.min(avail);
                core::slice::from_raw_parts(self.cmd_mem, n)
            }
        };
        let resp = self.execute(cmd);
        self.write_rsp(&resp, rsp_size);
    }

    fn write_rsp(&self, resp: &[u8], rsp_size: usize) {
        let n = resp.len().min(rsp_size).min(self.rsp_mem_len);
        // SAFETY: `rsp_mem` is the fixture-owned response buffer;
        // `n` is bounded by both the programmed size and its
        // allocation.
        unsafe {
            core::ptr::copy_nonoverlapping(resp.as_ptr(), self.rsp_mem, n);
        }
    }

    // ── TIS front end ────────────────────────────────────────────

    fn tis_sts(&self, st: &DeviceState) -> u8 {
        let mut s = 0;
        if st.tis_no_valid == 0 || st.tis_rx.is_empty() {
            s |= TIS_STS_VALID;
        }
        if st.tis_cmd_ready {
            // Set until the command's first byte (TIS §5.6).
            if st.tis_rx.is_empty() {
                s |= TIS_STS_CMD_READY;
            }
            // EXPECT follows the command's first byte and is there until
            // the last one, by the size in its header; a TPM that is
            // merely ready does not set it (TIS §5.6).
            let whole = st.tis_rx.get(2..6).is_some_and(|size| {
                let size = size.iter().fold(0usize, |n, b| (n << 8) | usize::from(*b));
                st.tis_rx.len() >= size
            });
            if st.tis_locality
                && st.tis_tx.is_empty()
                && !st.tis_rx.is_empty()
                && !whole
                && st.tis_lossy == 0
            {
                s |= TIS_STS_EXPECT;
            }
        }
        if st.tis_tx_pos < st.tis_tx.len() {
            s |= TIS_STS_DATA_AVAIL;
        }
        s
    }
}

impl CrbRegs for FakeTpmDevice {
    fn rd32(&self, offset: u64) -> u32 {
        let st = self.state.lock();
        if self.tis && offset == tpm::REG_TIS_STS {
            return u32::from(self.tis_sts(&st)) | (TIS_BURST_COUNT << 8);
        }
        st.get32(offset)
    }

    fn wr32(&self, offset: u64, value: u32) {
        let mut go = false;
        {
            let mut st = self.state.lock();
            st.set32(offset, value);
            match offset {
                x if x == tpm::REG_LOC_CTRL => {
                    // Locality grant: LOC_STATE.locAssigned follows
                    // a LOC_CTRL request (PTP §6.5); relinquish
                    // clears it (PTP §6.5.2 — the production
                    // submit path releases the locality after
                    // every command, #942).
                    if value & tpm::LOC_CTRL_REQ_ACCESS != 0 {
                        let cur = st.get32(tpm::REG_LOC_STATE);
                        st.set32(tpm::REG_LOC_STATE, cur | tpm::LOC_STATE_LOC_ASSIGNED);
                    }
                    if value & tpm::LOC_CTRL_RELINQUISH != 0 {
                        let cur = st.get32(tpm::REG_LOC_STATE);
                        st.set32(tpm::REG_LOC_STATE, cur & !tpm::LOC_STATE_LOC_ASSIGNED);
                    }
                }
                x if x == tpm::REG_CRB_CTRL_REQ => {
                    if value & CRB_CTRL_REQ_CMD_READY != 0 {
                        st.cmd_ready_seen = true;
                        // The TPM leaves idle for command-ready.
                        let cur = st.get32(tpm::REG_CRB_CTRL_STS);
                        st.set32(tpm::REG_CRB_CTRL_STS, cur & !CRB_CTRL_STS_TPM_IDLE);
                    }
                    if value & CRB_CTRL_REQ_GO_IDLE != 0 {
                        // The TPM returns to idle (PTP §6.5.2 —
                        // the production submit path writes
                        // go-idle after every command, #942).
                        let cur = st.get32(tpm::REG_CRB_CTRL_STS);
                        st.set32(tpm::REG_CRB_CTRL_STS, cur | CRB_CTRL_STS_TPM_IDLE);
                    }
                }
                x if x == tpm::REG_CRB_CTRL_START => {
                    if value & CRB_CTRL_START_GO != 0 {
                        st.go_count += 1;
                        go = true;
                    }
                }
                x if x == tpm::REG_CRB_CTRL_CANCEL => {
                    if value & 1 != 0 {
                        st.cancel_seen = true;
                        // The device aborts the in-flight command:
                        // START.GO clears without a response.
                        let cur = st.get32(tpm::REG_CRB_CTRL_START);
                        st.set32(tpm::REG_CRB_CTRL_START, cur & !CRB_CTRL_START_GO);
                    }
                }
                _ => {}
            }
        }
        if go {
            // Execute outside the state lock (execution takes the
            // lock itself), then clear GO — the self-clearing bit
            // is the completion signal the host polls.
            self.crb_execute_from_buffers();
            let mut st = self.state.lock();
            let cur = st.get32(tpm::REG_CRB_CTRL_START);
            st.set32(tpm::REG_CRB_CTRL_START, cur & !CRB_CTRL_START_GO);
        }
    }

    fn rd8(&self, offset: u64) -> u8 {
        let st = self.state.lock();
        if self.tis {
            match offset {
                x if x == tpm::REG_TIS_ACCESS => {
                    let mut v = TIS_ACCESS_VALID;
                    if st.tis_locality {
                        v |= TIS_ACCESS_ACTIVE;
                    }
                    return v;
                }
                x if x == tpm::REG_TIS_STS => return self.tis_sts(&st),
                x if x == tpm::REG_TIS_DATA_FIFO => {
                    // Served by `rd8_fifo`; see below.
                    drop(st);
                    return self.rd8_fifo();
                }
                _ => {}
            }
        }
        st.regs[offset as usize]
    }

    fn wr8(&self, offset: u64, value: u8) {
        let mut execute_tis = false;
        {
            let mut st = self.state.lock();
            if self.tis {
                match offset {
                    x if x == tpm::REG_TIS_ACCESS => {
                        if value & TIS_ACCESS_REQUEST_USE != 0 {
                            st.tis_locality = true;
                        }
                        if value & TIS_ACCESS_ACTIVE != 0 {
                            // Host releases the locality (TIS
                            // §5.6 step 7 — the production submit
                            // path relinquishes after every
                            // command, #942).
                            st.tis_locality = false;
                        }
                        return;
                    }
                    x if x == tpm::REG_TIS_STS => {
                        if value & TIS_STS_GO != 0 && st.tis_locality {
                            execute_tis = true;
                        }
                        if value & TIS_STS_CMD_READY != 0 {
                            // Host re-arms commandReady for the
                            // next command (and aborts any
                            // partially-written one).
                            st.tis_cmd_ready = true;
                            if !st.tis_rx.is_empty() {
                                st.tis_lossy = st.tis_lossy.saturating_sub(1);
                                st.tis_no_valid = st.tis_no_valid.saturating_sub(1);
                            }
                            st.tis_rx.clear();
                            st.tis_tx.clear();
                            st.tis_tx_pos = 0;
                        }
                        if execute_tis {
                            st.tis_cmd_ready = false;
                        }
                        // STS bits are device-owned; the write is
                        // not stored into the register file.
                        if !execute_tis {
                            return;
                        }
                    }
                    x if x == tpm::REG_TIS_DATA_FIFO => {
                        // Bytes are accepted only while the TPM is
                        // in commandReady with the locality granted
                        // (TIS §5.6); anything else is dropped by
                        // the device, and counted so the fixture
                        // can see the discipline failed.
                        if st.tis_locality && st.tis_cmd_ready && st.tis_tx.is_empty() {
                            st.tis_rx.push(value);
                        } else {
                            st.dropped_fifo_bytes += 1;
                        }
                        return;
                    }
                    _ => {}
                }
            }
            st.regs[offset as usize] = value;
        }
        if execute_tis {
            let cmd = {
                let mut st = self.state.lock();
                core::mem::take(&mut st.tis_rx)
            };
            let resp = self.execute(&cmd);
            let mut st = self.state.lock();
            st.tis_tx = resp;
            st.tis_tx_pos = 0;
        }
    }
}

impl FakeTpmDevice {
    fn rd8_fifo(&self) -> u8 {
        let mut st = self.state.lock();
        if st.tis_tx_pos < st.tis_tx.len() {
            let b = st.tis_tx[st.tis_tx_pos];
            st.tis_tx_pos += 1;
            b
        } else {
            0
        }
    }
}

// ── Fixtures ───────────────────────────────────────────────────────

fn smoke_tpm_fixture_sha256_fips_vectors() -> TestResult {
    // FIPS 180-4 vectors. This pins the model's copied SHA-256:
    // every PCR assertion below is only as good as this hash.
    let abc = sha256(b"abc");
    let want_abc: [u8; 32] = [
        0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22,
        0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00,
        0x15, 0xAD,
    ];
    if abc != want_abc {
        return TestResult::Fail("model sha256(\"abc\") != FIPS vector");
    }
    let empty = sha256(b"");
    let want_empty: [u8; 32] = [
        0xE3, 0xB0, 0xC4, 0x42, 0x98, 0xFC, 0x1C, 0x14, 0x9A, 0xFB, 0xF4, 0xC8, 0x99, 0x6F, 0xB9,
        0x24, 0x27, 0xAE, 0x41, 0xE4, 0x64, 0x9B, 0x93, 0x4C, 0xA4, 0x95, 0x99, 0x1B, 0x78, 0x52,
        0xB8, 0x55,
    ];
    if empty != want_empty {
        return TestResult::Fail("model sha256(\"\") != FIPS vector");
    }
    // The 56-byte FIPS message — exercises the padding boundary.
    let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let want: [u8; 32] = [
        0x24, 0x8D, 0x6A, 0x61, 0xD2, 0x06, 0x38, 0xB8, 0xE5, 0xC0, 0x26, 0x93, 0x0C, 0x3E, 0x60,
        0x39, 0xA3, 0x3C, 0xE4, 0x59, 0x64, 0xFF, 0x21, 0x67, 0xF6, 0xEC, 0xED, 0xD4, 0x19, 0xDB,
        0x06, 0xC1,
    ];
    if sha256(msg) != want {
        return TestResult::Fail("model sha256(56-byte) != FIPS vector");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-fixture",
    smoke_tpm_fixture_sha256_fips_vectors
);

/// Drive one CRB submit through the production seam against the
/// model, synchronously (the model is self-waking: it completes
/// inside the GO write, so the spin bridge never actually waits).
fn submit_crb_sync(
    dev: &FakeTpmDevice,
    cmd_ptr: *mut u8,
    rsp_ptr: *mut u8,
    cmd: &[u8],
) -> Result<Vec<u8>, tpm::TpmError> {
    narf_scheduler::block_on_spin(tpm::submit_crb_over(
        dev,
        tpm::SendBufPtr::new(cmd_ptr),
        4096,
        tpm::SendBufPtr::new(rsp_ptr),
        4096,
        cmd,
    ))
}

fn smoke_tpm_crb_submit_conversation() -> TestResult {
    use narf_tpm::commands::ResponseParser;
    use narf_tpm::types::TpmRc;

    let mut dev = FakeTpmDevice::crb();
    let mut cmd_mem = alloc::vec![0u8; 4096];
    let mut rsp_mem = alloc::vec![0u8; 4096];
    let cmd_ptr = cmd_mem.as_mut_ptr();
    let rsp_ptr = rsp_mem.as_mut_ptr();
    dev.attach_buffers(cmd_ptr, 4096, rsp_ptr, 4096);

    // Probe core over the model: identify + locality + host
    // buffer programming (the #973 seam, reused as the setup for
    // the submit conversation).
    if tpm::identify(&dev) != Ok(tpm::TpmKind::Crb) {
        return TestResult::Fail("model control area not identified as CRB");
    }
    if tpm::crb_acquire_and_program(
        &dev,
        cmd_ptr as u64,
        4096,
        rsp_ptr as u64,
        4096,
        narf_time::Deadline::after_ms(750),
    )
    .is_err()
    {
        return TestResult::Fail("CRB bring-up failed against the model");
    }

    let d1: [u8; 32] = [0x11; 32];
    let d2: [u8; 32] = [0x22; 32];
    let d3: [u8; 32] = [0x33; 32];

    // (1) A powered-on TPM that has not seen TPM2_Startup rejects
    // the extend with TPM_RC_INITIALIZE — and the rejection must
    // surface through the production response validation, not be
    // swallowed (the pre-#970 transport discarded responses
    // unread).
    let req = tpm::build_pcr_extend_request(4, &d1);
    let resp = match submit_crb_sync(&dev, cmd_ptr, rsp_ptr, &req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("pre-startup extend submit failed at transport"),
    };
    match tpm::validate_pcr_extend_response(&resp) {
        Err(HighLevelTpmError::Rc(TpmRc::Initialize)) => {}
        _ => return TestResult::Fail("pre-startup extend not rejected with TPM_RC_INITIALIZE"),
    }
    if dev.pcr(4) != [0u8; 32] {
        return TestResult::Fail("rejected extend mutated PCR 4");
    }

    // (2) Startup(CLEAR) through the production submit path.
    let startup = narf_tpm::tpm2::startup(narf_tpm::tpm2::TPM_SU_CLEAR);
    let resp = match submit_crb_sync(&dev, cmd_ptr, rsp_ptr, &startup) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("startup submit failed at transport"),
    };
    if ResponseParser::new(&resp).is_err() {
        return TestResult::Fail("startup response not a success frame");
    }

    // (3) The measured-boot extend now lands; validate + read
    // back through PCR_Read, checking the device state both via
    // the wire and directly.
    let req = tpm::build_pcr_extend_request(4, &d1);
    let resp = match submit_crb_sync(&dev, cmd_ptr, rsp_ptr, &req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("extend submit failed at transport"),
    };
    if tpm::validate_pcr_extend_response(&resp).is_err() {
        return TestResult::Fail("post-startup extend response not success");
    }
    let want1 = pcr_extend_value(&[0u8; 32], &d1);
    if dev.pcr(4) != want1 {
        return TestResult::Fail("device PCR 4 != extend(0, d1)");
    }
    let mut mask = [0u8; 3];
    mask[0] = 1 << 4;
    let read_req = narf_tpm::tpm2::pcr_read(narf_tpm::tpm2::TPM_ALG_SHA256, &mask);
    let resp = match submit_crb_sync(&dev, cmd_ptr, rsp_ptr, &read_req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("pcr_read submit failed at transport"),
    };
    let parser = match ResponseParser::new(&resp) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("pcr_read response not a success frame"),
    };
    match parser.parse_pcr_read() {
        Ok(v) if v == want1.to_vec() => {}
        _ => return TestResult::Fail("pcr_read value != device PCR 4"),
    }

    // (4) Extend chain: a second extend to PCR 4 composes over
    // the first; PCR 9 extends independently.
    let req = tpm::build_pcr_extend_request(4, &d2);
    if submit_crb_sync(&dev, cmd_ptr, rsp_ptr, &req).is_err() {
        return TestResult::Fail("second extend submit failed");
    }
    let req = tpm::build_pcr_extend_request(9, &d3);
    if submit_crb_sync(&dev, cmd_ptr, rsp_ptr, &req).is_err() {
        return TestResult::Fail("pcr 9 extend submit failed");
    }
    let want_chain = pcr_extend_value(&want1, &d2);
    if dev.pcr(4) != want_chain {
        return TestResult::Fail("device PCR 4 != extend chain");
    }
    if dev.pcr(9) != pcr_extend_value(&[0u8; 32], &d3) {
        return TestResult::Fail("device PCR 9 != extend(0, d3)");
    }

    // (5) GetRandom round-trips with correct framing.
    let req = narf_tpm::tpm2::get_random(16);
    let resp = match submit_crb_sync(&dev, cmd_ptr, rsp_ptr, &req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("get_random submit failed at transport"),
    };
    let parser = match ResponseParser::new(&resp) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("get_random response not a success frame"),
    };
    match parser.parse_get_random() {
        Ok(v) if v.len() == 16 => {}
        _ => return TestResult::Fail("get_random did not return 16 framed bytes"),
    }

    // (6) Discipline observations: every submit requested
    // CMD_READY first, kicked GO exactly once per command, and
    // the device never saw a buffer address it could not resolve.
    if !dev.cmd_ready_seen() {
        return TestResult::Fail("submit never requested CMD_READY");
    }
    if dev.go_count() != 7 {
        return TestResult::Fail("GO count != number of submitted commands");
    }
    if dev.bad_buffer_addr() {
        return TestResult::Fail("device saw an unresolvable buffer address");
    }

    // (7) Per-command release (#942): after the last submit the
    // device is back in idle and the locality is released. The
    // conversation above already proves the next submit
    // re-acquires it at its head (seven submits, one GO each).
    if !dev.ctrl_idle() {
        return TestResult::Fail("device not idle after the conversation");
    }
    if dev.loc_assigned() {
        return TestResult::Fail("locality still assigned after the conversation");
    }
    let _ = (cmd_mem, rsp_mem);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-crb-conversation",
    smoke_tpm_crb_submit_conversation
);

fn smoke_tpm_tis_submit_conversation() -> TestResult {
    use narf_tpm::commands::ResponseParser;

    let dev = FakeTpmDevice::tis();
    if tpm::identify(&dev) != Ok(tpm::TpmKind::Tis) {
        return TestResult::Fail("model register block not identified as TIS");
    }

    // The first-command conversation, end to end over the
    // production TIS path: locality request → FIFO bytes under
    // EXPECT → GO → DATA_AVAIL drain → locality release. A
    // powered-on TPM presents commandReady set, so this
    // conversation is well-formed.
    //
    // The conversation deliberately stops at one command. The
    // model enforces the TIS commandReady discipline (TIS
    // v1.21 §5.6; the flow `drivers/tpm/src/tis.rs` documents as
    // step 2 of every command, and Linux's `tpm_tis_ready`
    // implements): the TPM clears commandReady when it takes a
    // command at GO, FIFO writes outside the ready state are
    // dropped, and the host must write STS.commandReady to
    // re-enter the ready state. The multi-command TIS
    // conversation is the lifecycle lane's acceptance test
    // (#942) for that discipline, and this model serves it.
    let startup = narf_tpm::tpm2::startup(narf_tpm::tpm2::TPM_SU_CLEAR);
    let resp = match narf_scheduler::block_on_spin(tpm::submit_tis_over(&dev, &startup)) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("TIS startup submit failed at transport"),
    };
    if ResponseParser::new(&resp).is_err() {
        return TestResult::Fail("TIS startup response not a success frame");
    }
    if !dev.is_started() {
        return TestResult::Fail("device did not execute the startup command");
    }

    // Locality discipline held for the whole conversation: the
    // device accepted every FIFO byte (none arrived without the
    // locality granted / commandReady state the model requires).
    if dev.dropped_fifo_bytes() != 0 {
        return TestResult::Fail("device dropped FIFO bytes during the conversation");
    }
    // ...and the locality was released after the command (#942).
    if dev.tis_locality() {
        return TestResult::Fail("TIS locality still held after the command");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-tis-conversation",
    smoke_tpm_tis_submit_conversation
);

/// A command that the chip never ends runs to its 5 s limit, is
/// cancelled and reported, and the chip is released (#942). The chip
/// may take a while over the cancel: the next command waits for that,
/// and then gets its own answer.
fn smoke_tpm_crb_submit_wedged_device_cancels() -> TestResult {
    let Some(chip) = slow_chip() else {
        return TestResult::Fail("CRB model did not start");
    };
    let regs = &chip.regs;
    let ops = tpm::ChipOps::new();
    regs.stuck.store(SlowRegs::NEVER, Ordering::SeqCst);
    let cmd = narf_tpm::tpm2::get_random(8);
    let resp = narf_scheduler::block_on_spin(ops.submit(regs, chip.wire, &cmd));
    if resp != Err(tpm::TpmError::BusyTimeout) {
        return TestResult::Fail("wedged device did not produce BusyTimeout");
    }
    if !regs.dev.cancel_seen() {
        return TestResult::Fail("production submit did not CANCEL the wedged command");
    }
    if regs.dev.loc_assigned() {
        return TestResult::Fail("wedged submit left the locality assigned");
    }
    if !regs.dev.ctrl_idle() {
        return TestResult::Fail("wedged submit left the device out of idle");
    }
    let cmd = narf_tpm::tpm2::get_random(24);
    let resp = narf_scheduler::block_on_spin(ops.submit(regs, chip.wire, &cmd));
    if regs.mixed.load(Ordering::SeqCst) {
        return TestResult::Fail("the next command went out before the cancel was through");
    }
    if !answers_random(&resp, 24) {
        return TestResult::Fail("the next command did not get its own answer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-crb-wedge",
    smoke_tpm_crb_submit_wedged_device_cancels
);

// ── Boot-path composition: discovery → probe → registry → PCR ──────

/// A `TpmDevice` over the model, composed from the same
/// production pieces `Tpm`'s trait implementation composes
/// (canonical frame builders, the register-level submit seam,
/// the production response validation) — the production struct
/// itself cannot be constructed over a register model, because
/// `Tpm::probe` owns an ioremap'd window. What this adapter
/// stands in for is exactly that ownership glue; everything below
/// it (frames, submit discipline, validation) is production code.
struct ModelDevice {
    dev: Arc<FakeTpmDevice>,
    cmd_ptr: *mut u8,
    rsp_ptr: *mut u8,
    /// Which production submit seam `submit_raw` drives: `false`
    /// for CRB (the buffer pointers are live), `true` for TIS (the
    /// pointers are unused — TIS moves bytes through the FIFO
    /// registers, not host buffers).
    tis: bool,
}

// SAFETY: `FakeTpmDevice` is Send + Sync; the buffer pointers
// address fixture-owned memory that outlives the adapter.
unsafe impl Send for ModelDevice {}
// SAFETY: the same argument as the `Send` impl above — the
// adapter's shared state is the `Arc<FakeTpmDevice>` and the
// two set-once buffer pointers.
unsafe impl Sync for ModelDevice {}

fn map_transport_err(e: tpm::TpmError) -> HighLevelTpmError {
    // The same mapping `Tpm::submit_raw` applies.
    match e {
        tpm::TpmError::NotPresent => HighLevelTpmError::NotPresent,
        tpm::TpmError::LocalityTimeout => HighLevelTpmError::LocalityTimeout,
        tpm::TpmError::BusyTimeout => HighLevelTpmError::BusyTimeout,
        tpm::TpmError::NoCommandBuffer => HighLevelTpmError::NoCommandBuffer,
        tpm::TpmError::BufferAlloc | tpm::TpmError::Io => HighLevelTpmError::HardwareError,
        tpm::TpmError::BadResponse => HighLevelTpmError::BadResponse,
    }
}

#[async_trait]
impl TpmDevice for ModelDevice {
    fn get_info(&self) -> TpmInfo {
        // Mirrors the production transport's unqueried defaults
        // (#941): the adapter does not run the probe-time
        // `query_info` — fixtures that need the live identity call
        // `query_info` on the adapter explicitly.
        TpmInfo {
            manufacturer: 0,
            version: 2,
            spec_level: 159,
        }
    }

    async fn submit_raw(&self, cmd: &[u8]) -> Result<Vec<u8>, HighLevelTpmError> {
        if self.tis {
            return tpm::submit_tis_over(self.dev.as_ref(), cmd)
                .await
                .map_err(map_transport_err);
        }
        tpm::submit_crb_over(
            self.dev.as_ref(),
            tpm::SendBufPtr::new(self.cmd_ptr),
            4096,
            tpm::SendBufPtr::new(self.rsp_ptr),
            4096,
            cmd,
        )
        .await
        .map_err(map_transport_err)
    }

    async fn get_random(&self, bytes: u16) -> Result<Vec<u8>, HighLevelTpmError> {
        let req = narf_tpm::tpm2::get_random(bytes);
        let resp = self.submit_raw(&req).await?;
        if resp.len() < 12 {
            return Err(HighLevelTpmError::BadResponse);
        }
        let n = u16::from_be_bytes([resp[10], resp[11]]) as usize;
        if 12 + n > resp.len() {
            return Err(HighLevelTpmError::BadResponse);
        }
        Ok(resp[12..12 + n].to_vec())
    }

    async fn extend_pcr(&self, pcr: u32, digest: &[u8]) -> Result<(), HighLevelTpmError> {
        let req = tpm::build_pcr_extend_request(pcr, digest);
        let resp = self.submit_raw(&req).await?;
        tpm::validate_pcr_extend_response(&resp)
    }

    async fn read_pcr(&self, pcr: u32) -> Result<Vec<u8>, HighLevelTpmError> {
        let mut mask = [0u8; 3];
        if pcr < 24 {
            mask[(pcr / 8) as usize] |= 1 << (pcr % 8);
        }
        let req = narf_tpm::tpm2::pcr_read(narf_tpm::tpm2::TPM_ALG_SHA256, &mask);
        let resp = self.submit_raw(&req).await?;
        // Same structural parse production uses (Part 3 §22.6);
        // this adapter once carried its own tail-read copy (#1065).
        let parser = narf_tpm::commands::ResponseParser::new(&resp)?;
        parser.parse_pcr_read()
    }
}

fn sdt_checksum(buf: &mut [u8]) {
    buf[9] = 0;
    let sum: u8 = buf.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    buf[9] = 0u8.wrapping_sub(sum);
}

/// A synthetic TPM2 ACPI table (SDT header + platform class,
/// control-area address, start method), per the TCG ACPI spec —
/// the table `discovered_base` reads through `narf_acpi`.
fn build_tpm2_table(control_addr: u64, start_method: u32) -> Vec<u8> {
    let mut t = alloc::vec![0u8; 52];
    t[0..4].copy_from_slice(b"TPM2");
    t[4..8].copy_from_slice(&52u32.to_le_bytes());
    t[8] = 1; // revision
    t[10..16].copy_from_slice(b"NARFCO");
    t[16..24].copy_from_slice(b"NARFTBL_");
    // platform_class (36..38) = 0 (client); reserved (38..40).
    t[40..48].copy_from_slice(&control_addr.to_le_bytes());
    t[48..52].copy_from_slice(&start_method.to_le_bytes());
    sdt_checksum(&mut t);
    t
}

fn build_xsdt(table_phys: u64) -> Vec<u8> {
    let mut x = alloc::vec![0u8; 44];
    x[0..4].copy_from_slice(b"XSDT");
    x[4..8].copy_from_slice(&44u32.to_le_bytes());
    x[8] = 1;
    x[10..16].copy_from_slice(b"NARFCO");
    x[16..24].copy_from_slice(b"NARFTBL_");
    x[36..44].copy_from_slice(&table_phys.to_le_bytes());
    sdt_checksum(&mut x);
    x
}

/// A synthetic ACPI table copied into its own frame. The parser reads table
/// pointers as physical addresses bounded by the mapped window
/// (`check_table_window`), so a heap pointer, which is virtual, is rejected.
/// Freed on drop.
struct TableFrame(narf_memory::frame::PhysFrame);

impl TableFrame {
    fn new(bytes: &[u8]) -> Option<Self> {
        let frame = TableFrame(narf_memory::frame::alloc_frame().ok()?);
        frame.write(bytes);
        Some(frame)
    }

    fn write(&self, bytes: &[u8]) {
        assert!(bytes.len() <= 4096, "synthetic table larger than a frame");
        // SAFETY: the frame is exclusively owned and reached through the
        // direct map; the copy is at most one frame long.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                self.0.start_address().kernel_mut_ptr::<u8>(),
                bytes.len(),
            );
        }
    }

    fn phys(&self) -> u64 {
        self.0.start_address().raw()
    }
}

impl Drop for TableFrame {
    fn drop(&mut self) {
        narf_memory::frame::free_frame(self.0);
    }
}

fn build_rsdp(xsdt_phys: u64) -> [u8; 36] {
    let mut r = [0u8; 36];
    r[0..8].copy_from_slice(b"RSD PTR ");
    r[15] = 2; // revision >= 2 → XSDT
    r[24..32].copy_from_slice(&xsdt_phys.to_le_bytes());
    let sum: u8 = r[..20].iter().fold(0u8, |a, b| a.wrapping_add(*b));
    r[8] = 0u8.wrapping_sub(sum);
    r
}

fn smoke_tpm_discovery_to_registry_conversation() -> TestResult {
    use narf_tpm::types::TpmRc;

    // Hygiene: ACPI TPM2 state and the registry are globals.
    // Reset on entry AND exit so no synthetic control-area
    // address or model device leaks into later fixtures.
    narf_acpi::__reset_tpm2_for_test();
    narf_tpm::registry::__reset_for_test();

    // The address firmware "publishes" for the model device.
    // (A token address: the fixture drives the model itself for
    // the window at that address, the same substitution the
    // probe-core fixtures make.)
    let model_addr: u64 = 0xD000_0000;
    let mut table = build_tpm2_table(model_addr, 7);
    let (Some(table_frame), Some(xsdt_frame), Some(rsdp_frame)) = (
        TableFrame::new(&table),
        TableFrame::new(&[]),
        TableFrame::new(&[]),
    ) else {
        return TestResult::Fail("no frames for the synthetic ACPI tables");
    };
    xsdt_frame.write(&build_xsdt(table_frame.phys()));
    rsdp_frame.write(&build_rsdp(xsdt_frame.phys()));
    let rsdp_phys = narf_memory::PhysAddr::new(rsdp_frame.phys());

    let cleanup = |msg: &'static str| -> TestResult {
        narf_acpi::__reset_tpm2_for_test();
        narf_tpm::registry::__reset_for_test();
        TestResult::Fail(msg)
    };

    // Parser → info: the full RSDP → XSDT → TPM2 chain, driven
    // through the production parser (the composition the audit
    // found had no fixture: the parser had a body-decode smoke,
    // the chain and its consumer had none).
    // SAFETY: the chain lives in frames kept alive for the whole
    // fixture; the parser reads them through the direct map, as the
    // acpi crate's own synthetic fixtures do.
    if unsafe { narf_acpi::parse_tpm2(rsdp_phys) }.is_err() {
        return cleanup("synthetic TPM2 chain did not parse");
    }
    match narf_acpi::tpm2_info() {
        Some(info) if info.control_area_addr == model_addr && info.start_method == 7 => {}
        _ => return cleanup("tpm2_info does not reflect the synthetic table"),
    }

    // Discovery decision: start method 7 (CRB) publishes the
    // control area; method 11 (ARM SMC) has no transport in-tree
    // and must NOT be probed as MMIO.
    match tpm::discovered_base() {
        Some(a) if a == model_addr => {}
        _ => return cleanup("discovered_base did not return the table's control area"),
    }
    table[48..52].copy_from_slice(&11u32.to_le_bytes());
    sdt_checksum(&mut table);
    table_frame.write(&table);
    // SAFETY: as above; re-parse overwrites the TPM2 state.
    if unsafe { narf_acpi::parse_tpm2(rsdp_phys) }.is_err() {
        return cleanup("re-parse of the method-11 table failed");
    }
    if tpm::discovered_base().is_some() {
        return cleanup("start method 11 (ARM SMC) was offered as an MMIO base");
    }
    table[48..52].copy_from_slice(&7u32.to_le_bytes());
    sdt_checksum(&mut table);
    table_frame.write(&table);
    // SAFETY: as above.
    if unsafe { narf_acpi::parse_tpm2(rsdp_phys) }.is_err() {
        return cleanup("re-parse of the method-7 table failed");
    }
    if tpm::discovered_base() != Some(model_addr) {
        return cleanup("discovered_base lost the control area after re-parse");
    }

    // Probe core at the discovered base (the model stands in for
    // the window there), then the composition `try_init_default`
    // performs on success: register the device.
    let mut dev = FakeTpmDevice::crb();
    let mut cmd_mem = alloc::vec![0u8; 4096];
    let mut rsp_mem = alloc::vec![0u8; 4096];
    let cmd_ptr = cmd_mem.as_mut_ptr();
    let rsp_ptr = rsp_mem.as_mut_ptr();
    dev.attach_buffers(cmd_ptr, 4096, rsp_ptr, 4096);
    let dev = Arc::new(dev);
    if tpm::identify(dev.as_ref()) != Ok(tpm::TpmKind::Crb) {
        return cleanup("device at the discovered base not identified as CRB");
    }
    if tpm::crb_acquire_and_program(
        dev.as_ref(),
        cmd_ptr as u64,
        4096,
        rsp_ptr as u64,
        4096,
        narf_time::Deadline::after_ms(750),
    )
    .is_err()
    {
        return cleanup("CRB bring-up failed at the discovered base");
    }
    let adapter = Arc::new(ModelDevice {
        dev: dev.clone(),
        cmd_ptr,
        rsp_ptr,
        tis: false,
    });
    narf_tpm::registry::register(adapter.clone());
    if narf_tpm::registry::list().len() != 1 {
        return cleanup("registered device not visible in the registry");
    }

    // The measured-boot conversation, dispatched through the
    // registry exactly as `frame::measure` dispatches it
    // (registry::list().first() → extend_pcr):
    //   1. an extend before Startup is rejected TPM_RC_INITIALIZE
    //      and the rejection propagates to the caller;
    //   2. Startup through the registered device's raw path;
    //   3. the extend lands — PCR state advances by the formula;
    //   4. read-back through the registry handle matches.
    let digest: [u8; 32] = [0x42; 32];
    let stages = Arc::new(IrqSafeSpinLock::new([false; 4]));
    let stages_in = stages.clone();
    narf_scheduler::__reset_queues_for_test();
    narf_scheduler::spawn(async move {
        let mut s = [false; 4];
        let handle = narf_tpm::registry::list().first().cloned();
        if let Some(dev) = handle {
            s[0] = matches!(
                dev.extend_pcr(4, &digest).await,
                Err(HighLevelTpmError::Rc(TpmRc::Initialize))
            );
            let startup = narf_tpm::tpm2::startup(narf_tpm::tpm2::TPM_SU_CLEAR);
            s[1] = matches!(dev.submit_raw(&startup).await, Ok(resp) if resp.len() == 10);
            s[2] = dev.extend_pcr(4, &digest).await.is_ok();
            let want = pcr_extend_value(&[0u8; 32], &digest);
            s[3] = matches!(dev.read_pcr(4).await, Ok(v) if v == want.to_vec());
        }
        *stages_in.lock() = s;
    });
    narf_scheduler::run_until_empty();
    let stages = *stages.lock();
    let pcr_ok = dev.pcr(4) == pcr_extend_value(&[0u8; 32], &digest);
    narf_acpi::__reset_tpm2_for_test();
    narf_tpm::registry::__reset_for_test();
    let _ = (table, cmd_mem, rsp_mem);
    drop((table_frame, xsdt_frame, rsdp_frame));
    if stages != [true; 4] {
        return TestResult::Fail("boot conversation stage failed (see stage order in source)");
    }
    if !pcr_ok {
        return TestResult::Fail("device PCR 4 != extend(0, digest) after the conversation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-discovery",
    smoke_tpm_discovery_to_registry_conversation
);

// ── Lifecycle lane (#942): commandReady + probe→Startup→extend ────

fn smoke_tpm_tis_multi_command_conversation() -> TestResult {
    use narf_tpm::types::TpmRc;

    let dev = Arc::new(FakeTpmDevice::tis());
    if tpm::identify(dev.as_ref()) != Ok(tpm::TpmKind::Tis) {
        return TestResult::Fail("model register block not identified as TIS");
    }
    // The multi-command TIS conversation the keystone deferred,
    // run through the trait over the production TIS submit path.
    // Commands after the first are the acceptance test for the
    // commandReady assertion in `submit_tis_over`: the model
    // enforces the spec discipline (clears commandReady at GO,
    // drops FIFO bytes written outside the ready state), so a
    // missing re-assertion surfaces as dropped bytes and a stuck
    // command — TPM_RC_SIZE from executing an empty FIFO —
    // exactly as on spec-shaped silicon.
    let adapter: Arc<dyn TpmDevice> = Arc::new(ModelDevice {
        dev: dev.clone(),
        cmd_ptr: core::ptr::null_mut(),
        rsp_ptr: core::ptr::null_mut(),
        tis: true,
    });
    let digest1: [u8; 32] = [0x11; 32];
    let digest2: [u8; 32] = [0x22; 32];
    let stages = Arc::new(IrqSafeSpinLock::new([false; 6]));
    let stages_in = stages.clone();
    narf_scheduler::__reset_queues_for_test();
    narf_scheduler::spawn(async move {
        let mut s = [false; 6];
        // 1. Pre-Startup extend is rejected TPM_RC_INITIALIZE.
        s[0] = matches!(
            adapter.extend_pcr(4, &digest1).await,
            Err(HighLevelTpmError::Rc(TpmRc::Initialize))
        );
        // 2. The trait's lifecycle call starts the device.
        s[1] = adapter.startup(narf_tpm::StartupType::Clear).await.is_ok();
        // 3. A second Startup(CLEAR) — the call the production
        //    probe submits on a firmware-started machine — is
        //    folded to success by the already-started policy.
        s[2] = adapter.startup(narf_tpm::StartupType::Clear).await.is_ok();
        // 4. The extend lands; the device chain advances.
        s[3] = adapter.extend_pcr(4, &digest1).await.is_ok();
        // 5. Read-back matches the chain so far.
        let after1 = pcr_extend_value(&[0u8; 32], &digest1);
        s[4] = matches!(adapter.read_pcr(4).await, Ok(v) if v == after1.to_vec());
        // 6. A further extend composes the chain across the whole
        //    conversation (seven submits in total).
        s[5] = adapter.extend_pcr(4, &digest2).await.is_ok();
        *stages_in.lock() = s;
    });
    narf_scheduler::run_until_empty();
    let stages = *stages.lock();
    if let Some(stage) = stages.iter().position(|passed| !passed) {
        return TestResult::Fail(
            [
                "TIS pre-Startup PCR_Extend did not return Initialize",
                "TIS Startup(CLEAR) failed",
                "TIS repeated Startup(CLEAR) was not folded to success",
                "TIS first authenticated PCR_Extend failed",
                "TIS PCR read-back did not match the first extend",
                "TIS second authenticated PCR_Extend failed",
            ][stage],
        );
    }
    let after1 = pcr_extend_value(&[0u8; 32], &digest1);
    if dev.pcr(4) != pcr_extend_value(&after1, &digest2) {
        return TestResult::Fail("device PCR 4 chain does not match the conversation");
    }
    // The discipline held for every command: no FIFO byte was
    // dropped anywhere in the conversation.
    if dev.dropped_fifo_bytes() != 0 {
        return TestResult::Fail("device dropped FIFO bytes — commandReady discipline missing");
    }
    // ...and the locality was released after the last command
    // (#942): the conversation holds no locality across
    // commands, so a peer locality could be granted between
    // submits — and the seven submits above already prove the
    // next command re-requests it.
    if dev.tis_locality() {
        return TestResult::Fail("TIS locality still held after the conversation");
    }
    if !dev.is_started() {
        return TestResult::Fail("device not started after the conversation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-tis-multi",
    smoke_tpm_tis_multi_command_conversation
);

fn smoke_tpm_probe_startup_extend_conversation() -> TestResult {
    use narf_tpm::types::TpmRc;

    // The boot-path lifecycle conversation: the composition
    // `try_init_default` performs on real silicon — device,
    // registry publication, registry dispatch — with the
    // lifecycle edges this lane adds: the registered handle is
    // started through the trait's `startup`, the call the
    // production probe now makes between probe and registration,
    // self-tested through the trait's `self_test`, the call the
    // probe makes after Startup and before the first extend is
    // dispatched. The keystone's discovery fixture covers the same
    // composition with Startup submitted as a hand-built raw
    // frame; this one pins the trait surface production actually
    // uses.
    let mut dev = FakeTpmDevice::crb();
    let mut cmd_mem = alloc::vec![0u8; 4096];
    let mut rsp_mem = alloc::vec![0u8; 4096];
    let cmd_ptr = cmd_mem.as_mut_ptr();
    let rsp_ptr = rsp_mem.as_mut_ptr();
    dev.attach_buffers(cmd_ptr, 4096, rsp_ptr, 4096);
    let dev = Arc::new(dev);
    if tpm::crb_acquire_and_program(
        dev.as_ref(),
        cmd_ptr as u64,
        4096,
        rsp_ptr as u64,
        4096,
        narf_time::Deadline::after_ms(750),
    )
    .is_err()
    {
        return TestResult::Fail("CRB bring-up failed against the model");
    }
    narf_tpm::registry::__reset_for_test();
    let adapter: Arc<dyn TpmDevice> = Arc::new(ModelDevice {
        dev: dev.clone(),
        cmd_ptr,
        rsp_ptr,
        tis: false,
    });
    narf_tpm::registry::register(adapter);
    let digest: [u8; 32] = [0x5A; 32];
    let stages = Arc::new(IrqSafeSpinLock::new([false; 5]));
    let stages_in = stages.clone();
    narf_scheduler::__reset_queues_for_test();
    narf_scheduler::spawn(async move {
        let mut s = [false; 5];
        if let Some(handle) = narf_tpm::registry::list().first().cloned() {
            // 1. Before Startup, the registry dispatch is
            //    rejected exactly as `frame::measure` observes it.
            s[0] = matches!(
                handle.extend_pcr(4, &digest).await,
                Err(HighLevelTpmError::Rc(TpmRc::Initialize))
            );
            // 2. The lifecycle call.
            s[1] = handle.startup(narf_tpm::StartupType::Clear).await.is_ok();
            // 3. The self-test call (#942): the incremental form
            //    the production probe submits after Startup.
            s[2] = handle.self_test(false).await.is_ok();
            // 4. The extend now lands.
            s[3] = handle.extend_pcr(4, &digest).await.is_ok();
            // 5. Read-back through the registry handle matches the
            //    device-side chain.
            let want = pcr_extend_value(&[0u8; 32], &digest);
            s[4] = matches!(handle.read_pcr(4).await, Ok(v) if v == want.to_vec());
        }
        *stages_in.lock() = s;
    });
    narf_scheduler::run_until_empty();
    let stages = *stages.lock();
    let started = dev.is_started();
    let pcr_ok = dev.pcr(4) == pcr_extend_value(&[0u8; 32], &digest);
    narf_tpm::registry::__reset_for_test();
    let _ = (cmd_mem, rsp_mem);
    if stages != [true; 5] {
        return TestResult::Fail("probe/startup/extend stage failed (see stage order in source)");
    }
    if !started || !pcr_ok {
        return TestResult::Fail("device state does not reflect the conversation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-startup",
    smoke_tpm_probe_startup_extend_conversation
);

/// Self-test conversation (#942, Part 3 §9.5) through the trait
/// over the production CRB submit path: the pre-Startup gate, the
/// incremental and full forms, and the failure-mode answer — the
/// three behaviours the production probe depends on when it
/// self-tests after Startup and refuses to register a device
/// that fails.
fn smoke_tpm_self_test_conversation() -> TestResult {
    use narf_tpm::types::TpmRc;

    let mut dev = FakeTpmDevice::crb();
    let mut cmd_mem = alloc::vec![0u8; 4096];
    let mut rsp_mem = alloc::vec![0u8; 4096];
    let cmd_ptr = cmd_mem.as_mut_ptr();
    let rsp_ptr = rsp_mem.as_mut_ptr();
    dev.attach_buffers(cmd_ptr, 4096, rsp_ptr, 4096);
    let dev = Arc::new(dev);
    if tpm::crb_acquire_and_program(
        dev.as_ref(),
        cmd_ptr as u64,
        4096,
        rsp_ptr as u64,
        4096,
        narf_time::Deadline::after_ms(750),
    )
    .is_err()
    {
        return TestResult::Fail("CRB bring-up failed against the model");
    }
    let adapter: Arc<dyn TpmDevice> = Arc::new(ModelDevice {
        dev: dev.clone(),
        cmd_ptr,
        rsp_ptr,
        tis: false,
    });
    let stages = Arc::new(IrqSafeSpinLock::new([false; 6]));
    let stages_in = stages.clone();
    let dev_in = dev.clone();
    narf_scheduler::__reset_queues_for_test();
    narf_scheduler::spawn(async move {
        let mut s = [false; 6];
        // 1. Before Startup, SelfTest is gated like every other
        //    command.
        s[0] = matches!(
            adapter.self_test(false).await,
            Err(HighLevelTpmError::Rc(TpmRc::Initialize))
        );
        // 2. Startup.
        s[1] = adapter.startup(narf_tpm::StartupType::Clear).await.is_ok();
        // 3. Incremental SelfTest — the form the probe submits.
        s[2] = adapter.self_test(false).await.is_ok();
        // 4. Full SelfTest.
        s[3] = adapter.self_test(true).await.is_ok();
        // 5. Failure mode answers TPM_RC_FAILURE, surfaced as
        //    the typed Rc — the answer the probe refuses to
        //    register on.
        dev_in.set_self_test_failure(true);
        s[4] = matches!(
            adapter.self_test(false).await,
            Err(HighLevelTpmError::Rc(TpmRc::Failure))
        );
        // 6. Leaving failure mode restores the success path.
        dev_in.set_self_test_failure(false);
        s[5] = adapter.self_test(false).await.is_ok();
        *stages_in.lock() = s;
    });
    narf_scheduler::run_until_empty();
    let stages = *stages.lock();
    let done = dev.self_test_done();
    let _ = (cmd_mem, rsp_mem);
    if stages != [true; 6] {
        return TestResult::Fail("self-test stage failed (see stage order in source)");
    }
    if !done {
        return TestResult::Fail("device did not record the self-test");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-self-test",
    smoke_tpm_self_test_conversation
);

/// Teardown conversation (#942): the platform shutdown hook's
/// device half, driven through the same trait surface —
///
///   1. Startup + SelfTest, the probe's order;
///   2. `shutdown(CLEAR)`, the teardown form the hook submits
///      (Shutdown(STATE) belongs to the chip's suspend callback);
///   3. after Shutdown the device refuses commands with
///      TPM_RC_INITIALIZE and is no longer started;
///   4. `registry::unregister` removes exactly that device, and
///      a second removal is a no-op.
///
/// The hook's Shutdown under the chip's mutex is covered by
/// `smoke_tpm_suspend_and_shutdown_take_the_chip`. Its remaining
/// halves — the singleton take and the devfs unregisters — have no
/// fixture seam (the singleton is real MMIO), so they are covered by
/// the `devfs_bridge` unregisters' own tests and the registry test in
/// `narf_tpm`, not here.
fn smoke_tpm_teardown_conversation() -> TestResult {
    use narf_tpm::types::TpmRc;

    narf_tpm::registry::__reset_for_test();
    let mut dev = FakeTpmDevice::crb();
    let mut cmd_mem = alloc::vec![0u8; 4096];
    let mut rsp_mem = alloc::vec![0u8; 4096];
    let cmd_ptr = cmd_mem.as_mut_ptr();
    let rsp_ptr = rsp_mem.as_mut_ptr();
    dev.attach_buffers(cmd_ptr, 4096, rsp_ptr, 4096);
    let dev = Arc::new(dev);
    if tpm::crb_acquire_and_program(
        dev.as_ref(),
        cmd_ptr as u64,
        4096,
        rsp_ptr as u64,
        4096,
        narf_time::Deadline::after_ms(750),
    )
    .is_err()
    {
        narf_tpm::registry::__reset_for_test();
        return TestResult::Fail("CRB bring-up failed against the model");
    }
    let adapter: Arc<dyn TpmDevice> = Arc::new(ModelDevice {
        dev: dev.clone(),
        cmd_ptr,
        rsp_ptr,
        tis: false,
    });
    narf_tpm::registry::register(adapter.clone());
    let digest: [u8; 32] = [0x5A; 32];
    let stages = Arc::new(IrqSafeSpinLock::new([false; 5]));
    let stages_in = stages.clone();
    narf_scheduler::__reset_queues_for_test();
    narf_scheduler::spawn(async move {
        let mut s = [false; 5];
        if let Some(handle) = narf_tpm::registry::list().first().cloned() {
            s[0] = handle.startup(narf_tpm::StartupType::Clear).await.is_ok();
            s[1] = handle.self_test(false).await.is_ok();
            // The teardown Shutdown: CLEAR discards state.
            s[2] = handle.shutdown(narf_tpm::StartupType::Clear).await.is_ok();
            // After Shutdown the device refuses commands until
            // the next Startup, exactly as after a power loss.
            s[3] = matches!(
                handle.extend_pcr(4, &digest).await,
                Err(HighLevelTpmError::Rc(TpmRc::Initialize))
            );
            // ...and a fresh Startup brings it back, proving the
            // Shutdown was orderly rather than a wedge.
            s[4] = handle.startup(narf_tpm::StartupType::Clear).await.is_ok();
        }
        *stages_in.lock() = s;
    });
    narf_scheduler::run_until_empty();
    let stages = *stages.lock();
    if stages != [true; 5] {
        narf_tpm::registry::__reset_for_test();
        return TestResult::Fail("teardown stage failed (see stage order in source)");
    }
    // Unregister removes exactly this device; a second removal
    // is a no-op false; the registry is empty afterwards.
    if !narf_tpm::registry::unregister(&adapter) {
        narf_tpm::registry::__reset_for_test();
        return TestResult::Fail("unregister did not remove the device");
    }
    if narf_tpm::registry::unregister(&adapter) {
        narf_tpm::registry::__reset_for_test();
        return TestResult::Fail("second unregister reported removing the device");
    }
    if !narf_tpm::registry::list().is_empty() {
        narf_tpm::registry::__reset_for_test();
        return TestResult::Fail("registry not empty after teardown unregister");
    }
    narf_tpm::registry::__reset_for_test();
    let _ = (cmd_mem, rsp_mem);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-teardown",
    smoke_tpm_teardown_conversation
);

// ── Userspace publication (#940): devfs + sysfs over the model ────

/// #941: TPM2_GetCapability against the model — the command the
/// keystone deliberately left unimplemented until the command-set
/// lane grew it. The conversation runs over the CRB register
/// front end through the production submit seam: the trait's
/// `query_info` maps the model's property page, and the raw
/// capability pages (PCRS / ALGS / COMMANDS / HANDLES, paging,
/// unknown-capability rejection) are checked against the
/// canonical parsers and the model's documented identity.
fn smoke_tpm_getcapability_conversation() -> TestResult {
    use narf_tpm::commands::ResponseParser;
    use narf_tpm::types::TpmRc;

    let mut dev = FakeTpmDevice::crb();
    let mut cmd_mem = alloc::vec![0u8; 4096];
    let mut rsp_mem = alloc::vec![0u8; 4096];
    let cmd_ptr = cmd_mem.as_mut_ptr();
    let rsp_ptr = rsp_mem.as_mut_ptr();
    dev.attach_buffers(cmd_ptr, 4096, rsp_ptr, 4096);
    let dev = Arc::new(dev);
    if tpm::crb_acquire_and_program(
        dev.as_ref(),
        cmd_ptr as u64,
        4096,
        rsp_ptr as u64,
        4096,
        narf_time::Deadline::after_ms(750),
    )
    .is_err()
    {
        return TestResult::Fail("CRB bring-up failed against the model");
    }
    let adapter: Arc<dyn TpmDevice> = Arc::new(ModelDevice {
        dev: dev.clone(),
        cmd_ptr,
        rsp_ptr,
        tis: false,
    });
    let submit = |req: &[u8]| submit_crb_sync(dev.as_ref(), cmd_ptr, rsp_ptr, req);

    // (1) Before Startup the model rejects GetCapability with
    // TPM_RC_INITIALIZE, like every other command.
    let req = narf_tpm::tpm2::get_capability(
        narf_tpm::tpm2::TPM_CAP_TPM_PROPERTIES,
        narf_tpm::tpm2::TPM_PT_FAMILY_INDICATOR,
        64,
    );
    let resp = match submit(&req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("pre-startup GetCapability submit failed at transport"),
    };
    match ResponseParser::new(&resp) {
        Err(HighLevelTpmError::Rc(TpmRc::Initialize)) => {}
        _ => return TestResult::Fail("pre-startup GetCapability not rejected with INITIALIZE"),
    }

    if narf_scheduler::block_on_spin(adapter.startup(narf_tpm::StartupType::Clear)).is_err() {
        return TestResult::Fail("Startup(CLEAR) failed against the model");
    }

    // (2) The trait's query_info maps the model's property page.
    match narf_scheduler::block_on_spin(adapter.query_info()) {
        Ok(info)
            if info.manufacturer == 0x4E41_5246
                && info.version == 0x0001_0000
                && info.spec_level == 159 => {}
        _ => return TestResult::Fail("query_info did not map the model's identity"),
    }

    // (3) PCRS: the one implemented bank, all 24 PCRs, parsed by
    // the canonical selection parser.
    let req = narf_tpm::tpm2::get_capability(narf_tpm::tpm2::TPM_CAP_PCRS, 0, 1);
    let resp = match submit(&req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("GetCapability(PCRS) submit failed at transport"),
    };
    let parser = match ResponseParser::new(&resp) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("GetCapability(PCRS) response not a success frame"),
    };
    match parser.parse_get_capability_pcr_selections() {
        Ok((false, sels))
            if sels.len() == 1
                && sels[0].0 == narf_tpm::tpm2::TPM_ALG_SHA256
                && sels[0].1 == alloc::vec![0xFF, 0xFF, 0xFF] => {}
        _ => return TestResult::Fail("PCRS page != one SHA-256 bank with all PCRs"),
    }

    // (4) ALGS: SHA-256 only, TPMA_ALGORITHM.hash set. (No
    // canonical parser for this page yet — raw body walk.)
    let req = narf_tpm::tpm2::get_capability(narf_tpm::tpm2::TPM_CAP_ALGS, 0, 1);
    let resp = match submit(&req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("GetCapability(ALGS) submit failed at transport"),
    };
    let body = match ResponseParser::new(&resp) {
        Ok(p) => p.body().to_vec(),
        Err(_) => return TestResult::Fail("GetCapability(ALGS) response not a success frame"),
    };
    // moreData(1) + cap(4) + count(4) + 3 × (alg(2) + properties(4)):
    // SHA-256 (hash), ECDSA (asymmetric|signing), ECC
    // (asymmetric|object) — the #945 alg set.
    if body.len() != 27
        || body[0] != 0
        || u32::from_be_bytes([body[5], body[6], body[7], body[8]]) != 3
        || u16::from_be_bytes([body[9], body[10]]) != narf_tpm::tpm2::TPM_ALG_SHA256
        || u32::from_be_bytes([body[11], body[12], body[13], body[14]]) != 0x0000_0004
        || u16::from_be_bytes([body[15], body[16]]) != narf_tpm::tpm2::TPM_ALG_ECDSA
        || u32::from_be_bytes([body[17], body[18], body[19], body[20]]) != 0x0000_0101
        || u16::from_be_bytes([body[21], body[22]]) != narf_tpm::tpm2::TPM_ALG_ECC
        || u32::from_be_bytes([body[23], body[24], body[25], body[26]]) != 0x0000_0009
    {
        return TestResult::Fail("ALGS page != SHA-256/ECDSA/ECC with their TPMA words");
    }

    // (5) COMMANDS: the TPML_CCA bitmap names exactly the eleven
    // commands the model's core implements.
    let req = narf_tpm::tpm2::get_capability(narf_tpm::tpm2::TPM_CAP_COMMANDS, 0, 0);
    let resp = match submit(&req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("GetCapability(COMMANDS) submit failed at transport"),
    };
    let body = match ResponseParser::new(&resp) {
        Ok(p) => p.body().to_vec(),
        Err(_) => return TestResult::Fail("GetCapability(COMMANDS) response not a success frame"),
    };
    if body.len() < 9 {
        return TestResult::Fail("COMMANDS page truncated");
    }
    let words = u32::from_be_bytes([body[5], body[6], body[7], body[8]]) as usize;
    if body.len() != 9 + words * 4 {
        return TestResult::Fail("COMMANDS page length disagrees with its word count");
    }
    let has = |cc: u32| -> bool {
        let idx = (cc - 0x0000_011F) as usize;
        let word = u32::from_be_bytes([
            body[9 + (idx / 32) * 4],
            body[10 + (idx / 32) * 4],
            body[11 + (idx / 32) * 4],
            body[12 + (idx / 32) * 4],
        ]);
        word & (1 << (idx % 32)) != 0
    };
    for cc in [
        narf_tpm::tpm2::TPM_CC_STARTUP,
        narf_tpm::tpm2::TPM_CC_SHUTDOWN,
        narf_tpm::tpm2::TPM_CC_GET_CAPABILITY,
        narf_tpm::tpm2::TPM_CC_GET_RANDOM,
        narf_tpm::tpm2::TPM_CC_PCR_READ,
        narf_tpm::tpm2::TPM_CC_PCR_EXTEND,
        narf_tpm::tpm2::TPM_CC_CREATE_PRIMARY,
        narf_tpm::tpm2::TPM_CC_EVICT_CONTROL,
        narf_tpm::tpm2::TPM_CC_READ_PUBLIC,
        narf_tpm::tpm2::TPM_CC_FLUSH_CONTEXT,
        narf_tpm::tpm2::TPM_CC_QUOTE,
    ] {
        if !has(cc) {
            return TestResult::Fail("COMMANDS bitmap missing an implemented command");
        }
    }
    if has(0x0000_0153) || has(0x0000_0157) {
        // TPM_CC_Create / TPM_CC_Load — the model does not
        // implement them (the AK path is CreatePrimary-only).
        return TestResult::Fail("COMMANDS bitmap claims Create/Load");
    }

    // (6) ECC_CURVES: the one curve the object core implements.
    let req = narf_tpm::tpm2::get_capability(narf_tpm::tpm2::TPM_CAP_ECC_CURVES, 0, 0);
    let resp = match submit(&req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("GetCapability(ECC_CURVES) submit failed at transport"),
    };
    let body = match ResponseParser::new(&resp) {
        Ok(p) => p.body().to_vec(),
        Err(_) => {
            return TestResult::Fail("GetCapability(ECC_CURVES) response not a success frame")
        }
    };
    // moreData(1) + cap(4) + count(4) + curve(2)
    if body.len() != 11
        || body[0] != 0
        || u32::from_be_bytes([body[5], body[6], body[7], body[8]]) != 1
        || u16::from_be_bytes([body[9], body[10]]) != narf_tpm::tpm2::TPM_ECC_NIST_P256
    {
        return TestResult::Fail("ECC_CURVES page != NIST P-256 only");
    }

    // (7) HANDLES: a fresh model holds none.
    let req = narf_tpm::tpm2::get_capability(narf_tpm::tpm2::TPM_CAP_HANDLES, 0, 0);
    let resp = match submit(&req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("GetCapability(HANDLES) submit failed at transport"),
    };
    let body = match ResponseParser::new(&resp) {
        Ok(p) => p.body().to_vec(),
        Err(_) => return TestResult::Fail("GetCapability(HANDLES) response not a success frame"),
    };
    if body.len() != 9 || u32::from_be_bytes([body[5], body[6], body[7], body[8]]) != 0 {
        return TestResult::Fail("HANDLES page not empty");
    }

    // (8) Property paging: a two-entry page from the first tag
    // reports moreData; continuing from the next tag drains the
    // table (ending at TPM_PT_PERMANENT in the variable group).
    let req = narf_tpm::tpm2::get_capability(
        narf_tpm::tpm2::TPM_CAP_TPM_PROPERTIES,
        narf_tpm::tpm2::TPM_PT_FAMILY_INDICATOR,
        2,
    );
    let resp = match submit(&req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("GetCapability paging submit failed at transport"),
    };
    let parser = match ResponseParser::new(&resp) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("GetCapability paging response not a success frame"),
    };
    let next_tag = match parser.parse_get_capability_properties() {
        Ok((true, entries)) if entries.len() == 2 => entries[1].0 + 1,
        _ => return TestResult::Fail("first property page != 2 entries with moreData"),
    };
    let req = narf_tpm::tpm2::get_capability(narf_tpm::tpm2::TPM_CAP_TPM_PROPERTIES, next_tag, 64);
    let resp = match submit(&req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("GetCapability page-2 submit failed at transport"),
    };
    let parser = match ResponseParser::new(&resp) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("GetCapability page-2 response not a success frame"),
    };
    match parser.parse_get_capability_properties() {
        Ok((false, entries))
            if entries.last().map(|(t, _)| *t) == Some(narf_tpm::tpm2::TPM_PT_PERMANENT) => {}
        _ => return TestResult::Fail("second property page does not drain at TPM_PT_PERMANENT"),
    }

    // (9) An unknown capability is TPM_RC_VALUE, not a framed lie.
    let req = narf_tpm::tpm2::get_capability(0xFFFF_FFFF, 0, 1);
    let resp = match submit(&req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("GetCapability(unknown) submit failed at transport"),
    };
    match ResponseParser::new(&resp) {
        Err(HighLevelTpmError::Rc(TpmRc::Value)) => {}
        _ => return TestResult::Fail("unknown capability not rejected with TPM_RC_VALUE"),
    }

    let _ = (cmd_mem, rsp_mem);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-getcapability",
    smoke_tpm_getcapability_conversation
);

// ── Attestation (#945): provision → quote → verify, and the ────
// ── event log leaving the kernel ───────────────────────────────

/// Stub measurement hooks for the attestation fixtures: the
/// composition consults `narf_tpm::attest`, and these stand in for
/// the probes `frame::measure` installs in production.
fn attest_hook_log() -> Vec<u8> {
    // One TCG_PCR_EVENT2 record in `frame::measure`'s encoder
    // layout (pcrIndex LE, eventType LE, digestCount, SHA-256
    // algId, digest, eventSize, label bytes) — the publication
    // fixture asserts byte-identity, so the exact record content
    // matters less than that it is this encoding's shape.
    let label = b"attestation-log-fixture";
    let mut v = Vec::new();
    v.extend_from_slice(&4u32.to_le_bytes()); // pcrIndex
    v.extend_from_slice(&0x0000_0007u32.to_le_bytes()); // eventType
    v.extend_from_slice(&1u32.to_le_bytes()); // digestCount
    v.extend_from_slice(&0x000Bu16.to_le_bytes()); // algId = SHA-256
    v.extend_from_slice(&[0x77u8; 32]); // digest
    v.extend_from_slice(&(label.len() as u32).to_le_bytes()); // eventSize
    v.extend_from_slice(label);
    v
}
fn attest_hook_extends() -> bool {
    true
}
fn attest_hook_no_extends() -> bool {
    false
}
fn attest_hook_no_mismatch() -> bool {
    false
}
fn attest_hook_mismatch() -> bool {
    true
}

fn smoke_tpm_attestation_conversation() -> TestResult {
    use narf_tpm::attest::AttestError;
    use narf_tpm::types::TpmRc;

    narf_tpm::attest::__reset_measurement_hooks_for_test();
    let mut dev = FakeTpmDevice::crb();
    let mut cmd_mem = alloc::vec![0u8; 4096];
    let mut rsp_mem = alloc::vec![0u8; 4096];
    let cmd_ptr = cmd_mem.as_mut_ptr();
    let rsp_ptr = rsp_mem.as_mut_ptr();
    dev.attach_buffers(cmd_ptr, 4096, rsp_ptr, 4096);
    let dev = Arc::new(dev);
    if tpm::crb_acquire_and_program(
        dev.as_ref(),
        cmd_ptr as u64,
        4096,
        rsp_ptr as u64,
        4096,
        narf_time::Deadline::after_ms(750),
    )
    .is_err()
    {
        return TestResult::Fail("CRB bring-up failed against the model");
    }
    let adapter: Arc<dyn TpmDevice> = Arc::new(ModelDevice {
        dev: dev.clone(),
        cmd_ptr,
        rsp_ptr,
        tis: false,
    });
    let ak = crate::tpm_attestation::AK_PERSISTENT_HANDLE;
    let nonce: &[u8] = b"attestation-fixture-nonce";
    let mask: [u8; 3] = [0x10, 0x00, 0x00]; // PCR 4
    let selections: [(u16, &[u8]); 1] = [(narf_tpm::tpm2::TPM_ALG_SHA256, &mask)];
    let handles_of = |property: u32| -> Option<Vec<u32>> {
        let req = narf_tpm::tpm2::get_capability(narf_tpm::tpm2::TPM_CAP_HANDLES, property, 0);
        let resp = narf_scheduler::block_on_spin(adapter.submit_raw(&req)).ok()?;
        let parser = narf_tpm::commands::ResponseParser::new(&resp).ok()?;
        let body = parser.body();
        if body.len() < 9 {
            return None;
        }
        let count = u32::from_be_bytes([body[5], body[6], body[7], body[8]]) as usize;
        if body.len() != 9 + count * 4 {
            return None;
        }
        let mut out = Vec::new();
        for i in 0..count {
            let o = 9 + i * 4;
            out.push(u32::from_be_bytes([
                body[o],
                body[o + 1],
                body[o + 2],
                body[o + 3],
            ]));
        }
        Some(out)
    };

    // (1) Before Startup, the object/attestation commands draw
    // TPM_RC_INITIALIZE like every other command.
    let raw_quote = narf_tpm::commands::CommandBuilder::quote(
        ak,
        nonce,
        (
            narf_tpm::tpm2::TPM_ALG_ECDSA,
            narf_tpm::tpm2::TPM_ALG_SHA256,
        ),
        &selections,
    );
    match narf_scheduler::block_on_spin(adapter.submit_raw(&raw_quote)) {
        Ok(resp)
            if matches!(
                narf_tpm::commands::ResponseParser::new(&resp),
                Err(HighLevelTpmError::Rc(TpmRc::Initialize))
            ) => {}
        _ => return TestResult::Fail("Quote before Startup not RC_INITIALIZE"),
    }
    let raw_create = narf_drivers_tpm::tpm2::commands::create_primary(
        narf_drivers_tpm::tpm2::TPM_RH_ENDORSEMENT,
        &[],
        &narf_drivers_tpm::tpm2::objects::ecc_ak_template(),
    );
    match narf_scheduler::block_on_spin(adapter.submit_raw(&raw_create)) {
        Ok(resp)
            if matches!(
                narf_tpm::commands::ResponseParser::new(&resp),
                Err(HighLevelTpmError::Rc(TpmRc::Initialize))
            ) => {}
        _ => return TestResult::Fail("CreatePrimary before Startup not RC_INITIALIZE"),
    }

    // (2) Startup.
    if narf_scheduler::block_on_spin(adapter.startup(narf_tpm::StartupType::Clear)).is_err() {
        return TestResult::Fail("Startup(CLEAR) failed against the model");
    }

    // (3) The guard: with no hooks installed (fail closed) and
    // with hooks reporting no extends, the composition refuses.
    match narf_scheduler::block_on_spin(crate::tpm_attestation::attestation_quote(
        adapter.as_ref(),
        nonce,
        &selections,
    )) {
        Err(HighLevelTpmError::Denied) => {}
        _ => return TestResult::Fail("quote not refused with uninstalled hooks"),
    }
    narf_tpm::attest::install_measurement_hooks(narf_tpm::attest::MeasurementHooks {
        event_log: attest_hook_log,
        extends_observed: attest_hook_no_extends,
        firmware_replay_mismatch: attest_hook_no_mismatch,
    });
    match narf_scheduler::block_on_spin(crate::tpm_attestation::attestation_quote(
        adapter.as_ref(),
        nonce,
        &selections,
    )) {
        Err(HighLevelTpmError::Denied) => {}
        _ => return TestResult::Fail("quote not refused against an untouched PCR set"),
    }
    narf_tpm::attest::install_measurement_hooks(narf_tpm::attest::MeasurementHooks {
        event_log: attest_hook_log,
        extends_observed: attest_hook_extends,
        firmware_replay_mismatch: attest_hook_no_mismatch,
    });

    // (3b) A proven firmware-replay mismatch refuses quotes over
    // PCRs 0–7 (#1071), even with extends observed — the shadow
    // the quote would attest contradicts the hardware. The
    // selection above names PCR 4, so the refusal applies.
    narf_tpm::attest::install_measurement_hooks(narf_tpm::attest::MeasurementHooks {
        event_log: attest_hook_log,
        extends_observed: attest_hook_extends,
        firmware_replay_mismatch: attest_hook_mismatch,
    });
    match narf_scheduler::block_on_spin(crate::tpm_attestation::attestation_quote(
        adapter.as_ref(),
        nonce,
        &selections,
    )) {
        Err(HighLevelTpmError::Denied) => {}
        _ => return TestResult::Fail("quote not refused on firmware-replay mismatch"),
    }
    narf_tpm::attest::install_measurement_hooks(narf_tpm::attest::MeasurementHooks {
        event_log: attest_hook_log,
        extends_observed: attest_hook_extends,
        firmware_replay_mismatch: attest_hook_no_mismatch,
    });

    // (4) Provisioning: creates exactly one object; re-entry is a
    // ReadPublic probe, not a second creation; the transient copy
    // was flushed and the persistent handle is the only handle.
    match narf_scheduler::block_on_spin(crate::tpm_attestation::ensure_ak(adapter.as_ref())) {
        Ok(h) if h == ak => {}
        _ => return TestResult::Fail("ensure_ak did not return the AK handle"),
    }
    if dev.object_count() != 1 {
        return TestResult::Fail("provisioning created != 1 object");
    }
    match narf_scheduler::block_on_spin(crate::tpm_attestation::ensure_ak(adapter.as_ref())) {
        Ok(h) if h == ak => {}
        _ => return TestResult::Fail("ensure_ak re-entry failed"),
    }
    if dev.object_count() != 1 {
        return TestResult::Fail("ensure_ak re-entry created a second object");
    }
    match handles_of(0x8100_0000) {
        Some(hs) if hs == alloc::vec![ak] => {}
        _ => return TestResult::Fail("HANDLES(persistent) != [AK] after provisioning"),
    }
    match handles_of(0x8000_0000) {
        Some(hs) if hs.is_empty() => {}
        _ => return TestResult::Fail("HANDLES(transient) not empty after the provisioning flush"),
    }

    // (5) ReadPublic cross-checks, computed independently of the
    // model's own helpers: the name/qname via narf-crypto's
    // SHA-256 (the model used its in-file copy), and the unique
    // point via the documented derivation preimage.
    let public = match narf_scheduler::block_on_spin(crate::tpm_attestation::read_public(
        adapter.as_ref(),
        ak,
    )) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("ReadPublic(AK) failed after provisioning"),
    };
    if public.out_public.len() < 8
        || u32::from_be_bytes([
            public.out_public[4],
            public.out_public[5],
            public.out_public[6],
            public.out_public[7],
        ]) != narf_drivers_tpm::tpm2::objects::OBJ_ATTR_AK
    {
        return TestResult::Fail("AK public attributes != OBJ_ATTR_AK");
    }
    let mut h = narf_crypto::sha256::Sha256::new();
    h.update(&public.out_public);
    let mut want_name = alloc::vec![0x00, 0x0B];
    want_name.extend_from_slice(&h.finalize());
    if public.name != want_name {
        return TestResult::Fail("AK name != nameAlg || H(public) (independent hash)");
    }
    let mut qn_input = Vec::new();
    qn_input.extend_from_slice(&narf_drivers_tpm::tpm2::TPM_RH_ENDORSEMENT.to_be_bytes());
    qn_input.extend_from_slice(&want_name);
    let mut h = narf_crypto::sha256::Sha256::new();
    h.update(&qn_input);
    let mut want_qname = alloc::vec![0x00, 0x0B];
    want_qname.extend_from_slice(&h.finalize());
    if public.qualified_name != want_qname {
        return TestResult::Fail("AK qualified name != nameAlg || H(hierarchy || name)");
    }
    // The template's fixed layout: header fields occupy 20 bytes,
    // then x TPM2B, y TPM2B.
    if public.out_public.len() != 88
        || u16::from_be_bytes([public.out_public[20], public.out_public[21]]) != 32
        || u16::from_be_bytes([public.out_public[54], public.out_public[55]]) != 32
    {
        return TestResult::Fail("AK public unique is not a P-256 point at the template offsets");
    }
    let template = narf_drivers_tpm::tpm2::objects::ecc_ak_template();
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"narf-tpm-model primary derivation v1");
    preimage.extend_from_slice(&narf_drivers_tpm::tpm2::TPM_RH_ENDORSEMENT.to_be_bytes());
    preimage.extend_from_slice(&template);
    let mut h = narf_crypto::sha256::Sha256::new();
    h.update(&preimage);
    let seed = h.finalize();
    let scalar = narf_crypto::p256::Scalar::from_bytes_be_reduce(&seed);
    let point = narf_crypto::p256::point::scalar_mul_base(&scalar);
    match point.to_encoded() {
        Some(enc)
            if enc[..32] == public.out_public[22..54] && enc[32..] == public.out_public[56..88] => {
        }
        _ => return TestResult::Fail("AK point != the documented derivation's point"),
    }

    // (6) Extend PCR 4; the read-back must equal the device-side
    // chain (and the model's own extend formula).
    let digest1 = [0x5Au8; 32];
    if narf_scheduler::block_on_spin(adapter.extend_pcr(4, &digest1)).is_err() {
        return TestResult::Fail("extend_pcr(4) failed");
    }
    let value1 = pcr_extend_value(&[0u8; 32], &digest1);
    match narf_scheduler::block_on_spin(adapter.read_pcr(4)) {
        Ok(v) if v == value1.to_vec() && dev.pcr(4) == value1 => {}
        _ => return TestResult::Fail("PCR 4 read-back != the extend chain"),
    }

    // (7) Quote + the remote-party verification, end to end.
    let bundle1 = match narf_scheduler::block_on_spin(crate::tpm_attestation::attestation_quote(
        adapter.as_ref(),
        nonce,
        &selections,
    )) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("attestation_quote failed"),
    };
    if bundle1.ak_qualified_name != public.qualified_name || bundle1.ak_public != public.out_public
    {
        return TestResult::Fail("quote bundle's AK identity != ReadPublic's");
    }
    let verified = match narf_tpm::attest::verify_quote(
        &bundle1.attest_bytes,
        &bundle1.signature,
        &bundle1.ak_public,
        &bundle1.ak_qualified_name,
        nonce,
        &[(4, value1)],
    ) {
        Ok(info) => info,
        Err(e) => {
            return TestResult::Fail(match e {
                AttestError::BadStructure => "verifier: BadStructure",
                AttestError::BadMagic => "verifier: BadMagic",
                AttestError::NotAQuote => "verifier: NotAQuote",
                AttestError::ExtraDataMismatch => "verifier: ExtraDataMismatch",
                AttestError::SignerMismatch => "verifier: SignerMismatch",
                AttestError::PcrDigestMismatch => "verifier: PcrDigestMismatch",
                AttestError::BadSignature => "verifier: BadSignature",
                AttestError::Unsupported => "verifier: Unsupported",
            })
        }
    };
    if verified.extra_data.as_slice() != nonce || verified.clock_info.reset_count != 1 {
        return TestResult::Fail("verified attestation fields wrong (extraData / resetCount)");
    }

    // (8) Tamper negatives. State first: a second extend moves
    // PCR 4, and the first quote must now fail the digest check —
    // while a fresh quote over the new state verifies.
    let digest2 = [0xA5u8; 32];
    if narf_scheduler::block_on_spin(adapter.extend_pcr(4, &digest2)).is_err() {
        return TestResult::Fail("second extend_pcr(4) failed");
    }
    let value2 = pcr_extend_value(&value1, &digest2);
    match narf_tpm::attest::verify_quote(
        &bundle1.attest_bytes,
        &bundle1.signature,
        &bundle1.ak_public,
        &bundle1.ak_qualified_name,
        nonce,
        &[(4, value2)],
    ) {
        Err(AttestError::PcrDigestMismatch) => {}
        _ => return TestResult::Fail("stale quote not rejected after the PCR moved"),
    }
    let bundle2 = match narf_scheduler::block_on_spin(crate::tpm_attestation::attestation_quote(
        adapter.as_ref(),
        nonce,
        &selections,
    )) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("second attestation_quote failed"),
    };
    if narf_tpm::attest::verify_quote(
        &bundle2.attest_bytes,
        &bundle2.signature,
        &bundle2.ak_public,
        &bundle2.ak_qualified_name,
        nonce,
        &[(4, value2)],
    )
    .is_err()
    {
        return TestResult::Fail("fresh quote over the moved PCR state did not verify");
    }
    // A flipped byte in clockInfo — covered by no check but the
    // signature — must fail as BadSignature.
    let mut tampered = bundle1.attest_bytes.clone();
    let clock_off = 4 + 2 + (2 + bundle1.ak_qualified_name.len()) + (2 + nonce.len());
    tampered[clock_off] ^= 0x01;
    match narf_tpm::attest::verify_quote(
        &tampered,
        &bundle1.signature,
        &bundle1.ak_public,
        &bundle1.ak_qualified_name,
        nonce,
        &[(4, value1)],
    ) {
        Err(AttestError::BadSignature) => {}
        _ => return TestResult::Fail("tampered attestation not BadSignature"),
    }
    // Wrong challenge, wrong signer.
    match narf_tpm::attest::verify_quote(
        &bundle1.attest_bytes,
        &bundle1.signature,
        &bundle1.ak_public,
        &bundle1.ak_qualified_name,
        b"a-different-nonce",
        &[(4, value1)],
    ) {
        Err(AttestError::ExtraDataMismatch) => {}
        _ => return TestResult::Fail("wrong nonce not ExtraDataMismatch"),
    }
    let mut wrong_qname = bundle1.ak_qualified_name.clone();
    wrong_qname[33] ^= 0x01;
    match narf_tpm::attest::verify_quote(
        &bundle1.attest_bytes,
        &bundle1.signature,
        &bundle1.ak_public,
        &wrong_qname,
        nonce,
        &[(4, value1)],
    ) {
        Err(AttestError::SignerMismatch) => {}
        _ => return TestResult::Fail("wrong signer not SignerMismatch"),
    }

    // (9) Restart persistence: Shutdown + Startup(CLEAR) resets
    // the PCRs and flushes transients; the persistent AK survives
    // and re-provisioning creates nothing.
    let shutdown = narf_tpm::tpm2::shutdown(narf_tpm::tpm2::TPM_SU_CLEAR);
    if narf_scheduler::block_on_spin(adapter.submit_raw(&shutdown)).is_err()
        || narf_scheduler::block_on_spin(adapter.startup(narf_tpm::StartupType::Clear)).is_err()
    {
        return TestResult::Fail("shutdown/startup cycle failed");
    }
    match handles_of(0x8100_0000) {
        Some(hs) if hs == alloc::vec![ak] => {}
        _ => return TestResult::Fail("AK persistent handle lost across the restart"),
    }
    match narf_scheduler::block_on_spin(crate::tpm_attestation::ensure_ak(adapter.as_ref())) {
        Ok(h) if h == ak => {}
        _ => return TestResult::Fail("ensure_ak after restart failed"),
    }
    if dev.object_count() != 1 {
        return TestResult::Fail("restart re-provisioned a second object");
    }
    // The restarted boot's PCR 4 is its reset value; a quote over
    // it verifies against that state.
    let bundle3 = match narf_scheduler::block_on_spin(crate::tpm_attestation::attestation_quote(
        adapter.as_ref(),
        nonce,
        &selections,
    )) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("attestation_quote after restart failed"),
    };
    if narf_tpm::attest::verify_quote(
        &bundle3.attest_bytes,
        &bundle3.signature,
        &bundle3.ak_public,
        &bundle3.ak_qualified_name,
        nonce,
        &[(4, [0u8; 32])],
    )
    .is_err()
    {
        return TestResult::Fail("post-restart quote did not verify against the reset PCR state");
    }

    narf_tpm::attest::__reset_measurement_hooks_for_test();
    let _ = (cmd_mem, rsp_mem);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-attestation",
    smoke_tpm_attestation_conversation
);

fn smoke_tpm_attestation_event_log_publication() -> TestResult {
    // Same global-state hygiene as the publication fixture: the
    // registry, the bridge slots, and now the measurement hooks.
    let teardown = || {
        narf_drivers_tpm::devfs_bridge::unregister_dev_nodes();
        narf_drivers_tpm::devfs_bridge::unregister_transport();
        narf_drivers_tpm::sysfs_bridge::register_sysfs_tpm0(
            Arc::new(DeadTransport) as Arc<dyn narf_drivers_tpm::devfs_bridge::TpmTransport>
        );
        narf_tpm::registry::__reset_for_test();
        narf_tpm::attest::__reset_measurement_hooks_for_test();
    };
    teardown();
    narf_tpm::attest::install_measurement_hooks(narf_tpm::attest::MeasurementHooks {
        event_log: attest_hook_log,
        extends_observed: attest_hook_extends,
        firmware_replay_mismatch: attest_hook_no_mismatch,
    });

    let mut dev = FakeTpmDevice::crb();
    let mut cmd_mem = alloc::vec![0u8; 4096];
    let mut rsp_mem = alloc::vec![0u8; 4096];
    let cmd_ptr = cmd_mem.as_mut_ptr();
    let rsp_ptr = rsp_mem.as_mut_ptr();
    dev.attach_buffers(cmd_ptr, 4096, rsp_ptr, 4096);
    let dev = Arc::new(dev);
    let run = || -> Result<(), &'static str> {
        if tpm::crb_acquire_and_program(
            dev.as_ref(),
            cmd_ptr as u64,
            4096,
            rsp_ptr as u64,
            4096,
            narf_time::Deadline::after_ms(750),
        )
        .is_err()
        {
            return Err("CRB bring-up failed against the model");
        }
        let adapter: Arc<dyn TpmDevice> = Arc::new(ModelDevice {
            dev: dev.clone(),
            cmd_ptr,
            rsp_ptr,
            tis: false,
        });
        if narf_scheduler::block_on_spin(adapter.startup(narf_tpm::StartupType::Clear)).is_err() {
            return Err("Startup(CLEAR) failed against the model");
        }
        narf_tpm::registry::register(adapter.clone());
        tpm::publish_userspace_surface(adapter.clone());

        let sysfs = narf_filesystem::sysfs::sysfs_root();
        let tpm0 = sysfs
            .get_child("class")
            .and_then(|c| c.get_child("tpm"))
            .and_then(|c| c.get_child("tpm0"))
            .ok_or("tpm0 class device missing")?;
        if !tpm0.bin_attr_names().contains(&"binary_bios_measurements") {
            return Err("binary_bios_measurements not registered on tpm0");
        }
        // The published bytes are the hook's bytes, exactly; the
        // paged read serves offsets and EOF the way a userspace
        // verifier's pread loop expects.
        let want = attest_hook_log();
        let mut buf = [0u8; 128];
        match tpm0.bin_attr_read("binary_bios_measurements", 0, &mut buf) {
            Some(n) if n == want.len() && buf[..n] == want[..] => {}
            _ => return Err("event log read != the installed hook's bytes"),
        }
        let tail = want.len() - 3;
        let mut buf2 = [0u8; 8];
        match tpm0.bin_attr_read("binary_bios_measurements", tail, &mut buf2) {
            Some(3) if buf2[..3] == want[tail..] => {}
            _ => return Err("event log offset read wrong"),
        }
        match tpm0.bin_attr_read("binary_bios_measurements", want.len(), &mut buf2) {
            Some(0) => {}
            _ => return Err("event log read at EOF != 0"),
        }
        Ok(())
    };
    let result = run();
    teardown();
    let _ = (cmd_mem, rsp_mem);
    match result {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}
kernel_test_in!(
    "drivers/platform/tpm-attestation",
    smoke_tpm_attestation_event_log_publication
);

/// The event log at Linux's path: securityfs
/// `tpm0/binary_bios_measurements` (mode 0440,
/// `drivers/char/tpm/eventlog/common.c::tpm_bios_log_setup`), the file
/// systemd-pcrlock, tpm2-tools and Keylime read. It serves the class-device
/// node's bytes, and — as Linux creates no `tpm0/` without a log — exists
/// only while the measurement log is non-empty.
fn smoke_tpm_attestation_event_log_securityfs() -> TestResult {
    use narf_filesystem::FsInstance;

    // Measurement hooks are global; start and end uninstalled (the
    // publication fixture's hygiene).
    narf_tpm::attest::__reset_measurement_hooks_for_test();
    narf_drivers_tpm::sysfs_bridge::register_sysfs_tpm0(
        Arc::new(DeadTransport) as Arc<dyn narf_drivers_tpm::devfs_bridge::TpmTransport>
    );
    let root = narf_filesystem::securityfs::SecurityFs::new().root();
    fn poll(mut fut: narf_filesystem::FsFuture<'_, usize>) -> Option<usize> {
        use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        unsafe fn no_clone(p: *const ()) -> RawWaker {
            RawWaker::new(p, &VTAB)
        }
        unsafe fn no_op(_: *const ()) {}
        static VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
        // SAFETY: the vtable's no-op fns are sound for a one-shot poll of
        // an always-ready securityfs read.
        let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTAB)) };
        match fut.as_mut().poll(&mut Context::from_waker(&waker)) {
            Poll::Ready(r) => r.ok(),
            Poll::Pending => None,
        }
    }

    let run = || -> Result<(), &'static str> {
        if root.lookup_dir("tpm0").is_some() || root.iter().any(|e| e.name == "tpm0") {
            return Err("securityfs tpm0/ exists with an empty event log");
        }
        narf_tpm::attest::install_measurement_hooks(narf_tpm::attest::MeasurementHooks {
            event_log: attest_hook_log,
            extends_observed: attest_hook_extends,
            firmware_replay_mismatch: attest_hook_no_mismatch,
        });
        if !root.iter().any(|e| e.name == "tpm0") {
            return Err("securityfs tpm0/ missing from readdir with a log");
        }
        let file = root
            .lookup_dir("tpm0")
            .and_then(|d| d.lookup("binary_bios_measurements"))
            .ok_or("securityfs tpm0/binary_bios_measurements missing")?;
        if file.stat().mode.perms != 0o440 {
            return Err("securityfs event log mode != 0440");
        }
        let want = attest_hook_log();
        let mut got = [0u8; 128];
        let n = poll(file.read(0, &mut got)).ok_or("securityfs event log read failed")?;
        if got[..n] != want[..] {
            return Err("securityfs event log != the installed hook's bytes");
        }
        let tpm0 = narf_filesystem::sysfs::sysfs_root()
            .get_child("class")
            .and_then(|c| c.get_child("tpm"))
            .and_then(|c| c.get_child("tpm0"))
            .ok_or("tpm0 class device missing")?;
        let mut class = [0u8; 128];
        match tpm0.bin_attr_read("binary_bios_measurements", 0, &mut class) {
            Some(m) if class[..m] == got[..n] => {}
            _ => return Err("securityfs and class-node event logs differ"),
        }
        // Offset reads page through to EOF like the class node.
        let tail = want.len() - 3;
        let mut buf = [0u8; 8];
        match poll(file.read(tail as u64, &mut buf)) {
            Some(3) if buf[..3] == want[tail..] => {}
            _ => return Err("securityfs event log offset read wrong"),
        }
        match poll(file.read(want.len() as u64, &mut buf)) {
            Some(0) => {}
            _ => return Err("securityfs event log read at EOF != 0"),
        }
        // The log going away (hooks uninstalled) takes the file with it.
        narf_tpm::attest::__reset_measurement_hooks_for_test();
        if root.lookup_dir("tpm0").is_some() {
            return Err("securityfs tpm0/ outlived its event log");
        }
        Ok(())
    };
    let result = run();
    narf_tpm::attest::__reset_measurement_hooks_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}
kernel_test_in!(
    "drivers/platform/tpm-attestation",
    smoke_tpm_attestation_event_log_securityfs
);

// ── PCR_Read framing (#1065): the model speaks Part 3 §22.6 ─────

/// The model's PCR_Read response must be byte-for-byte the spec
/// framing — UINT32 counter, echoed TPML_PCR_SELECTION, TPML_DIGEST
/// of TPM2B-prefixed digests. This is the emit side of #1065: the
/// model once wrote an 8-byte counter and raw digests, and only the
/// tail-reading parsers could converse with it.
fn smoke_tpm_model_pcr_read_spec_bytes() -> TestResult {
    use narf_tpm::commands::ResponseParser;

    let mut dev = FakeTpmDevice::crb();
    let mut cmd_mem = alloc::vec![0u8; 4096];
    let mut rsp_mem = alloc::vec![0u8; 4096];
    let cmd_ptr = cmd_mem.as_mut_ptr();
    let rsp_ptr = rsp_mem.as_mut_ptr();
    dev.attach_buffers(cmd_ptr, 4096, rsp_ptr, 4096);
    let dev = Arc::new(dev);
    if tpm::crb_acquire_and_program(
        dev.as_ref(),
        cmd_ptr as u64,
        4096,
        rsp_ptr as u64,
        4096,
        narf_time::Deadline::after_ms(750),
    )
    .is_err()
    {
        return TestResult::Fail("CRB bring-up failed against the model");
    }
    let adapter: Arc<dyn TpmDevice> = Arc::new(ModelDevice {
        dev: dev.clone(),
        cmd_ptr,
        rsp_ptr,
        tis: false,
    });
    let submit = |req: &[u8]| submit_crb_sync(dev.as_ref(), cmd_ptr, rsp_ptr, req);

    if narf_scheduler::block_on_spin(adapter.startup(narf_tpm::StartupType::Clear)).is_err() {
        return TestResult::Fail("Startup(CLEAR) failed against the model");
    }
    let d1 = [0x41u8; 32];
    let req = tpm::build_pcr_extend_request(4, &d1);
    let resp = match submit(&req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("extend submit failed at transport"),
    };
    if tpm::validate_pcr_extend_response(&resp).is_err() {
        return TestResult::Fail("extend response not a success frame");
    }
    let want1 = pcr_extend_value(&[0u8; 32], &d1);

    let mut mask = [0u8; 3];
    mask[0] = 1 << 4;
    let read_req = narf_tpm::tpm2::pcr_read(narf_tpm::tpm2::TPM_ALG_SHA256, &mask);
    let resp = match submit(&read_req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("pcr_read submit failed at transport"),
    };

    // The exact wire bytes (Part 3 §22.6): header + counter(4) +
    // selection(4 + 2 + 1 + 3) + digest count(4) + TPM2B(2 + 32).
    let mut want = alloc::vec::Vec::new();
    want.extend_from_slice(&narf_tpm::tpm2::TPM_ST_NO_SESSIONS.to_be_bytes());
    want.extend_from_slice(&62u32.to_be_bytes());
    want.extend_from_slice(&0u32.to_be_bytes()); // TPM_RC_SUCCESS
    want.extend_from_slice(&1u32.to_be_bytes()); // counter: one extend
    want.extend_from_slice(&1u32.to_be_bytes()); // selection count
    want.extend_from_slice(&narf_tpm::tpm2::TPM_ALG_SHA256.to_be_bytes());
    want.push(3u8); // sizeofSelect
    want.extend_from_slice(&mask);
    want.extend_from_slice(&1u32.to_be_bytes()); // digest count
    want.extend_from_slice(&32u16.to_be_bytes()); // TPM2B_DIGEST size
    want.extend_from_slice(&want1);
    if resp != want {
        return TestResult::Fail("model PCR_Read bytes != Part 3 §22.6 framing");
    }

    // And the canonical structural parser round-trips them.
    let parser = match ResponseParser::new(&resp) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("pcr_read response not a success frame"),
    };
    match parser.parse_pcr_read_full() {
        Ok(full) if full.update_counter == 1 && full.digests == alloc::vec![want1.to_vec()] => {}
        _ => return TestResult::Fail("canonical parser did not round-trip the model frame"),
    }
    let _ = (cmd_mem, rsp_mem);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-pcr-read",
    smoke_tpm_model_pcr_read_spec_bytes
);

/// Multi-PCR round trip: two extended PCRs read back in one
/// selection parse to both values in ascending order — the case
/// the old tail walk could not even express — and the adapter's
/// `read_pcr` (which carried its own tail-read copy) answers
/// through the structural parser.
fn smoke_tpm_model_pcr_read_multi_round_trip() -> TestResult {
    use narf_tpm::commands::ResponseParser;

    let mut dev = FakeTpmDevice::crb();
    let mut cmd_mem = alloc::vec![0u8; 4096];
    let mut rsp_mem = alloc::vec![0u8; 4096];
    let cmd_ptr = cmd_mem.as_mut_ptr();
    let rsp_ptr = rsp_mem.as_mut_ptr();
    dev.attach_buffers(cmd_ptr, 4096, rsp_ptr, 4096);
    let dev = Arc::new(dev);
    if tpm::crb_acquire_and_program(
        dev.as_ref(),
        cmd_ptr as u64,
        4096,
        rsp_ptr as u64,
        4096,
        narf_time::Deadline::after_ms(750),
    )
    .is_err()
    {
        return TestResult::Fail("CRB bring-up failed against the model");
    }
    let adapter: Arc<dyn TpmDevice> = Arc::new(ModelDevice {
        dev: dev.clone(),
        cmd_ptr,
        rsp_ptr,
        tis: false,
    });
    let submit = |req: &[u8]| submit_crb_sync(dev.as_ref(), cmd_ptr, rsp_ptr, req);

    if narf_scheduler::block_on_spin(adapter.startup(narf_tpm::StartupType::Clear)).is_err() {
        return TestResult::Fail("Startup(CLEAR) failed against the model");
    }
    for (pcr, d) in [(4u32, [0x41u8; 32]), (9u32, [0x42u8; 32])] {
        let req = tpm::build_pcr_extend_request(pcr, &d);
        match submit(&req) {
            Ok(r) if tpm::validate_pcr_extend_response(&r).is_ok() => {}
            _ => return TestResult::Fail("extend submit failed at transport"),
        }
    }

    // PCRs 4 and 9 in one selection: mask byte 0 bit 4, byte 1 bit 1.
    let mask = [0x10u8, 0x02, 0x00];
    let read_req = narf_tpm::tpm2::pcr_read(narf_tpm::tpm2::TPM_ALG_SHA256, &mask);
    let resp = match submit(&read_req) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("pcr_read submit failed at transport"),
    };
    let parser = match ResponseParser::new(&resp) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("pcr_read response not a success frame"),
    };
    match parser.parse_pcr_read_full() {
        Ok(full)
            if full.update_counter == 2
                && full.selections
                    == alloc::vec![(narf_tpm::tpm2::TPM_ALG_SHA256, mask.to_vec())]
                && full.digests == alloc::vec![dev.pcr(4).to_vec(), dev.pcr(9).to_vec()] => {}
        _ => return TestResult::Fail("multi-PCR round trip parsed incorrectly"),
    }

    // The adapter path production fixtures consume.
    match narf_scheduler::block_on_spin(adapter.read_pcr(9)) {
        Ok(v) if v == dev.pcr(9).to_vec() => {}
        _ => return TestResult::Fail("adapter read_pcr(9) != device PCR 9"),
    }
    let _ = (cmd_mem, rsp_mem);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-pcr-read",
    smoke_tpm_model_pcr_read_multi_round_trip
);

/// Fixture-cleanup transport: installed into the sysfs bridge on
/// fixture exit so the class attributes the publication registered
/// stop pointing at this fixture's model device (whose command
/// buffers are fixture-owned memory). Mirrors the hygiene the
/// `drivers/tpm` sysfs fixtures apply with their mock transports.
struct DeadTransport;

impl narf_drivers_tpm::devfs_bridge::TpmTransport for DeadTransport {
    fn submit(&self, _cmd: &[u8]) -> Result<Vec<u8>, ()> {
        Err(())
    }
}

fn smoke_tpm_userspace_publication_conversation() -> TestResult {
    use narf_filesystem::{FileOps, FsInstance};

    // Hygiene in AND out: the registry, the bridge transport slot
    // and the devfs delegates are globals. The sysfs class is
    // boot-lifetime by design (production registers it once and
    // never removes it); on exit the fixture re-points its
    // attributes at `DeadTransport`, the same end-state the
    // `drivers/tpm` sysfs fixtures leave behind.
    let teardown = || {
        narf_drivers_tpm::devfs_bridge::unregister_dev_nodes();
        narf_drivers_tpm::devfs_bridge::unregister_transport();
        narf_drivers_tpm::sysfs_bridge::register_sysfs_tpm0(
            Arc::new(DeadTransport) as Arc<dyn narf_drivers_tpm::devfs_bridge::TpmTransport>
        );
        narf_tpm::registry::__reset_for_test();
    };
    teardown();

    // The composition `try_init_default` performs on real silicon,
    // over the model: bring the device up, start it, register it,
    // publish it. The production struct cannot be constructed over
    // a register model (`Tpm::probe` owns an ioremap'd window), so
    // the `ModelDevice` adapter stands in for that ownership glue —
    // the same substitution the #946/#942 fixtures make; everything
    // below the adapter is production code, including the
    // publication function itself.
    let mut dev = FakeTpmDevice::crb();
    let mut cmd_mem = alloc::vec![0u8; 4096];
    let mut rsp_mem = alloc::vec![0u8; 4096];
    let cmd_ptr = cmd_mem.as_mut_ptr();
    let rsp_ptr = rsp_mem.as_mut_ptr();
    dev.attach_buffers(cmd_ptr, 4096, rsp_ptr, 4096);
    let dev = Arc::new(dev);

    let run = || -> Result<(), &'static str> {
        if tpm::crb_acquire_and_program(
            dev.as_ref(),
            cmd_ptr as u64,
            4096,
            rsp_ptr as u64,
            4096,
            narf_time::Deadline::after_ms(750),
        )
        .is_err()
        {
            return Err("CRB bring-up failed against the model");
        }
        let adapter: Arc<dyn TpmDevice> = Arc::new(ModelDevice {
            dev: dev.clone(),
            cmd_ptr,
            rsp_ptr,
            tis: false,
        });
        // The production order: Startup, registry, publication.
        // `block_on_spin` from the fixture body is the same bridge
        // the Stage::Subsys initcall uses (not an executor poll;
        // the submit futures are self-waking register polls).
        if narf_scheduler::block_on_spin(adapter.startup(narf_tpm::StartupType::Clear)).is_err() {
            return Err("Startup(CLEAR) failed against the model");
        }
        narf_tpm::registry::register(adapter.clone());
        if narf_tpm::registry::list().len() != 1 {
            return Err("registered device not visible in the registry");
        }

        // Before publication the devfs nodes do not exist (the
        // entries' visibility is the delegate slot).
        let dev_root = narf_filesystem::devfs::DevFs::new().root();
        if dev_root.lookup("tpm0").is_some() || dev_root.lookup("tpmrm0").is_some() {
            return Err("TPM devfs nodes visible before publication");
        }

        tpm::publish_userspace_surface(adapter.clone());

        let node = dev_root
            .lookup("tpm0")
            .ok_or("/dev/tpm0 missing after publication")?;
        if dev_root.lookup("tpmrm0").is_none() {
            return Err("/dev/tpmrm0 missing after publication");
        }

        // Open both nodes the way `sys_open` does: the looked-up
        // node is the prototype; the fd is its per-open clone.
        let open = |node: &TcbArc<dyn FileOps>| -> Result<TcbArc<dyn FileOps>, &'static str> {
            match node.open_instance_checked(false) {
                Ok(Some(instance)) => Ok(instance),
                Ok(None) => Ok(node.clone()),
                Err(_) => Err("open_instance_checked errored on the TPM node"),
            }
        };
        let fd_a = open(&node)?;
        let fd_b = open(&node)?;
        if TcbArc::ptr_eq(&fd_a, &fd_b) {
            return Err("two opens of /dev/tpm0 share one instance (per-fd state broken)");
        }

        // Command round-trip through the published node:
        // TPM2_GetRandom(8) against the model, via the production
        // transport (registry device → register-level submit).
        let cmd = narf_tpm::tpm2::get_random(8);
        match narf_scheduler::block_on(fd_a.write(0, &cmd)) {
            Ok(n) if n == cmd.len() => {}
            _ => return Err("GetRandom write through /dev/tpm0 failed"),
        }
        let mut resp = [0u8; 64];
        let n = match narf_scheduler::block_on(fd_a.read(0, &mut resp)) {
            Ok(n) => n,
            Err(_) => return Err("GetRandom read through /dev/tpm0 failed"),
        };
        if n != 20 || resp[6..10] != [0, 0, 0, 0] || resp[10..12] != [0, 8] {
            return Err("GetRandom response through /dev/tpm0 malformed");
        }
        // The second fd has no pending response of its own: its
        // read is EOF, not fd A's response.
        let mut other = [0u8; 64];
        match narf_scheduler::block_on(fd_b.read(0, &mut other)) {
            Ok(0) => {}
            _ => return Err("second /dev/tpm0 fd observed the first fd's response"),
        }

        // A PCR extend through the published node lands on the
        // device (production frame builder, production transport).
        let digest: [u8; 32] = [0x77; 32];
        let ext = tpm::build_pcr_extend_request(4, &digest);
        match narf_scheduler::block_on(fd_a.write(0, &ext)) {
            Ok(n) if n == ext.len() => {}
            _ => return Err("PCR_Extend write through /dev/tpm0 failed"),
        }
        let mut rsp = [0u8; 19];
        match narf_scheduler::block_on(fd_a.read(0, &mut rsp)) {
            // TPM_ST_SESSIONS, size 19, success, parameterSize 0, then
            // TPMS_AUTH_RESPONSE (empty nonce, attributes, empty HMAC).
            Ok(19)
                if rsp
                    == [
                        0x80, 0x02, 0, 0, 0, 19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ] => {}
            _ => return Err("PCR_Extend response through /dev/tpm0 malformed"),
        }
        let want_pcr = pcr_extend_value(&[0u8; 32], &digest);
        if dev.pcr(4) != want_pcr {
            return Err("device PCR 4 does not reflect the /dev/tpm0 extend");
        }

        // The RM node is live too: a GetRandom round-trip through
        // its own per-open instance.
        let rm_node = dev_root
            .lookup("tpmrm0")
            .ok_or("/dev/tpmrm0 vanished after publication")?;
        let fd_rm = open(&rm_node)?;
        match narf_scheduler::block_on(fd_rm.write(0, &cmd)) {
            Ok(n) if n == cmd.len() => {}
            _ => return Err("GetRandom write through /dev/tpmrm0 failed"),
        }
        let mut rm_resp = [0u8; 64];
        match narf_scheduler::block_on(fd_rm.read(0, &mut rm_resp)) {
            Ok(20) if rm_resp[6..10] == [0, 0, 0, 0] => {}
            _ => return Err("GetRandom response through /dev/tpmrm0 malformed"),
        }

        // The sysfs surface: navigate the published class tree
        // (not the registration API — presence is the assertion).
        let sysfs = narf_filesystem::sysfs::sysfs_root();
        let tpm0 = sysfs
            .get_child("class")
            .and_then(|c| c.get_child("tpm"))
            .and_then(|c| c.get_child("tpm0"))
            .ok_or("/sys/class/tpm/tpm0 missing after publication")?;
        if tpm0.attr_show("tpm_version_major").as_deref() != Some("2\n") {
            return Err("tpm_version_major != '2\\n' on the published class");
        }
        // `pcrs` reads back the extend through the published
        // surface: PCR 4's SHA-256 bank shows the chain value, in
        // the bridge's uppercase space-separated format. (The
        // SHA-1 bank is not implemented by the model, so its field
        // is the bridge's "??" — not asserted.)
        let pcrs = tpm0
            .attr_show("pcrs")
            .ok_or("pcrs attribute missing on the published class")?;
        let mut want_hex = alloc::string::String::new();
        for (i, b) in want_pcr.iter().enumerate() {
            if i > 0 {
                want_hex.push(' ');
            }
            want_hex.push_str(&alloc::format!("{b:02X}"));
        }
        if !pcrs.contains("PCR-04:") || !pcrs.contains(&want_hex) {
            return Err("pcrs does not show the /dev/tpm0 extend on PCR 4");
        }
        // `owned` is live since #941: the model serves
        // TPM_PT_PERMANENT = 0 (no hierarchy auth is set), so the
        // attribute reads a real property value. (Before #941 the
        // model did not implement GetCapability and this assertion
        // pinned the bridge's failure default instead; the bit
        // semantics over nonzero values are pinned separately by
        // the drivers/tpm fixture against a crafted response.)
        if tpm0.attr_show("owned").as_deref() != Some("0\n") {
            return Err("owned != '0\\n' against the model");
        }
        // The remaining GetCapability-backed attributes read the
        // model's identity live through the published surface:
        // manufacturer "NARF", vendor string "NARF fixture TPM",
        // spec revision 159 → "1.59".
        if tpm0.attr_show("manufacturer").as_deref() != Some("NARF\n") {
            return Err("manufacturer does not read the model's identity");
        }
        if tpm0.attr_show("description").as_deref() != Some("NARF fixture TPM\n") {
            return Err("description does not concatenate the model's vendor strings");
        }
        match tpm0.attr_show("caps") {
            Some(caps)
                if caps.contains("manufacturer: NARF") && caps.contains("revision: 1.59") => {}
            _ => return Err("caps does not report the model's identity"),
        }
        Ok(())
    };

    let result = run();
    teardown();
    let _ = (cmd_mem, rsp_mem);
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!(
    "drivers/platform/tpm-publication",
    smoke_tpm_userspace_publication_conversation
);

// ── One command at a time (Linux `chip->tpm_mutex`) ────────────────

/// The CRB model behind a command that takes a while: START.GO reads
/// back set for [`SlowRegs::BUSY_LOOKS`] looks, and only then does the
/// model fetch the command from the host buffer — so a second
/// submitter's bytes would be what it runs.
struct SlowRegs {
    dev: Arc<FakeTpmDevice>,
    /// Looks at START left before the command runs; 0 when none is in
    /// progress.
    busy: AtomicU32,
    /// Looks at START left until a command that never ends is given up;
    /// [`Self::NEVER`] until it is cancelled, 0 when there is none.
    stuck: AtomicU32,
    /// A register was written while a command was in progress.
    mixed: AtomicBool,
}

impl SlowRegs {
    const BUSY_LOOKS: u32 = 4;
    const NEVER: u32 = u32::MAX;
}

impl CrbRegs for SlowRegs {
    fn rd32(&self, offset: u64) -> u32 {
        if offset == tpm::REG_CRB_CTRL_START {
            let stuck = self.stuck.load(Ordering::SeqCst);
            if stuck != 0 {
                if stuck != Self::NEVER {
                    self.stuck.store(stuck - 1, Ordering::SeqCst);
                }
                return CRB_CTRL_START_GO;
            }
            let left = self.busy.load(Ordering::SeqCst);
            if left > 1 {
                self.busy.store(left - 1, Ordering::SeqCst);
                return CRB_CTRL_START_GO;
            }
            if left == 1 {
                self.busy.store(0, Ordering::SeqCst);
                self.dev.wr32(offset, CRB_CTRL_START_GO);
            }
        }
        self.dev.rd32(offset)
    }

    fn wr32(&self, offset: u64, value: u32) {
        if offset == tpm::REG_CRB_CTRL_CANCEL && value & 1 != 0 {
            // The command in progress is given up, not run.
            self.busy.store(0, Ordering::SeqCst);
            if self.stuck.load(Ordering::SeqCst) == Self::NEVER {
                self.stuck.store(Self::BUSY_LOOKS, Ordering::SeqCst);
            }
        } else if (offset == tpm::REG_CRB_CTRL_CANCEL || offset == tpm::REG_CRB_CTRL_START)
            && !matches!(self.stuck.load(Ordering::SeqCst), 0 | Self::NEVER)
        {
            // The cancel is not through yet.
            self.mixed.store(true, Ordering::SeqCst);
        }
        if self.busy.load(Ordering::SeqCst) != 0 {
            self.mixed.store(true, Ordering::SeqCst);
        }
        if offset == tpm::REG_CRB_CTRL_START && value & CRB_CTRL_START_GO != 0 {
            self.busy.store(Self::BUSY_LOOKS, Ordering::SeqCst);
            return;
        }
        self.dev.wr32(offset, value);
    }

    fn rd8(&self, offset: u64) -> u8 {
        self.dev.rd8(offset)
    }

    fn wr8(&self, offset: u64, value: u8) {
        self.dev.wr8(offset, value);
    }
}

/// A started CRB model, slow to answer, with the host buffers it was
/// programmed with.
struct SlowChip {
    regs: SlowRegs,
    wire: tpm::Wire,
    _buffers: [Vec<u8>; 2],
}

#[inline(never)]
fn slow_chip() -> Option<SlowChip> {
    let mut dev = FakeTpmDevice::crb();
    let mut cmd_mem = alloc::vec![0u8; 4096];
    let mut rsp_mem = alloc::vec![0u8; 4096];
    let cmd_ptr = cmd_mem.as_mut_ptr();
    let rsp_ptr = rsp_mem.as_mut_ptr();
    dev.attach_buffers(cmd_ptr, 4096, rsp_ptr, 4096);
    let dev = Arc::new(dev);
    tpm::crb_acquire_and_program(
        dev.as_ref(),
        cmd_ptr as u64,
        4096,
        rsp_ptr as u64,
        4096,
        narf_time::Deadline::after_ms(750),
    )
    .ok()?;
    let startup = narf_tpm::tpm2::startup(narf_tpm::tpm2::TPM_SU_CLEAR);
    submit_crb_sync(&dev, cmd_ptr, rsp_ptr, &startup).ok()?;
    if !dev.is_started() {
        return None;
    }
    Some(SlowChip {
        regs: SlowRegs {
            dev,
            busy: AtomicU32::new(0),
            stuck: AtomicU32::new(0),
            mixed: AtomicBool::new(false),
        },
        wire: tpm::Wire::Crb {
            cmd: tpm::SendBufPtr::new(cmd_ptr),
            cmd_dma: cmd_ptr as u64,
            cmd_len: 4096,
            rsp: tpm::SendBufPtr::new(rsp_ptr),
            rsp_dma: rsp_ptr as u64,
            rsp_len: 4096,
        },
        _buffers: [cmd_mem, rsp_mem],
    })
}

/// Poll two futures in turn until both are done, `a` first, as the
/// executor would two tasks.
fn run_both<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let mut a = core::pin::pin!(a);
    let mut b = core::pin::pin!(b);
    let mut a_out = None;
    let mut b_out = None;
    narf_scheduler::block_on_spin(core::future::poll_fn(|cx| {
        if a_out.is_none() {
            if let Poll::Ready(out) = a.as_mut().poll(cx) {
                a_out = Some(out);
            }
        }
        if b_out.is_none() {
            if let Poll::Ready(out) = b.as_mut().poll(cx) {
                b_out = Some(out);
            }
        }
        match (a_out.take(), b_out.take()) {
            (Some(a), Some(b)) => Poll::Ready((a, b)),
            (a, b) => {
                a_out = a;
                b_out = b;
                Poll::Pending
            }
        }
    }))
}

/// Whether `resp` answers a TPM2_GetRandom for `n` bytes.
fn answers_random(resp: &Result<Vec<u8>, tpm::TpmError>, n: u16) -> bool {
    matches!(resp, Ok(r) if r.len() == 12 + usize::from(n)
        && r[6..10] == [0u8; 4]
        && r[10..12] == n.to_be_bytes())
}

/// Three GetRandoms of `n` bytes through the chip's mutex; whether
/// each got its own answer.
async fn three_randoms(ops: &tpm::ChipOps, chip: &SlowChip, n: u16) -> bool {
    let cmd = narf_tpm::tpm2::get_random(n);
    for _ in 0..3 {
        let resp = ops.submit(&chip.regs, chip.wire, &cmd).await;
        if !answers_random(&resp, n) {
            return false;
        }
    }
    true
}

/// Two submitters on one chip: every command gets its own answer and
/// no register is written while another's command is in progress.
fn smoke_tpm_submitters_take_turns() -> TestResult {
    let Some(chip) = slow_chip() else {
        return TestResult::Fail("CRB model did not start");
    };
    let ops = tpm::ChipOps::new();
    let own_answers = run_both(
        three_randoms(&ops, &chip, 8),
        three_randoms(&ops, &chip, 24),
    );
    if own_answers != (true, true) {
        return TestResult::Fail("a submitter got another command's answer");
    }
    if chip.regs.mixed.load(Ordering::SeqCst) {
        return TestResult::Fail("a register was written during another's command");
    }
    if chip.regs.dev.go_count() != 7 {
        return TestResult::Fail("not every command ran exactly once");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/tpm-ops", smoke_tpm_submitters_take_turns);

/// A submitter whose future is dropped with its command in progress
/// does not leave the chip to the next one half way: the command is
/// cancelled first.
fn smoke_tpm_abandoned_command_is_cancelled() -> TestResult {
    let Some(chip) = slow_chip() else {
        return TestResult::Fail("CRB model did not start");
    };
    let ops = tpm::ChipOps::new();
    let sent = chip.regs.dev.go_count();
    {
        let cmd = narf_tpm::tpm2::get_random(8);
        let mut abandoned = core::pin::pin!(ops.submit(&chip.regs, chip.wire, &cmd));
        let mut cx = Context::from_waker(Waker::noop());
        if abandoned.as_mut().poll(&mut cx).is_ready() || chip.regs.busy.load(Ordering::SeqCst) == 0
        {
            return TestResult::Fail("the command did not stay in progress");
        }
    }
    let cmd = narf_tpm::tpm2::get_random(24);
    let resp = narf_scheduler::block_on_spin(ops.submit(&chip.regs, chip.wire, &cmd));
    if !answers_random(&resp, 24) {
        return TestResult::Fail("the next command did not get its own answer");
    }
    if !chip.regs.dev.cancel_seen() || chip.regs.mixed.load(Ordering::SeqCst) {
        return TestResult::Fail("the abandoned command was not cancelled first");
    }
    if chip.regs.dev.go_count() != sent + 1 {
        return TestResult::Fail("the abandoned command ran");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-ops",
    smoke_tpm_abandoned_command_is_cancelled
);

/// Suspend and shutdown wait for the command in progress and take the
/// chip away: later commands are refused without reaching it, until
/// the resume — or, after a shutdown, for good.
fn smoke_tpm_suspend_and_shutdown_take_the_chip() -> TestResult {
    use narf_tpm::tpm2;

    let Some(chip) = slow_chip() else {
        return TestResult::Fail("CRB model did not start");
    };
    let (regs, wire) = (&chip.regs, chip.wire);
    let ops = tpm::ChipOps::new();
    let random = tpm2::get_random(8);

    let (resp, suspended) = run_both(ops.submit(regs, wire, &random), ops.suspend(regs, wire));
    if !answers_random(&resp, 8) || suspended.is_err() || regs.mixed.load(Ordering::SeqCst) {
        return TestResult::Fail("suspend did not wait for the command in progress");
    }
    // The model stops at any Shutdown, like a TPM losing power.
    if regs.dev.is_started() {
        return TestResult::Fail("suspend sent no TPM2_Shutdown");
    }
    let sent = regs.dev.go_count();
    let refused = narf_scheduler::block_on_spin(ops.submit(regs, wire, &random));
    if refused != Err(tpm::TpmError::NotPresent) || regs.dev.go_count() != sent {
        return TestResult::Fail("a suspended chip was sent a command");
    }

    // Resume; the firmware's Startup(STATE) comes from the fixture.
    ops.resume();
    let startup = tpm2::startup(tpm2::TPM_SU_STATE);
    if narf_scheduler::block_on_spin(ops.submit(regs, wire, &startup)).is_err() {
        return TestResult::Fail("a resumed chip refused a command");
    }

    let (resp, shut_down) = run_both(ops.submit(regs, wire, &random), ops.shut_down(regs, wire));
    if !answers_random(&resp, 8)
        || !matches!(&shut_down, Ok(r) if r.len() == 10 && r[6..10] == [0u8; 4])
        || regs.mixed.load(Ordering::SeqCst)
        || regs.dev.is_started()
    {
        return TestResult::Fail("shutdown did not follow the command in progress");
    }
    let sent = regs.dev.go_count();
    ops.resume();
    let refused = narf_scheduler::block_on_spin(ops.submit(regs, wire, &random));
    if refused != Err(tpm::TpmError::NotPresent) || regs.dev.go_count() != sent {
        return TestResult::Fail("a shut-down chip was sent a command");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-ops",
    smoke_tpm_suspend_and_shutdown_take_the_chip
);

/// A resume touches no register: a kernel task may have a command in
/// progress that the suspend could not wait for, and it gets its answer.
/// The next command tells the chip again where the buffers are, which it
/// lost with its power.
fn smoke_tpm_resume_leaves_a_command_alone() -> TestResult {
    let Some(chip) = slow_chip() else {
        return TestResult::Fail("CRB model did not start");
    };
    let (regs, wire) = (&chip.regs, chip.wire);
    let ops = tpm::ChipOps::new();
    {
        let cmd = narf_tpm::tpm2::get_random(8);
        let mut held = core::pin::pin!(ops.submit(regs, wire, &cmd));
        let mut cx = Context::from_waker(Waker::noop());
        if held.as_mut().poll(&mut cx).is_ready() || regs.busy.load(Ordering::SeqCst) == 0 {
            return TestResult::Fail("the command did not stay in progress");
        }
        ops.resume();
        if regs.mixed.load(Ordering::SeqCst) {
            return TestResult::Fail("the resume wrote a register during a command");
        }
        let resp = narf_scheduler::block_on_spin(held);
        if !answers_random(&resp, 8) || regs.mixed.load(Ordering::SeqCst) {
            return TestResult::Fail("a command across a resume did not get its answer");
        }
    }
    regs.wr32(tpm::REG_CRB_CMD_LO, 0);
    regs.wr32(tpm::REG_CRB_RSP_LO, 0);
    let cmd = narf_tpm::tpm2::get_random(24);
    for _ in 0..2 {
        let resp = narf_scheduler::block_on_spin(ops.submit(regs, wire, &cmd));
        if !answers_random(&resp, 24) || regs.dev.bad_buffer_addr() {
            return TestResult::Fail("the chip was not told of its buffers after a resume");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-ops",
    smoke_tpm_resume_leaves_a_command_alone
);

/// Which chips are hwrng sources (Linux `crb_acpi_probe`'s "Disabling
/// hwrng"): all but an AMD system's CRB, and there a Pluton is one.
fn smoke_tpm_hwrng_amd_rule() -> TestResult {
    use crate::tpm::{hwrng_disabled, TpmKind};

    // ACPI TPM2 start methods: 2 ACPI, 6 memory mapped (TIS), 7 CRB,
    // 8 CRB with the ACPI start method, 13 Pluton.
    for start_method in [2, 7, 8] {
        if !hwrng_disabled(TpmKind::Crb, true, start_method) {
            return TestResult::Fail("an AMD fTPM must not be an hwrng source");
        }
        if hwrng_disabled(TpmKind::Crb, false, start_method) {
            return TestResult::Fail("a CRB TPM on another CPU is an hwrng source");
        }
    }
    if hwrng_disabled(TpmKind::Crb, true, 13) {
        return TestResult::Fail("a Pluton is an hwrng source on AMD too");
    }
    if hwrng_disabled(TpmKind::Tis, true, 6) || hwrng_disabled(TpmKind::Tis, false, 6) {
        return TestResult::Fail("a discrete TPM is an hwrng source on any CPU");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/tpm-hwrng", smoke_tpm_hwrng_amd_rule);

/// A TIS chip that answers at once is never waited for: the first byte
/// of a command goes out without EXPECT, which only that byte brings.
fn smoke_tpm_tis_first_byte_does_not_wait() -> TestResult {
    let dev = Arc::new(FakeTpmDevice::tis());
    let startup = narf_tpm::tpm2::startup(narf_tpm::tpm2::TPM_SU_CLEAR);
    let mut submit = core::pin::pin!(tpm::submit_tis_over(dev.as_ref(), &startup));
    let mut cx = Context::from_waker(Waker::noop());
    match submit.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(resp)) if resp.len() == 10 && dev.is_started() => {}
        Poll::Ready(_) => return TestResult::Fail("Startup over TIS failed"),
        Poll::Pending => return TestResult::Fail("a ready TIS chip was waited for"),
    }
    if dev.dropped_fifo_bytes() != 0 {
        return TestResult::Fail("the chip dropped bytes of the command");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-ops",
    smoke_tpm_tis_first_byte_does_not_wait
);

#[inline(never)]
fn lossy_tis_chip(transfers: u32) -> Arc<FakeTpmDevice> {
    let dev = Arc::new(FakeTpmDevice::tis());
    dev.set_tis_lossy(transfers);
    dev
}

/// Linux `tpm_tis_send_data` and `tpm_tis_send_main`: a chip that stops
/// expecting bytes in the middle of a command lost some. The command is
/// sent again at once, and given up after `TPM_RETRY` (50) times.
fn smoke_tpm_tis_lost_bytes_are_sent_again() -> TestResult {
    let startup = narf_tpm::tpm2::startup(narf_tpm::tpm2::TPM_SU_CLEAR);
    let dev = lossy_tis_chip(2);
    let resp = narf_scheduler::block_on_spin(tpm::submit_tis_over(dev.as_ref(), &startup));
    if !matches!(&resp, Ok(r) if r.len() == 10) || !dev.is_started() {
        return TestResult::Fail("a command that was lost twice did not get through");
    }
    let dev = lossy_tis_chip(1_000);
    let resp = narf_scheduler::block_on_spin(tpm::submit_tis_over(dev.as_ref(), &startup));
    if resp != Err(tpm::TpmError::Io) {
        return TestResult::Fail("a chip that loses every command reported no I/O error");
    }
    if dev.tis_lossy() != 950 {
        return TestResult::Fail("a lost command was not sent 50 times");
    }
    if dev.is_started() || dev.tis_locality() {
        return TestResult::Fail("a lost command ran, or left the locality held");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-ops",
    smoke_tpm_tis_lost_bytes_are_sent_again
);

#[inline(never)]
fn tis_chip_without_valid(transfers: u32, vendor: u16) -> Arc<FakeTpmDevice> {
    let dev = Arc::new(FakeTpmDevice::tis());
    dev.set_tis_no_valid(transfers, vendor);
    dev
}

/// Linux `TPM_TIS_STATUS_VALID_RETRY`: when STS.VALID stays away, an
/// Infineon chip is sent the command again (`-EAGAIN`). Any other chip has
/// run out of time (`-ETIME`).
fn smoke_tpm_tis_infineon_without_valid_is_sent_again() -> TestResult {
    const INFINEON: u16 = 0x15D1;
    const NUVOTON: u16 = 0x1050;

    let startup = narf_tpm::tpm2::startup(narf_tpm::tpm2::TPM_SU_CLEAR);
    let dev = tis_chip_without_valid(1, INFINEON);
    let resp = narf_scheduler::block_on_spin(tpm::submit_tis_over(dev.as_ref(), &startup));
    if !matches!(&resp, Ok(r) if r.len() == 10) || !dev.is_started() {
        return TestResult::Fail("a command whose VALID got stuck was not sent again");
    }
    let dev = tis_chip_without_valid(2, NUVOTON);
    let resp = narf_scheduler::block_on_spin(tpm::submit_tis_over(dev.as_ref(), &startup));
    if resp != Err(tpm::TpmError::BusyTimeout) {
        return TestResult::Fail("another vendor's chip without VALID reported no timeout");
    }
    if dev.tis_no_valid() != 1 {
        return TestResult::Fail("another vendor's chip was not tried exactly once");
    }
    if dev.is_started() || dev.tis_locality() {
        return TestResult::Fail("a failed command ran, or left the locality held");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-ops",
    smoke_tpm_tis_infineon_without_valid_is_sent_again
);

/// Spawn a plain kernel task that only this CPU runs.
fn spawn_here(task: impl Future<Output = ()> + Send + 'static) {
    let mut spec = narf_scheduler::TaskSpec::unthrottled();
    let cpu = narf_lib::percpu::current_cpu() as u32;
    spec.affinity = narf_scheduler::Affinity::pinned(narf_scheduler::CpuId(cpu));
    narf_scheduler::spawn_with_spec(task, spec);
}

/// The power-off from a plain kernel task: the chip is held by a task of
/// the same CPU that sleeps with a command in progress. The CPU runs it
/// until it is done, and runs nothing when the chip is free.
fn smoke_tpm_chip_held_on_this_cpu_comes_free() -> TestResult {
    let Some(SlowChip {
        regs,
        wire,
        _buffers,
    }) = slow_chip()
    else {
        return TestResult::Fail("CRB model did not start");
    };
    let regs = Arc::new(regs);
    let ops = Arc::new(tpm::ChipOps::new());
    let answered = Arc::new(AtomicBool::new(false));
    narf_scheduler::__reset_queues_for_test();
    let (task_regs, task_ops, task_answered) = (regs.clone(), ops.clone(), answered.clone());
    spawn_here(async move {
        let cmd = narf_tpm::tpm2::get_random(8);
        let resp = task_ops.submit(task_regs.as_ref(), wire, &cmd).await;
        task_answered.store(answers_random(&resp, 8), Ordering::SeqCst);
    });
    for _ in 0..64 {
        if regs.busy.load(Ordering::SeqCst) != 0 {
            break;
        }
        let _ = narf_scheduler::poll_one_round_nested();
    }
    if regs.busy.load(Ordering::SeqCst) == 0 {
        return TestResult::Fail("the command did not stay in progress");
    }
    let held = ops.lock_running_others(narf_time::Deadline::after_ms(5_000));
    if held.is_none() || !answered.load(Ordering::SeqCst) {
        return TestResult::Fail("the task that holds the chip could not finish");
    }
    drop(held);

    let ran = Arc::new(AtomicBool::new(false));
    let task_ran = ran.clone();
    spawn_here(async move { task_ran.store(true, Ordering::SeqCst) });
    let held = ops.lock_running_others(narf_time::Deadline::after_ms(5_000));
    let others_ran = ran.load(Ordering::SeqCst);
    let free = held.is_some();
    drop(held);
    narf_scheduler::run_until_empty();
    if !free || others_ran {
        return TestResult::Fail("another task ran although the chip was free");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-ops",
    smoke_tpm_chip_held_on_this_cpu_comes_free
);

/// A TPM that takes a few polls over a command and answers with it.
struct EchoDevice;

#[async_trait]
impl TpmDevice for EchoDevice {
    fn get_info(&self) -> TpmInfo {
        TpmInfo {
            manufacturer: 0,
            version: 2,
            spec_level: 159,
        }
    }

    async fn submit_raw(&self, cmd: &[u8]) -> Result<Vec<u8>, HighLevelTpmError> {
        for _ in 0..3 {
            narf_time::usleep_range(50, 100).await;
        }
        Ok(cmd.to_vec())
    }

    async fn get_random(&self, _bytes: u16) -> Result<Vec<u8>, HighLevelTpmError> {
        Err(HighLevelTpmError::NotPresent)
    }

    async fn extend_pcr(&self, _pcr: u32, _digest: &[u8]) -> Result<(), HighLevelTpmError> {
        Err(HighLevelTpmError::NotPresent)
    }

    async fn read_pcr(&self, _pcr: u32) -> Result<Vec<u8>, HighLevelTpmError> {
        Err(HighLevelTpmError::NotPresent)
    }
}

/// Hibernation seals its image key from a plain kernel task, after the
/// snapshot: the transport's `submit` ends there, and no other task of
/// the CPU runs meanwhile (what it changed would not be in the image).
fn smoke_tpm_transport_in_a_plain_task_runs_no_other() -> TestResult {
    use narf_drivers_tpm::devfs_bridge::TpmTransport;

    const COMMAND: [u8; 4] = [1, 2, 3, 4];
    let other_polls = Arc::new(AtomicU32::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let answered = Arc::new(AtomicBool::new(false));
    let alone = Arc::new(AtomicBool::new(false));
    narf_scheduler::__reset_queues_for_test();
    let (task_polls, task_done) = (other_polls.clone(), done.clone());
    spawn_here(async move {
        while !task_done.load(Ordering::SeqCst) {
            task_polls.fetch_add(1, Ordering::SeqCst);
            narf_scheduler::yield_now().await;
        }
    });
    let (task_answered, task_alone) = (answered.clone(), alone.clone());
    spawn_here(async move {
        let transport = tpm::RegistryTransport::new(Arc::new(EchoDevice));
        let polls = other_polls.load(Ordering::SeqCst);
        let resp = transport.submit(&COMMAND);
        task_alone.store(
            other_polls.load(Ordering::SeqCst) == polls,
            Ordering::SeqCst,
        );
        task_answered.store(resp.as_deref() == Ok(&COMMAND[..]), Ordering::SeqCst);
        done.store(true, Ordering::SeqCst);
    });
    narf_scheduler::run_until_empty();
    if !answered.load(Ordering::SeqCst) {
        return TestResult::Fail("a submit from a plain task got no answer");
    }
    if !alone.load(Ordering::SeqCst) {
        return TestResult::Fail("another task ran during the submit");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-ops",
    smoke_tpm_transport_in_a_plain_task_runs_no_other
);
