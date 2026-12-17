// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/x86/poly1305.h (the
// dispatch: scalar below 288 bytes, then AVX-512 / AVX2 / AVX in 4 KiB
// kernel-FPU sections, AVX-512 off on Skylake-X),
// lib/crypto/x86/poly1305-x86_64-cryptogams.pl (the scalar base 2^64,
// AVX and AVX2 base 2^26 and AVX-512F paths exist there, and AVX-512
// takes runs of 512 bytes and more; no code taken), lib/crypto/poly1305.c.
// Linux kernel credits: see LICENSES.md.

//! Poly1305 (RFC 8439 §2.5) with the accumulator in radix 2^64: `h` is
//! three words (`h2` a few bits), `r` two clamped words, and each
//! 16-byte block costs four 64×64→128 multiplies (`mul`, constant
//! time) instead of the 26-bit-limb code's twenty-five 32×32.
//!
//! Reduction uses the clamp: the top word of `r` is a multiple of four,
//! so `h1 · r1 · 2^128 = h1 · (r1/4) · 2^130 ≡ h1 · 5(r1/4)` and
//! `s1 = r1 + r1/4` folds the high product back down (Bernstein, "The
//! Poly1305-AES message-authentication code", 2005, §2-3).
//!
//! No vector registers are used, so this needs no SIMD section: the
//! library [`crate::poly1305::Poly1305`] uses it on every x86_64 CPU.
//!
//! Runs of 288 bytes and more (Linux's cut-over) go to a vector unit,
//! `N` blocks at a time (Goll & Gueron, "Vectorization of Poly1305
//! message authentication code", ITNG 2015): `N` interleaved
//! accumulators in radix 2^26, one per 64-bit lane, each multiplied by
//! `r^N` per step with `vpmuludq`; the last step of a section multiplies
//! the lanes by the powers `r^N … r^1` that match the blocks they hold
//! instead, so their sum is the serial result. The sum is folded back
//! into the radix-2^64 state at the end of every 4 KiB section. The
//! units ([`PolyIsa`]): AVX (`xmm`, two lanes), AVX2 (`ymm`, four) and
//! AVX-512F (`zmm`, eight; sections of 512 bytes and more, not on
//! Skylake-X), the widest the CPU has.
//!
//! QEMU's TCG has no AVX-512, so the kernel tests never run that path:
//! it is checked against the scalar code on the CPU before first use
//! ([`avx512_verified`]). Nothing branches on, or indexes
//! memory with, the key or the message.

use core::sync::atomic::{AtomicU8, Ordering};

use zeroize::Zeroize;

use crate::simd::{caps, section_wide};

/// Shortest run of whole blocks the library sends to a vector unit
/// (Linux: `POLY1305_BLOCK_SIZE * 18`).
const VEC_MIN: usize = 288;
/// Bytes per SIMD section (Linux: `SZ_4K`).
const CHUNK: usize = 4096;
/// Shortest section AVX / AVX2 take (where Linux's assembly leaves base
/// 2^64 for base 2^26).
const AVX_MIN: usize = 128;
/// Shortest section AVX-512 takes (Linux's assembly: 512 bytes).
const AVX512_MIN: usize = 512;
/// Low 26 bits.
const M26: u64 = (1 << 26) - 1;

/// A vector unit for long runs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum PolyIsa {
    /// AVX (VEX-encoded `xmm`): two lanes.
    Avx,
    /// AVX2 (`ymm`): four lanes.
    Avx2,
    /// AVX-512F (`zmm`): eight lanes.
    Avx512,
}

impl PolyIsa {
    /// Every unit, narrowest first.
    pub(crate) const ALL: [PolyIsa; 3] = [PolyIsa::Avx, PolyIsa::Avx2, PolyIsa::Avx512];

    /// Bytes per step (one block per lane).
    pub(crate) fn group(self) -> usize {
        match self {
            PolyIsa::Avx => 32,
            PolyIsa::Avx2 => 64,
            PolyIsa::Avx512 => 128,
        }
    }
}

/// Whether this CPU has `isa` (AVX-512: F/BW/VL with the `zmm` state
/// enabled, as the crate's other AVX-512 code requires).
pub(crate) fn supported(isa: PolyIsa) -> bool {
    let c = caps();
    match isa {
        PolyIsa::Avx => c.avx,
        PolyIsa::Avx2 => c.avx2,
        PolyIsa::Avx512 => c.avx512,
    }
}

/// The library's unit for a section of `len` bytes (Linux
/// `poly1305_blocks`: AVX-512 where usable and not Skylake-X, else
/// AVX2, else AVX).
fn pick(len: usize) -> Option<PolyIsa> {
    let c = caps();
    if len >= AVX512_MIN && c.avx512 && !c.skylake_x && avx512_verified() {
        Some(PolyIsa::Avx512)
    } else if len >= AVX_MIN && c.avx2 {
        Some(PolyIsa::Avx2)
    } else if len >= AVX_MIN && c.avx {
        Some(PolyIsa::Avx)
    } else {
        None
    }
}

/// A value mod 2^130 - 5 in five 26-bit limbs (lazily reduced).
type Limbs = [u64; 5];

/// `a * b` mod 2^130 - 5, limbs carried back below 2^26 (the top one
/// may exceed it by the last carry's few bits).
fn mul26(a: &Limbs, b: &Limbs) -> Limbs {
    let s: [u64; 5] = core::array::from_fn(|i| b[i] * 5);
    let d0 = a[0] * b[0] + a[1] * s[4] + a[2] * s[3] + a[3] * s[2] + a[4] * s[1];
    let d1 = a[0] * b[1] + a[1] * b[0] + a[2] * s[4] + a[3] * s[3] + a[4] * s[2];
    let d2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * s[4] + a[4] * s[3];
    let d3 = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * s[4];
    let d4 = a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0];
    carry26([d0, d1, d2, d3, d4])
}

/// Carry limbs down to 26 bits, folding the top carry back times five.
fn carry26(d: [u64; 5]) -> Limbs {
    let mut h = [0u64; 5];
    let mut c = 0u64;
    for i in 0..5 {
        let t = d[i] + c;
        h[i] = t & M26;
        c = t >> 26;
    }
    h[0] += c * 5;
    let c = h[0] >> 26;
    h[0] &= M26;
    h[1] += c;
    h
}

/// Radix 2^64 (`h2` a few bits) to radix 2^26.
fn to26(h: [u64; 3]) -> Limbs {
    [
        h[0] & M26,
        (h[0] >> 26) & M26,
        ((h[0] >> 52) | (h[1] << 12)) & M26,
        (h[1] >> 14) & M26,
        (h[1] >> 40) | (h[2] << 24),
    ]
}

/// Radix 2^26 (limbs below 2^32) back to radix 2^64, below 2^130 + 2^64.
fn from26(l: Limbs) -> [u64; 3] {
    let l = carry26(l);
    let lo = u128::from(l[0])
        | u128::from(l[1]) << 26
        | u128::from(l[2]) << 52
        | u128::from(l[3]) << 78
        | u128::from(l[4] & 0xFF_FFFF) << 104;
    [lo as u64, (lo >> 64) as u64, l[4] >> 24]
}

/// Per-lane multipliers for one vector step: limbs `r0..r4`, then
/// `5·r1..5·r4`, each as `N` 64-bit lanes (one register).
#[repr(C, align(64))]
struct Table<const N: usize>([[u64; N]; 9]);

impl<const N: usize> Table<N> {
    fn new(lanes: [&Limbs; N]) -> Self {
        let mut t = [[0u64; N]; 9];
        for (j, r) in lanes.iter().enumerate() {
            for i in 0..5 {
                t[i][j] = r[i];
            }
            for i in 1..5 {
                t[4 + i][j] = r[i] * 5;
            }
        }
        Table(t)
    }
}

impl<const N: usize> Drop for Table<N> {
    fn drop(&mut self) {
        self.0.as_flattened_mut().zeroize();
    }
}

/// `d += h · t[i]` (`first`: `d = h · t[i]`), one register of the table
/// as a memory operand; `$w` the register prefix, `$s` its bytes.
macro_rules! mac {
    ($w:literal, $s:literal, $d:literal, $h:literal, $i:literal, first) => {
        concat!(
            "vpmuludq ",
            $w,
            $d,
            ", ",
            $w,
            $h,
            ", [{t} + ",
            $s,
            "*",
            $i,
            "]\n"
        )
    };
    ($w:literal, $s:literal, $d:literal, $h:literal, $i:literal) => {
        concat!(
            "vpmuludq ",
            $w,
            "10, ",
            $w,
            $h,
            ", [{t} + ",
            $s,
            "*",
            $i,
            "]\n",
            "vpaddq ",
            $w,
            $d,
            ", ",
            $w,
            $d,
            ", ",
            $w,
            "10\n",
        )
    };
}

/// One vector unit's step loop: `$w` the register prefix, `$s` the
/// register bytes, `$mov` / `$and` / `$or` the encodings for that width
/// (EVEX needs the `q` forms), `$ones` an all-ones `$w`15.
macro_rules! steps_fn {
    (
        $name:ident, $w:literal, $s:literal, $mov:literal, $and:literal, $or:literal,
        $ones:literal, $doc:literal
    ) => {
        #[doc = $doc]
        ///
        /// `n` (at least 1) steps of one block per lane at `m` on the
        /// radix-2^26 lane accumulators at `h` (limb-major: five
        /// registers), multiplying by the table at `t` (nine registers).
        ///
        /// # Safety
        /// Inside [`crate::simd::section_wide`] at the matching level on a
        /// CPU with the unit; `m` holds `n` steps of readable bytes, `h`
        /// five registers of writable `u64`, `t` nine readable.
        unsafe fn $name(h: *mut u64, m: *const u8, n: usize, t: *const u64) {
            // SAFETY: per the contract.
            unsafe {
                core::arch::asm!(
                    concat!($mov, " ", $w, "0, [{h}]"),
                    concat!($mov, " ", $w, "1, [{h} + ", $s, "]"),
                    concat!($mov, " ", $w, "2, [{h} + 2*", $s, "]"),
                    concat!($mov, " ", $w, "3, [{h} + 3*", $s, "]"),
                    concat!($mov, " ", $w, "4, [{h} + 4*", $s, "]"),
                    // Limb mask 2^26 - 1 and the 2^128 pad bit (bit 24 of
                    // limb 4).
                    $ones,
                    concat!("vpsrlq ", $w, "14, ", $w, "15, 63"),
                    concat!("vpsllq ", $w, "14, ", $w, "14, 24"),
                    concat!("vpsrlq ", $w, "15, ", $w, "15, 38"),
                    "2:",
                    // One block per lane: the quadword unpack gives each
                    // 64-bit lane one block's low and high halves.
                    concat!($mov, " ", $w, "5, [{m}]"),
                    concat!($mov, " ", $w, "6, [{m} + ", $s, "]"),
                    concat!("vpunpcklqdq ", $w, "7, ", $w, "5, ", $w, "6"),
                    concat!("vpunpckhqdq ", $w, "8, ", $w, "5, ", $w, "6"),
                    concat!($and, " ", $w, "5, ", $w, "7, ", $w, "15"),
                    concat!("vpsrlq ", $w, "6, ", $w, "7, 26"),
                    concat!($and, " ", $w, "6, ", $w, "6, ", $w, "15"),
                    concat!("vpsrlq ", $w, "9, ", $w, "7, 52"),
                    concat!("vpsllq ", $w, "10, ", $w, "8, 12"),
                    concat!($or, " ", $w, "9, ", $w, "9, ", $w, "10"),
                    concat!($and, " ", $w, "9, ", $w, "9, ", $w, "15"),
                    concat!("vpsrlq ", $w, "10, ", $w, "8, 14"),
                    concat!($and, " ", $w, "10, ", $w, "10, ", $w, "15"),
                    concat!("vpsrlq ", $w, "8, ", $w, "8, 40"),
                    concat!($or, " ", $w, "8, ", $w, "8, ", $w, "14"),
                    concat!("vpaddq ", $w, "0, ", $w, "0, ", $w, "5"),
                    concat!("vpaddq ", $w, "1, ", $w, "1, ", $w, "6"),
                    concat!("vpaddq ", $w, "2, ", $w, "2, ", $w, "9"),
                    concat!("vpaddq ", $w, "3, ", $w, "3, ", $w, "10"),
                    concat!("vpaddq ", $w, "4, ", $w, "4, ", $w, "8"),
                    // d = h * r, the 2^130 overflow folded as 5·r.
                    mac!($w, $s, "5", "0", "0", first), mac!($w, $s, "5", "1", "8"),
                    mac!($w, $s, "5", "2", "7"), mac!($w, $s, "5", "3", "6"),
                    mac!($w, $s, "5", "4", "5"),
                    mac!($w, $s, "6", "0", "1", first), mac!($w, $s, "6", "1", "0"),
                    mac!($w, $s, "6", "2", "8"), mac!($w, $s, "6", "3", "7"),
                    mac!($w, $s, "6", "4", "6"),
                    mac!($w, $s, "7", "0", "2", first), mac!($w, $s, "7", "1", "1"),
                    mac!($w, $s, "7", "2", "0"), mac!($w, $s, "7", "3", "8"),
                    mac!($w, $s, "7", "4", "7"),
                    mac!($w, $s, "8", "0", "3", first), mac!($w, $s, "8", "1", "2"),
                    mac!($w, $s, "8", "2", "1"), mac!($w, $s, "8", "3", "0"),
                    mac!($w, $s, "8", "4", "8"),
                    mac!($w, $s, "9", "0", "4", first), mac!($w, $s, "9", "1", "3"),
                    mac!($w, $s, "9", "2", "2"), mac!($w, $s, "9", "3", "1"),
                    mac!($w, $s, "9", "4", "0"),
                    // Carry each lane back to 26-bit limbs.
                    concat!("vpsrlq ", $w, "10, ", $w, "5, 26"),
                    concat!($and, " ", $w, "0, ", $w, "5, ", $w, "15"),
                    concat!("vpaddq ", $w, "6, ", $w, "6, ", $w, "10"),
                    concat!("vpsrlq ", $w, "10, ", $w, "6, 26"),
                    concat!($and, " ", $w, "1, ", $w, "6, ", $w, "15"),
                    concat!("vpaddq ", $w, "7, ", $w, "7, ", $w, "10"),
                    concat!("vpsrlq ", $w, "10, ", $w, "7, 26"),
                    concat!($and, " ", $w, "2, ", $w, "7, ", $w, "15"),
                    concat!("vpaddq ", $w, "8, ", $w, "8, ", $w, "10"),
                    concat!("vpsrlq ", $w, "10, ", $w, "8, 26"),
                    concat!($and, " ", $w, "3, ", $w, "8, ", $w, "15"),
                    concat!("vpaddq ", $w, "9, ", $w, "9, ", $w, "10"),
                    concat!("vpsrlq ", $w, "10, ", $w, "9, 26"),
                    concat!($and, " ", $w, "4, ", $w, "9, ", $w, "15"),
                    concat!("vpsllq ", $w, "11, ", $w, "10, 2"),
                    concat!("vpaddq ", $w, "10, ", $w, "10, ", $w, "11"),
                    concat!("vpaddq ", $w, "0, ", $w, "0, ", $w, "10"),
                    concat!("vpsrlq ", $w, "10, ", $w, "0, 26"),
                    concat!($and, " ", $w, "0, ", $w, "0, ", $w, "15"),
                    concat!("vpaddq ", $w, "1, ", $w, "1, ", $w, "10"),
                    concat!("add {m}, 2*", $s),
                    "dec {n}",
                    "jnz 2b",
                    concat!($mov, " [{h}], ", $w, "0"),
                    concat!($mov, " [{h} + ", $s, "], ", $w, "1"),
                    concat!($mov, " [{h} + 2*", $s, "], ", $w, "2"),
                    concat!($mov, " [{h} + 3*", $s, "], ", $w, "3"),
                    concat!($mov, " [{h} + 4*", $s, "], ", $w, "4"),
                    // Leave no key powers or accumulators in registers.
                    "vzeroall",
                    h = in(reg) h,
                    m = inout(reg) m => _,
                    n = inout(reg) n => _,
                    t = in(reg) t,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                    options(nostack),
                );
            }
        }
    };
}

steps_fn!(
    steps_avx,
    "xmm",
    "16",
    "vmovdqu",
    "vpand",
    "vpor",
    "vpcmpeqd xmm15, xmm15, xmm15",
    "AVX: two blocks a step (VEX `xmm`), lanes holding blocks 0, 1."
);
steps_fn!(
    steps_avx2,
    "ymm",
    "32",
    "vmovdqu",
    "vpand",
    "vpor",
    "vpcmpeqd ymm15, ymm15, ymm15",
    "AVX2: four blocks a step, lanes holding blocks 0, 2, 1, 3 (the \
     unpack works within 128-bit halves)."
);
steps_fn!(
    steps_avx512,
    "zmm",
    "64",
    "vmovdqu64",
    "vpandq",
    "vporq",
    "vpternlogq zmm15, zmm15, zmm15, 0xff",
    "AVX-512F: eight blocks a step, lanes holding blocks 0, 4, 1, 5, 2, \
     6, 3, 7. Only `zmm0`-`zmm15` and no mask registers: the crate is not \
     built with AVX-512, so the compiler cannot be told about the others."
);

/// 0: not checked, 1: the AVX-512 path disagreed with the scalar code,
/// 2: it agreed.
static AVX512_OK: AtomicU8 = AtomicU8::new(0);

/// Whether the AVX-512 path gives the scalar tag on this CPU (steady and
/// last steps, several sections, a short tail), checked once.
pub(crate) fn avx512_verified() -> bool {
    match AVX512_OK.load(Ordering::Relaxed) {
        2 => return true,
        1 => return false,
        _ => {}
    }
    if !supported(PolyIsa::Avx512) {
        return false;
    }
    let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x3b) ^ 0xa5);
    let mut msg = [0u8; 1040];
    for (i, b) in msg.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(0x9d) ^ (i >> 7) as u8;
    }
    // Three sections of eight groups (seven steady steps and the last)
    // carried through the radix-2^64 state, a scalar block after each,
    // and a short tail.
    let mut got = Poly64::new(&key);
    let mut want = Poly64::new(&key);
    for _ in 0..3 {
        if !got.update_with(&msg, 0, &|_| Some(PolyIsa::Avx512)) {
            return false;
        }
        want.update_with(&msg, usize::MAX, &|_| None);
    }
    // (Never `update`: its dispatch asks this function.)
    for p in [&mut got, &mut want] {
        p.update_with(&msg[..37], usize::MAX, &|_| None);
    }
    let ok = got.finalize() == want.finalize();
    AVX512_OK.store(if ok { 2 } else { 1 }, Ordering::Relaxed);
    ok
}

/// The tag of `msg` under `key` with `isa` taking every whole group (no
/// length threshold; `None`: scalar only). `None` when the CPU lacks
/// `isa` or no section ran. For the self-check and the tests.
pub(crate) fn tag_with(isa: Option<PolyIsa>, key: &[u8; 32], msg: &[u8]) -> Option<[u8; 16]> {
    let mut p = Poly64::new(key);
    match isa {
        None => {
            p.update_with(msg, usize::MAX, &|_| None);
        }
        Some(isa) => {
            if !supported(isa) {
                return None;
            }
            let ran = p.update_with(msg, 0, &|len| (len >= isa.group()).then_some(isa));
            if !ran && msg.len() >= isa.group() {
                return None;
            }
        }
    }
    Some(p.finalize())
}

/// Poly1305 state in radix 2^64. Key halves and the accumulator are
/// wiped on drop.
#[derive(Clone)]
pub(crate) struct Poly64 {
    h: [u64; 3],
    r: [u64; 2],
    s: [u64; 2],
    buf: [u8; 16],
    buf_len: usize,
}

impl Drop for Poly64 {
    fn drop(&mut self) {
        self.h.zeroize();
        self.r.zeroize();
        self.s.zeroize();
        self.buf.zeroize();
    }
}

fn le64(b: &[u8]) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[..8]);
    u64::from_le_bytes(w)
}

impl Poly64 {
    /// A one-time authenticator for the 32-byte key `r ‖ s`.
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self {
            h: [0; 3],
            r: [
                le64(&key[0..8]) & 0x0FFF_FFFC_0FFF_FFFF,
                le64(&key[8..16]) & 0x0FFF_FFFC_0FFF_FFFC,
            ],
            s: [le64(&key[16..24]), le64(&key[24..32])],
            buf: [0; 16],
            buf_len: 0,
        }
    }

    /// Absorb whole 16-byte blocks of `m`, each with the 2^128 pad bit
    /// `hibit` (1, or 0 for a final short block already padded).
    fn blocks(&mut self, m: &[u8], hibit: u64) {
        let [r0, r1] = self.r;
        let s1 = r1 + (r1 >> 2);
        let [mut h0, mut h1, mut h2] = self.h;
        for b in m.chunks_exact(16) {
            // h += m
            let t0 = u128::from(h0) + u128::from(le64(&b[0..8]));
            let t1 = u128::from(h1) + u128::from(le64(&b[8..16])) + (t0 >> 64);
            h0 = t0 as u64;
            h1 = t1 as u64;
            h2 = h2 + (t1 >> 64) as u64 + hibit;
            // h *= r, folding 2^130 back as 5.
            let d0 = u128::from(h0) * u128::from(r0) + u128::from(h1) * u128::from(s1);
            let d1 = u128::from(h0) * u128::from(r1)
                + u128::from(h1) * u128::from(r0)
                + u128::from(h2) * u128::from(s1);
            let d2 = h2 * r0;
            let d1 = d1 + (d0 >> 64);
            let d2 = d2 + (d1 >> 64) as u64;
            h0 = d0 as u64;
            h1 = d1 as u64;
            // Partial reduction: keep two bits above 2^128, add the rest
            // times five at the bottom.
            let c = (d2 & !3) + (d2 >> 2);
            h2 = d2 & 3;
            let t0 = u128::from(h0) + u128::from(c);
            let t1 = u128::from(h1) + (t0 >> 64);
            h0 = t0 as u64;
            h1 = t1 as u64;
            h2 += (t1 >> 64) as u64;
        }
        self.h = [h0, h1, h2];
    }

    /// Absorb the whole groups of one section `m` (at most [`CHUNK`]
    /// bytes, a multiple of `isa`'s group) on `isa`, `N` lanes whose
    /// blocks within a group are `order`. `pows[k]` is `r^(k+1)`. False,
    /// with nothing absorbed, when the section was refused.
    fn section_vec<const N: usize>(
        &mut self,
        isa: PolyIsa,
        order: [usize; N],
        pows: &[Limbs; 8],
        m: &[u8],
    ) -> bool {
        let steady = Table::<N>::new([&pows[N - 1]; N]);
        // The last step takes block `i` of the group to `r^(N - i)`.
        let last = Table::<N>::new(core::array::from_fn(|j| &pows[N - 1 - order[j]]));
        let mut lanes = [[0u64; N]; 5];
        for (i, l) in to26(self.h).iter().enumerate() {
            lanes[i][0] = *l;
        }
        let groups = m.len() / isa.group();
        let steps = match isa {
            PolyIsa::Avx => steps_avx,
            PolyIsa::Avx2 => steps_avx2,
            PolyIsa::Avx512 => steps_avx512,
        };
        let h = lanes.as_mut_ptr().cast::<u64>();
        let ran = section_wide(isa == PolyIsa::Avx512, || {
            if groups > 1 {
                // SAFETY: in a wide section at `isa`'s level on a CPU
                // with `isa` (the caller checked); `m` holds `groups`
                // groups; `lanes` and the tables are five and nine
                // registers of `N` lanes.
                unsafe { steps(h, m.as_ptr(), groups - 1, steady.0.as_ptr().cast()) };
            }
            // SAFETY: as above, the last group.
            unsafe {
                steps(
                    h,
                    m[isa.group() * (groups - 1)..].as_ptr(),
                    1,
                    last.0.as_ptr().cast(),
                )
            };
        });
        if ran.is_some() {
            let sum: Limbs = core::array::from_fn(|i| lanes[i].iter().sum());
            self.h = from26(sum);
        }
        lanes.as_flattened_mut().zeroize();
        ran.is_some()
    }

    /// Absorb whole blocks of `m` a section at a time on the unit `pick`
    /// names for each section's length, until it names none. Returns
    /// the bytes taken (whole groups; the rest go through
    /// [`Self::blocks`]).
    fn blocks_vec(&mut self, m: &[u8], pick: &dyn Fn(usize) -> Option<PolyIsa>) -> usize {
        let mut pows = [to26([self.r[0], self.r[1], 0]); 8];
        for k in 1..8 {
            pows[k] = mul26(&pows[k - 1], &pows[0]);
        }
        let mut done = 0;
        for chunk in m.chunks(CHUNK) {
            let Some(isa) = pick(chunk.len()) else {
                break;
            };
            if !supported(isa) {
                break;
            }
            let take = chunk.len() - chunk.len() % isa.group();
            let c = &chunk[..take];
            let ran = match isa {
                PolyIsa::Avx => self.section_vec(isa, [0, 1], &pows, c),
                PolyIsa::Avx2 => self.section_vec(isa, [0, 2, 1, 3], &pows, c),
                PolyIsa::Avx512 => self.section_vec(isa, [0, 4, 1, 5, 2, 6, 3, 7], &pows, c),
            };
            if !ran {
                break;
            }
            done += take;
            if take < chunk.len() {
                break;
            }
        }
        pows.as_flattened_mut().zeroize();
        done
    }

    /// Absorb `data`.
    pub(crate) fn update(&mut self, data: &[u8]) {
        self.update_with(data, VEC_MIN, &pick);
    }

    /// Absorb `data`, sending runs of at least `min` whole-block bytes
    /// to the units `pick` names. Returns whether any vector section ran.
    fn update_with(
        &mut self,
        mut data: &[u8],
        min: usize,
        pick: &dyn Fn(usize) -> Option<PolyIsa>,
    ) -> bool {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len < 16 {
                return false;
            }
            let b = self.buf;
            self.blocks(&b, 1);
            self.buf_len = 0;
        }
        let mut whole = data.len() & !15;
        let mut ran = false;
        if whole >= min && whole > 0 {
            let done = self.blocks_vec(&data[..whole], pick);
            ran = done > 0;
            data = &data[done..];
            whole -= done;
        }
        self.blocks(&data[..whole], 1);
        let rest = &data[whole..];
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len();
        ran
    }

    /// The 16-byte tag.
    pub(crate) fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let mut b = [0u8; 16];
            b[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            b[self.buf_len] = 1;
            self.blocks(&b, 0);
            b.zeroize();
        }
        let [h0, h1, h2] = self.h;
        // h < 2p here; h - p = h + 5 - 2^130 when that does not go
        // negative, selected without a branch.
        let t0 = u128::from(h0) + 5;
        let t1 = u128::from(h1) + (t0 >> 64);
        let g2 = h2 + (t1 >> 64) as u64;
        let mask = 0u64.wrapping_sub(g2 >> 2);
        let f0 = (h0 & !mask) | (t0 as u64 & mask);
        let f1 = (h1 & !mask) | (t1 as u64 & mask);
        // tag = (h + s) mod 2^128
        let t0 = u128::from(f0) + u128::from(self.s[0]);
        let t1 = u128::from(f1) + u128::from(self.s[1]) + (t0 >> 64);
        let mut tag = [0u8; 16];
        tag[..8].copy_from_slice(&(t0 as u64).to_le_bytes());
        tag[8..].copy_from_slice(&(t1 as u64).to_le_bytes());
        tag
    }
}

/// Whether the library [`crate::poly1305::Poly1305`] should use
/// [`Poly64`] (always, unless a test forces the portable code).
pub(crate) fn lib_enabled() -> bool {
    !crate::simd::portable_forced()
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec::Vec;

    fn one_shot(key: &[u8; 32], m: &[u8]) -> [u8; 16] {
        let mut p = Poly64::new(key);
        p.update(m);
        p.finalize()
    }

    /// RFC 8439 §2.5.2.
    #[test]
    fn rfc8439_vector() {
        let key: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        assert_eq!(
            one_shot(&key, b"Cryptographic Forum Research Group"),
            [
                0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
                0x27, 0xa9
            ]
        );
    }

    /// The RFC 8439 Appendix A.3 edge cases that exercise the final
    /// reduction: h = p - 1 + ... wraps (#6-#11 shapes).
    #[test]
    fn reduction_edges() {
        // A.3 #6: r = 2, s = 0, m = ff..ff (16) -> 03 00..00.
        let mut key = [0u8; 32];
        key[0] = 2;
        assert_eq!(one_shot(&key, &[0xff; 16]), {
            let mut t = [0u8; 16];
            t[0] = 3;
            t
        });
        // A.3 #7: r = 2, s = ff..ff, m = 02 00..00 -> 03 00..00.
        let mut key = [0u8; 32];
        key[0] = 2;
        key[16..].fill(0xff);
        let mut m = [0u8; 16];
        m[0] = 2;
        assert_eq!(one_shot(&key, &m), {
            let mut t = [0u8; 16];
            t[0] = 3;
            t
        });
        // A.3 #8: r = 1, m = ff..ff, f0 ff..ff, 11 00..00 -> 05 00..00.
        let mut key = [0u8; 32];
        key[0] = 1;
        let mut m = Vec::new();
        m.extend_from_slice(&[0xff; 16]);
        let mut b = [0xffu8; 16];
        b[0] = 0xf0;
        m.extend_from_slice(&b);
        let mut b = [0u8; 16];
        b[0] = 0x11;
        m.extend_from_slice(&b);
        assert_eq!(one_shot(&key, &m), {
            let mut t = [0u8; 16];
            t[0] = 5;
            t
        });
    }

    /// Agrees with the 26-bit-limb library code (forced portable) over
    /// keys with all clamp bits set, many lengths and split points.
    #[test]
    fn matches_limb26() {
        for kseed in 0..8u8 {
            let key: [u8; 32] = core::array::from_fn(|i| {
                if kseed & 1 == 1 {
                    0xff
                } else {
                    (i as u8).wrapping_mul(kseed + 3)
                }
            });
            for len in [
                0usize, 1, 15, 16, 17, 31, 32, 33, 100, 255, 256, 257, 320, 1000, 4096, 4111, 4160,
                9000,
            ] {
                let m: Vec<u8> = (0..len)
                    .map(|i| {
                        if kseed & 2 == 2 {
                            0xff
                        } else {
                            (i * 13 + kseed as usize) as u8
                        }
                    })
                    .collect();
                let want = crate::poly1305::poly1305_portable_for_test(&key, &m);
                assert_eq!(one_shot(&key, &m), want, "kseed={kseed} len={len}");
                let split = len / 3;
                let mut p = Poly64::new(&key);
                p.update(&m[..split]);
                p.update(&m[split..]);
                assert_eq!(p.finalize(), want);
            }
        }
    }

    /// Every vector unit this CPU has (AVX, AVX2, AVX-512), forced onto
    /// every whole group with no length threshold, against the
    /// 26-bit-limb code: lengths around each group, the steady/last step
    /// split and the 4 KiB sections, with all-ones keys and messages (the
    /// largest lazy-reduction carries).
    #[test]
    fn units_match_limb26() {
        for isa in PolyIsa::ALL {
            if !supported(isa) {
                std::eprintln!("{isa:?} not on this CPU; skipped");
                continue;
            }
            for kseed in 0..4u8 {
                let key: [u8; 32] = core::array::from_fn(|i| {
                    if kseed & 1 == 1 {
                        0xff
                    } else {
                        (i as u8).wrapping_mul(kseed + 7) ^ 0x5c
                    }
                });
                for len in [
                    0usize, 16, 31, 32, 33, 48, 63, 64, 96, 127, 128, 129, 144, 255, 256, 288, 300,
                    383, 384, 511, 512, 513, 640, 1000, 4095, 4096, 4097, 4224, 4352, 8272, 9000,
                ] {
                    let m: Vec<u8> = (0..len)
                        .map(|i| {
                            if kseed & 2 == 2 {
                                0xff
                            } else {
                                (i * 29 + kseed as usize) as u8
                            }
                        })
                        .collect();
                    let want = crate::poly1305::poly1305_portable_for_test(&key, &m);
                    assert_eq!(
                        tag_with(Some(isa), &key, &m),
                        Some(want),
                        "{isa:?} kseed={kseed} len={len}"
                    );
                    assert_eq!(tag_with(None, &key, &m), Some(want));
                }
            }
        }
        assert!(!supported(PolyIsa::Avx512) || avx512_verified());
    }

    /// The library dispatch follows Linux's: scalar below 288 bytes,
    /// the widest unit above (the tag is the same either way, so this
    /// checks the choice itself).
    #[test]
    fn dispatch_thresholds() {
        assert_eq!(pick(AVX_MIN - 16), None);
        let c = caps();
        let wide = pick(CHUNK);
        if c.avx512 && !c.skylake_x && avx512_verified() {
            assert_eq!(wide, Some(PolyIsa::Avx512));
            assert_eq!(pick(AVX512_MIN - 16), Some(PolyIsa::Avx2));
        } else if c.avx2 {
            assert_eq!(wide, Some(PolyIsa::Avx2));
        } else if c.avx {
            assert_eq!(wide, Some(PolyIsa::Avx));
        } else {
            assert_eq!(wide, None);
        }
        // A 287-byte run stays scalar even where a unit exists.
        let key = [7u8; 32];
        let mut p = Poly64::new(&key);
        assert!(!p.update_with(&[1u8; 287], VEC_MIN, &pick));
        let mut p = Poly64::new(&key);
        assert_eq!(p.update_with(&[1u8; 288], VEC_MIN, &pick), wide.is_some());
    }
}
