// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/x86/gf128hash.h,
// lib/crypto/gf128hash.c, crypto/gcm.c, crypto/hctr2.c (the GHASH /
// POLYVAL interfaces; the assembly here is written from the Intel
// manuals and RFC 8452).
// Linux kernel credits: see LICENSES.md.

//! POLYVAL and GHASH on PCLMULQDQ (legacy SSE) and VPCLMULQDQ (AVX2 and
//! AVX-512).
//!
//! Sources: Intel SDM vol. 2 (`PCLMULQDQ`, `VPCLMULQDQ`); Gueron and
//! Kounavis, "Intel Carry-Less Multiplication Instruction and its Usage
//! for Computing the GCM Mode" (Intel white paper, rev. 2.02), §4
//! (aggregated reduction over precomputed powers of `H`); RFC 8452 §3
//! (POLYVAL) and Appendix A (GHASH in terms of POLYVAL).
//!
//! One field multiplication serves both hashes. POLYVAL's `dot(a, b) =
//! a·b·x^-128 mod P`, `P = x^128 + x^127 + x^126 + x^121 + 1`, works on
//! blocks read as little-endian integers, exactly the bit order of
//! `PCLMULQDQ`. The 256-bit product `T = t3:t2:t1:t0` (64-bit limbs) is
//! reduced Montgomery-style, 64 bits at a time: since `P ≡ 1 mod x^64`,
//! adding `t0·P = t0 + (t0·Q)·x^64 + t0·x^128` (with `Q = x^57 + x^62 +
//! x^63`, the constant `0xC200000000000000`) clears limb 0; the same
//! step on the new limb 1 clears it, and the top 128 bits are `T·x^-128
//! mod P`. GHASH is POLYVAL on byte-reversed blocks with the key
//! `mulX_POLYVAL(ByteReverse(H))` and a byte-reversed result (RFC 8452
//! Appendix A), so the GHASH kernels differ only by a `PSHUFB` on load.
//!
//! The bulk kernels hash eight (SSE, AVX2) or sixteen (AVX-512) blocks
//! per reduction: `acc' = dot((acc ^ X_1)·H^8 + X_2·H^7 + … + X_8·H)`
//! where the products are summed unreduced and `H^k` are the powers under
//! `dot` (`H^k = dot(H^(k-1), H)`), so one reduction serves the group.
//!
//! All functions are `unsafe`: the caller is inside a section granting
//! the instructions used (`section` for PCLMULQDQ with SSSE3,
//! `section_wide` for the VEX / EVEX kernels).

use super::aesni::Align16;

/// The reduction constant `Q` in the low quadword.
static RED: Align16 = Align16([0, 0, 0, 0, 0, 0, 0, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0]);

/// Powers of the hash key under `dot`, highest first: `p[i] = H^(16-i)`,
/// so `p[8..]` is `H^8..H^1` for the eight-block kernels and `p[0..]`
/// `H^16..H^1` for the sixteen-block one. Zeroed on drop.
#[repr(C, align(64))]
pub(crate) struct Powers(pub(crate) [[u8; 16]; 16]);

impl core::fmt::Debug for Powers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Powers(..)")
    }
}

impl Drop for Powers {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl Powers {
    /// Fill `H^1..H^count` (`count` clamped to 1..=16) from `h`, already
    /// in POLYVAL form. A kernel reads `H^8..H^1` once it has eight
    /// blocks and `H^16..H^1` for sixteen at the AVX-512 level; entries
    /// past `count` stay zero and must not be needed.
    ///
    /// # Safety
    /// Inside a section, with PCLMULQDQ.
    pub(crate) unsafe fn compute(&mut self, h: &[u8; 16], count: usize) {
        self.0[15] = *h;
        for i in (16 - count.clamp(1, 16)..15).rev() {
            let prev = self.0[i + 1];
            // SAFETY: the caller's contract.
            self.0[i] = unsafe { dot(&prev, h) };
        }
    }

    /// `H^8..H^1`.
    fn p8(&self) -> *const u8 {
        self.0[8].as_ptr()
    }

    /// `H^16..H^1`.
    fn p16(&self) -> *const u8 {
        self.0[0].as_ptr()
    }
}

/// Fold the middle product xmm4 into the low (xmm2) and high (xmm3)
/// halves, then reduce `xmm3:xmm2` by the constant in xmm6 into xmm0.
/// xmm5 is scratch.
#[rustfmt::skip]
macro_rules! reduce_sse {
    () => {
        concat!(
            "movdqa xmm5, xmm4\n",
            "pslldq xmm5, 8\n",
            "pxor xmm2, xmm5\n",
            "psrldq xmm4, 8\n",
            "pxor xmm3, xmm4\n",
            // A = t0·Q; [t1 ^ A.lo, t0 ^ A.hi].
            "movdqa xmm5, xmm2\n",
            "pclmulqdq xmm5, xmm6, 0x00\n",
            "pshufd xmm2, xmm2, 0x4e\n",
            "pxor xmm2, xmm5\n",
            // B = u·Q with u the new limb 1; [t0 ^ A.hi ^ B.lo, u ^ B.hi].
            "movdqa xmm5, xmm2\n",
            "pclmulqdq xmm5, xmm6, 0x00\n",
            "pshufd xmm2, xmm2, 0x4e\n",
            "pxor xmm2, xmm5\n",
            "pxor xmm2, xmm3\n",
            "movdqa xmm0, xmm2\n",
        )
    };
}

/// `dot(a, b)` (RFC 8452 §3).
///
/// # Safety
/// Inside a section, with PCLMULQDQ.
pub(crate) unsafe fn dot(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    // SAFETY: the caller's contract; RED is aligned. Clobbers xmm0-xmm6.
    unsafe {
        core::arch::asm!(
            "movdqu xmm0, [{a}]",
            "movdqu xmm1, [{b}]",
            "movdqa xmm6, [{red}]",
            "movdqa xmm2, xmm0",
            "pclmulqdq xmm2, xmm1, 0x00",
            "movdqa xmm3, xmm0",
            "pclmulqdq xmm3, xmm1, 0x11",
            "movdqa xmm4, xmm0",
            "pclmulqdq xmm4, xmm1, 0x01",
            "pclmulqdq xmm0, xmm1, 0x10",
            "pxor xmm4, xmm0",
            reduce_sse!(),
            "movdqu [{o}], xmm0",
            "pxor xmm1, xmm1",
            a = in(reg) a.as_ptr(),
            b = in(reg) b.as_ptr(),
            o = in(reg) out.as_mut_ptr(),
            red = in(reg) RED.0.as_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _,
            options(nostack, preserves_flags),
        );
    }
    out
}

/// One block's schoolbook product with the power at `{h} + $hoff`,
/// accumulated: xmm1 low, xmm7 middle, xmm8 high. The block is in xmm4;
/// xmm5 and xmm9 are scratch.
#[rustfmt::skip]
macro_rules! mul_acc_sse {
    ($hoff:literal) => {
        concat!(
            "movdqa xmm5, [{h} + ", $hoff, "]\n",
            "movdqa xmm9, xmm4\n",
            "pclmulqdq xmm9, xmm5, 0x00\n",
            "pxor xmm1, xmm9\n",
            "movdqa xmm9, xmm4\n",
            "pclmulqdq xmm9, xmm5, 0x11\n",
            "pxor xmm8, xmm9\n",
            "movdqa xmm9, xmm4\n",
            "pclmulqdq xmm9, xmm5, 0x01\n",
            "pxor xmm7, xmm9\n",
            "pclmulqdq xmm4, xmm5, 0x10\n",
            "pxor xmm7, xmm4\n",
        )
    };
}

macro_rules! update_sse {
    ($name:ident, $load:literal) => {
        /// Hash `n` blocks at `data` into `acc`, eight per reduction.
        ///
        /// # Safety
        /// Inside a section, with PCLMULQDQ and SSSE3; `data` is `n * 16`
        /// readable bytes.
        unsafe fn $name(acc: &mut [u8; 16], pw: &Powers, data: *const u8, n: usize) {
            // SAFETY: the caller's contract; powers, RED and BSWAP are
            // aligned.
            unsafe {
                core::arch::asm!(
                    "movdqu xmm0, [{acc}]",
                    "movdqa xmm6, [{red}]",
                    "movdqa xmm14, [{bswap}]",
                    "cmp {n}, 8",
                    "jb 3f",
                    "2:",
                    "pxor xmm1, xmm1",
                    "pxor xmm7, xmm7",
                    "pxor xmm8, xmm8",
                    "movdqu xmm4, [{d}]", $load, "pxor xmm4, xmm0", mul_acc_sse!("0"),
                    "movdqu xmm4, [{d} + 16]", $load, mul_acc_sse!("16"),
                    "movdqu xmm4, [{d} + 32]", $load, mul_acc_sse!("32"),
                    "movdqu xmm4, [{d} + 48]", $load, mul_acc_sse!("48"),
                    "movdqu xmm4, [{d} + 64]", $load, mul_acc_sse!("64"),
                    "movdqu xmm4, [{d} + 80]", $load, mul_acc_sse!("80"),
                    "movdqu xmm4, [{d} + 96]", $load, mul_acc_sse!("96"),
                    "movdqu xmm4, [{d} + 112]", $load, mul_acc_sse!("112"),
                    "movdqa xmm2, xmm1",
                    "movdqa xmm3, xmm8",
                    "movdqa xmm4, xmm7",
                    reduce_sse!(),
                    "add {d}, 128",
                    "sub {n}, 8",
                    "cmp {n}, 8",
                    "jae 2b",
                    "3:",
                    "test {n}, {n}",
                    "jz 5f",
                    "4:",
                    "pxor xmm1, xmm1",
                    "pxor xmm7, xmm7",
                    "pxor xmm8, xmm8",
                    "movdqu xmm4, [{d}]", $load, "pxor xmm4, xmm0", mul_acc_sse!("112"),
                    "movdqa xmm2, xmm1",
                    "movdqa xmm3, xmm8",
                    "movdqa xmm4, xmm7",
                    reduce_sse!(),
                    "add {d}, 16",
                    "dec {n}",
                    "jnz 4b",
                    "5:",
                    "movdqu [{acc}], xmm0",
                    acc = in(reg) acc.as_mut_ptr(),
                    h = in(reg) pw.p8(),
                    red = in(reg) RED.0.as_ptr(),
                    bswap = in(reg) super::aesni::BSWAP.0.as_ptr(),
                    d = inout(reg) data => _,
                    n = inout(reg) n => _,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    out("xmm8") _, out("xmm9") _, out("xmm14") _,
                    options(nostack),
                );
            }
        }
    };
}

update_sse!(polyval_sse, "");
update_sse!(ghash_sse, "pshufb xmm4, xmm14");

/// One ymm pair of blocks times the power pair at `{h} + $hoff`,
/// accumulated: ymm1 low, ymm7 middle, ymm8 high; block pair in ymm4,
/// ymm5 and ymm9 scratch.
#[rustfmt::skip]
macro_rules! mul_acc_vex {
    ($w:literal, $mov:literal, $hoff:literal, $xor:literal) => {
        concat!(
            $mov, " ", $w, "5, [{h} + ", $hoff, "]\n",
            "vpclmulqdq ", $w, "9, ", $w, "4, ", $w, "5, 0x00\n",
            $xor, " ", $w, "1, ", $w, "1, ", $w, "9\n",
            "vpclmulqdq ", $w, "9, ", $w, "4, ", $w, "5, 0x11\n",
            $xor, " ", $w, "8, ", $w, "8, ", $w, "9\n",
            "vpclmulqdq ", $w, "9, ", $w, "4, ", $w, "5, 0x01\n",
            $xor, " ", $w, "7, ", $w, "7, ", $w, "9\n",
            "vpclmulqdq ", $w, "9, ", $w, "4, ", $w, "5, 0x10\n",
            $xor, " ", $w, "7, ", $w, "7, ", $w, "9\n",
        )
    };
}

/// Fold the two 128-bit lanes of ymm1 / ymm7 / ymm8 into their low lanes
/// (VEX: the upper bits are cleared).
#[rustfmt::skip]
macro_rules! fold_ymm {
    () => {
        concat!(
            "vextracti128 xmm9, ymm1, 1\n", "vpxor xmm1, xmm1, xmm9\n",
            "vextracti128 xmm9, ymm7, 1\n", "vpxor xmm7, xmm7, xmm9\n",
            "vextracti128 xmm9, ymm8, 1\n", "vpxor xmm8, xmm8, xmm9\n",
        )
    };
}

/// `fold_ymm` after folding the upper 256 bits of zmm1 / zmm7 / zmm8.
#[rustfmt::skip]
macro_rules! fold_zmm {
    () => {
        concat!(
            "vextracti64x4 ymm9, zmm1, 1\n", "vpxor ymm1, ymm1, ymm9\n",
            "vextracti64x4 ymm9, zmm7, 1\n", "vpxor ymm7, ymm7, ymm9\n",
            "vextracti64x4 ymm9, zmm8, 1\n", "vpxor ymm8, ymm8, ymm9\n",
            fold_ymm!(),
        )
    };
}

/// VEX reduction of low xmm1, middle xmm7, high xmm8 by the constant in
/// xmm6 into xmm0 (xmm9 scratch).
#[rustfmt::skip]
macro_rules! reduce_vex {
    () => {
        concat!(
            "vpslldq xmm9, xmm7, 8\n",
            "vpxor xmm1, xmm1, xmm9\n",
            "vpsrldq xmm7, xmm7, 8\n",
            "vpxor xmm8, xmm8, xmm7\n",
            "vpclmulqdq xmm9, xmm1, xmm6, 0x00\n",
            "vpshufd xmm1, xmm1, 0x4e\n",
            "vpxor xmm1, xmm1, xmm9\n",
            "vpclmulqdq xmm9, xmm1, xmm6, 0x00\n",
            "vpshufd xmm1, xmm1, 0x4e\n",
            "vpxor xmm1, xmm1, xmm9\n",
            "vpxor xmm0, xmm1, xmm8\n",
        )
    };
}

macro_rules! update_avx2 {
    ($name:ident, $load:literal) => {
        /// Hash `n` blocks (a multiple of eight) at `data` into `acc`, two
        /// per `ymm`, eight per reduction. Ends with `vzeroupper`.
        ///
        /// # Safety
        /// Inside a wide section, with AVX2 and VPCLMULQDQ; `data` is
        /// `n * 16` readable bytes.
        unsafe fn $name(acc: &mut [u8; 16], pw: &Powers, data: *const u8, n: usize) {
            // SAFETY: the caller's contract.
            unsafe {
                core::arch::asm!(
                    "vmovdqu xmm0, [{acc}]",
                    "vmovdqa xmm6, [{red}]",
                    "vbroadcasti128 ymm14, [{bswap}]",
                    "test {n}, {n}",
                    "jz 3f",
                    "2:",
                    "vpxor ymm1, ymm1, ymm1",
                    "vpxor ymm7, ymm7, ymm7",
                    "vpxor ymm8, ymm8, ymm8",
                    "vmovdqu ymm4, [{d}]", $load, "vpxor ymm4, ymm4, ymm0",
                    mul_acc_vex!("ymm", "vmovdqu", "0", "vpxor"),
                    "vmovdqu ymm4, [{d} + 32]", $load, mul_acc_vex!("ymm", "vmovdqu", "32", "vpxor"),
                    "vmovdqu ymm4, [{d} + 64]", $load, mul_acc_vex!("ymm", "vmovdqu", "64", "vpxor"),
                    "vmovdqu ymm4, [{d} + 96]", $load, mul_acc_vex!("ymm", "vmovdqu", "96", "vpxor"),
                    fold_ymm!(),
                    reduce_vex!(),
                    "add {d}, 128",
                    "sub {n}, 8",
                    "jnz 2b",
                    "3:",
                    "vmovdqu [{acc}], xmm0",
                    "vzeroupper",
                    acc = in(reg) acc.as_mut_ptr(),
                    h = in(reg) pw.p8(),
                    red = in(reg) RED.0.as_ptr(),
                    bswap = in(reg) super::aesni::BSWAP.0.as_ptr(),
                    d = inout(reg) data => _,
                    n = inout(reg) n => _,
                    out("xmm0") _, out("xmm1") _, out("xmm4") _, out("xmm5") _,
                    out("xmm6") _, out("xmm7") _, out("xmm8") _, out("xmm9") _,
                    out("xmm14") _,
                    options(nostack),
                );
            }
        }
    };
}

update_avx2!(polyval_avx2, "");
update_avx2!(ghash_avx2, "vpshufb ymm4, ymm4, ymm14");

macro_rules! update_avx512 {
    ($name:ident, $load:literal) => {
        /// Hash `n` blocks (a multiple of sixteen) at `data` into `acc`,
        /// four per `zmm`, sixteen per reduction. Uses `zmm0`-`zmm15`
        /// only and no mask registers. Ends with `vzeroupper`.
        ///
        /// # Safety
        /// Inside a wide AVX-512 section, with AVX-512 F/BW/VL and
        /// VPCLMULQDQ; `data` is `n * 16` readable bytes.
        unsafe fn $name(acc: &mut [u8; 16], pw: &Powers, data: *const u8, n: usize) {
            // SAFETY: the caller's contract.
            unsafe {
                core::arch::asm!(
                    "vmovdqu xmm0, [{acc}]",
                    "vmovdqa xmm6, [{red}]",
                    "vbroadcasti32x4 zmm14, [{bswap}]",
                    "test {n}, {n}",
                    "jz 3f",
                    "2:",
                    "vpxor ymm1, ymm1, ymm1",
                    "vpxor ymm7, ymm7, ymm7",
                    "vpxor ymm8, ymm8, ymm8",
                    "vmovdqu64 zmm4, [{d}]", $load, "vpxorq zmm4, zmm4, zmm0",
                    mul_acc_vex!("zmm", "vmovdqu64", "0", "vpxorq"),
                    "vmovdqu64 zmm4, [{d} + 64]", $load, mul_acc_vex!("zmm", "vmovdqu64", "64", "vpxorq"),
                    "vmovdqu64 zmm4, [{d} + 128]", $load, mul_acc_vex!("zmm", "vmovdqu64", "128", "vpxorq"),
                    "vmovdqu64 zmm4, [{d} + 192]", $load, mul_acc_vex!("zmm", "vmovdqu64", "192", "vpxorq"),
                    fold_zmm!(),
                    reduce_vex!(),
                    "add {d}, 256",
                    "sub {n}, 16",
                    "jnz 2b",
                    "3:",
                    "vmovdqu [{acc}], xmm0",
                    "vzeroupper",
                    acc = in(reg) acc.as_mut_ptr(),
                    h = in(reg) pw.p16(),
                    red = in(reg) RED.0.as_ptr(),
                    bswap = in(reg) super::aesni::BSWAP.0.as_ptr(),
                    d = inout(reg) data => _,
                    n = inout(reg) n => _,
                    out("xmm0") _, out("xmm1") _, out("xmm4") _, out("xmm5") _,
                    out("xmm6") _, out("xmm7") _, out("xmm8") _, out("xmm9") _,
                    out("xmm14") _,
                    options(nostack),
                );
            }
        }
    };
}

update_avx512!(polyval_avx512, "");
update_avx512!(ghash_avx512, "vpshufb zmm4, zmm4, zmm14");

/// Which hash a kernel runs.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum Hash {
    /// POLYVAL: blocks as they are.
    Polyval,
    /// GHASH: blocks byte-reversed on load (the key and the result are
    /// converted by the caller).
    Ghash,
}

/// Hash `n` whole blocks at `data` into `acc` (POLYVAL form) at `level`:
/// the wide kernels take the largest multiple of their group, the SSE
/// kernel the rest.
///
/// # Safety
/// Inside a section granting `level` (a wide one for the AVX levels),
/// with PCLMULQDQ and SSSE3 (and VPCLMULQDQ for the AVX levels); `data`
/// is `n * 16` readable bytes.
pub(crate) unsafe fn update(
    level: super::Level,
    hash: Hash,
    acc: &mut [u8; 16],
    pw: &Powers,
    data: *const u8,
    n: usize,
) {
    let wide = match level {
        super::Level::Ni => 0,
        super::Level::Avx2 => n / 8 * 8,
        super::Level::Avx512 => n / 16 * 16,
    };
    // SAFETY: the caller's contract; `wide <= n`.
    unsafe {
        if wide > 0 {
            match (level, hash) {
                (super::Level::Avx2, Hash::Polyval) => polyval_avx2(acc, pw, data, wide),
                (super::Level::Avx2, Hash::Ghash) => ghash_avx2(acc, pw, data, wide),
                (_, Hash::Polyval) => polyval_avx512(acc, pw, data, wide),
                (_, Hash::Ghash) => ghash_avx512(acc, pw, data, wide),
            }
        }
        let rest = n - wide;
        if rest > 0 {
            let p = data.add(wide * 16);
            match hash {
                Hash::Polyval => polyval_sse(acc, pw, p, rest),
                Hash::Ghash => ghash_sse(acc, pw, p, rest),
            }
        }
    }
}

/// The POLYVAL-form key of a GHASH key `H`: `mulX_POLYVAL(ByteReverse(H))`
/// (RFC 8452 Appendix A). Scalar and constant-time.
pub(crate) fn ghash_key(h: &[u8; 16]) -> [u8; 16] {
    let v = u128::from_be_bytes(*h);
    let top = v >> 127;
    let r = (v << 1) ^ (0xc200_0000_0000_0000_0000_0000_0000_0001u128 & 0u128.wrapping_sub(top));
    r.to_le_bytes()
}
