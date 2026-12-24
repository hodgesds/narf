// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/arm64/crypto/ghash-ce-glue.c,
// lib/crypto/arm64/gf128hash.h, lib/crypto/arm64/polyval-ce-core.S (the
// drivers and their interfaces; this file is written from the Arm ARM,
// SP 800-38D and RFC 8452).
// Linux kernel credits: see LICENSES.md.

//! GHASH (NIST SP 800-38D §6.4) and POLYVAL (RFC 8452 §3) on `PMULL`
//! (FEAT_PMULL: 64×64 → 128-bit carry-less multiply).
//!
//! **Representation.** GHASH numbers the bits of a block from the most
//! significant bit of byte 0 (coefficient of `x^0`) on. Reversing the
//! bits of every byte (`RBIT`) and loading little-endian turns a block
//! into the 128-bit integer whose bit `i` is the coefficient of `x^i`,
//! so `PMULL` products are plain polynomial products and no shift is
//! needed. Reduction modulo `x^128 + x^7 + x^2 + x + 1` folds the top
//! two 64-bit words down with two more `PMULL`s by `0x87`
//! (`x^128 ≡ x^7 + x^2 + x + 1`): word 3 into words 1–2, then word 2
//! into words 0–1.
//!
//! POLYVAL runs on the same multiplier through RFC 8452 Appendix A:
//! `POLYVAL(H, X…) = ByteReverse(GHASH(mulX_GHASH(ByteReverse(H)),
//! ByteReverse(X)…))`. In the representation above, ByteReverse then
//! `RBIT` is a full 128-bit bit reversal of the little-endian block.
//!
//! Four blocks are folded per reduction: `Y' = (Y ⊕ X0)·H⁴ ⊕ X1·H³ ⊕
//! X2·H² ⊕ X3·H`.
//!
//! A [`Key`] can instead run on the 8-bit `PMULL` of baseline AdvSIMD
//! ([`super::ghash_neon`], one block per multiplication) for cores
//! without FEAT_PMULL; the representation and conversions are shared.

use zeroize::Zeroize;

use super::ghash_neon;

/// Which multiplier a [`Key`] runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gf {
    /// FEAT_PMULL (64×64-bit `PMULL`), four blocks per reduction.
    Pmull,
    /// The 8-bit `PMULL` every AdvSIMD core has.
    P8,
}

impl Gf {
    /// FEAT_PMULL when the CPU has it, else the 8-bit multiplier.
    #[cfg(feature = "kernel")]
    pub(crate) fn best() -> Self {
        if super::cpu::has(super::cpu::PMULL) {
            Gf::Pmull
        } else {
            Gf::P8
        }
    }

    /// As [`Gf::best`] for the library dispatch (honours the test
    /// mask); `None` while the NEON paths are hidden too.
    pub(crate) fn lib() -> Option<Self> {
        if super::cpu::lib_has(super::cpu::PMULL) {
            Some(Gf::Pmull)
        } else if super::cpu::lib_has(super::cpu::NEON) {
            Some(Gf::P8)
        } else {
            None
        }
    }
}

/// One block `v$x` times `v$h` (and its swapped halves `v$s`) added to
/// the unreduced accumulators `v4` (low 128), `v5` (high 128) and `v6`
/// (middle 128). `v7` is scratch.
macro_rules! mulacc {
    ($x:literal, $h:literal, $s:literal) => {
        concat!(
            "pmull v7.1q, v",
            $x,
            ".1d, v",
            $h,
            ".1d\n",
            "eor v4.16b, v4.16b, v7.16b\n",
            "pmull2 v7.1q, v",
            $x,
            ".2d, v",
            $h,
            ".2d\n",
            "eor v5.16b, v5.16b, v7.16b\n",
            "pmull v7.1q, v",
            $x,
            ".1d, v",
            $s,
            ".1d\n",
            "eor v6.16b, v6.16b, v7.16b\n",
            "pmull2 v7.1q, v",
            $x,
            ".2d, v",
            $s,
            ".2d\n",
            "eor v6.16b, v6.16b, v7.16b\n",
        )
    };
}

/// Reduce `v4 + v6·x^64 + v5·x^128` into `v16` (`v24` = `0x87` in both
/// lanes, `v25` = 0; `v7`, `v8` scratch).
macro_rules! reduce {
    () => {
        concat!(
            "ext v7.16b, v25.16b, v6.16b, #8\n",
            "eor v4.16b, v4.16b, v7.16b\n",
            "ext v7.16b, v6.16b, v25.16b, #8\n",
            "eor v5.16b, v5.16b, v7.16b\n",
            "pmull2 v7.1q, v5.2d, v24.2d\n",
            "ext v8.16b, v25.16b, v7.16b, #8\n",
            "eor v4.16b, v4.16b, v8.16b\n",
            "ext v8.16b, v7.16b, v25.16b, #8\n",
            "eor v5.16b, v5.16b, v8.16b\n",
            "pmull v7.1q, v5.1d, v24.1d\n",
            "eor v16.16b, v4.16b, v7.16b\n",
        )
    };
}

/// Clear the accumulators.
macro_rules! zacc {
    () => {
        "movi v4.16b, #0\nmovi v5.16b, #0\nmovi v6.16b, #0\n"
    };
}

/// GHASH input: bit-reverse each byte.
macro_rules! in_ghash {
    ($b:literal) => {
        concat!("rbit v", $b, ".16b, v", $b, ".16b\n")
    };
}

/// POLYVAL input: full 128-bit bit reversal.
macro_rules! in_polyval {
    ($b:literal) => {
        concat!(
            "rbit v",
            $b,
            ".16b, v",
            $b,
            ".16b\n",
            "rev64 v",
            $b,
            ".16b, v",
            $b,
            ".16b\n",
            "ext v",
            $b,
            ".16b, v",
            $b,
            ".16b, v",
            $b,
            ".16b, #8\n",
        )
    };
}

/// `a·b mod (x^128 + x^7 + x^2 + x + 1)` on 128-bit integers in the
/// representation above.
///
/// # Safety
/// FEAT_PMULL.
unsafe fn gmul(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    // SAFETY: the caller checked FEAT_PMULL; three 16-byte buffers.
    unsafe {
        neon_asm!(
            ".arch_extension aes",
            "ld1 {{v0.16b}}, [{a}]",
            "ld1 {{v1.16b}}, [{b}]",
            "mov {c}, #0x87",
            "dup v24.2d, {c}",
            "movi v25.16b, #0",
            "ext v2.16b, v1.16b, v1.16b, #8",
            zacc!(),
            mulacc!(0, 1, 2),
            reduce!(),
            "st1 {{v16.16b}}, [{o}]",
            a = in(reg) a.as_ptr(),
            b = in(reg) b.as_ptr(),
            o = in(reg) out.as_mut_ptr(),
            c = out(reg) _,
        );
    }
    out
}

/// The multiplier's key material.
enum Mul {
    /// `H⁴, H³, H², H` in the representation above.
    Pmull([[u8; 16]; 4]),
    /// `H` prepared for the 8-bit multiplier.
    P8(ghash_neon::Table),
}

/// A GHASH or POLYVAL key.
pub(crate) struct Key {
    mul: Mul,
    polyval: bool,
}

impl Drop for Key {
    fn drop(&mut self) {
        if let Mul::Pmull(pw) = &mut self.mul {
            pw.zeroize();
        }
    }
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ghash_ce::Key")
            .field("polyval", &self.polyval)
            .field("p8", &matches!(self.mul, Mul::P8(_)))
            .finish_non_exhaustive()
    }
}

impl Key {
    /// [`Gf::Pmull`] falls back to [`Gf::P8`] on a CPU without
    /// FEAT_PMULL.
    fn from_natural(mut h: [u8; 16], polyval: bool, gf: Gf) -> Self {
        let mul = if gf == Gf::Pmull && super::cpu::has(super::cpu::PMULL) {
            // SAFETY: FEAT_PMULL checked above.
            let h2 = unsafe { gmul(&h, &h) };
            // SAFETY: as above.
            let h3 = unsafe { gmul(&h2, &h) };
            // SAFETY: as above.
            let h4 = unsafe { gmul(&h3, &h) };
            Mul::Pmull([h4, h3, h2, h])
        } else {
            Mul::P8(ghash_neon::Table::new(&h))
        };
        h.zeroize();
        Self { mul, polyval }
    }

    /// GHASH key `H` (SP 800-38D: `E(K, 0^128)`) on FEAT_PMULL. `None`
    /// without it.
    pub(crate) fn ghash(h: &[u8; 16]) -> Option<Self> {
        super::cpu::has(super::cpu::PMULL).then(|| Self::ghash_on(h, Gf::Pmull))
    }

    /// GHASH key `H` on the multiplier `gf`.
    pub(crate) fn ghash_on(h: &[u8; 16], gf: Gf) -> Self {
        let mut n = [0u8; 16];
        for (o, b) in n.iter_mut().zip(h.iter()) {
            *o = b.reverse_bits();
        }
        Self::from_natural(n, false, gf)
    }

    /// POLYVAL key `H` (RFC 8452) on FEAT_PMULL. `None` without it.
    pub(crate) fn polyval(h: &[u8; 16]) -> Option<Self> {
        super::cpu::has(super::cpu::PMULL).then(|| Self::polyval_on(h, Gf::Pmull))
    }

    /// POLYVAL key `H` on the multiplier `gf`: the GHASH key
    /// `mulX_GHASH(ByteReverse(H))`.
    pub(crate) fn polyval_on(h: &[u8; 16], gf: Gf) -> Self {
        let mut n = [0u8; 16];
        for (i, o) in n.iter_mut().enumerate() {
            *o = h[15 - i].reverse_bits();
        }
        let v = u128::from_le_bytes(n);
        let v = (v << 1) ^ (0u128.wrapping_sub(v >> 127) & 0x87);
        n.zeroize();
        Self::from_natural(v.to_le_bytes(), true, gf)
    }

    /// Which multiplier this key runs on.
    #[cfg(feature = "kernel")]
    pub(crate) fn gf(&self) -> Gf {
        match self.mul {
            Mul::Pmull(_) => Gf::Pmull,
            Mul::P8(_) => Gf::P8,
        }
    }

    /// Fold whole 16-byte blocks of `data` into the accumulator `y`
    /// (kept in the internal representation; [`Key::output`] converts).
    pub(crate) fn update(&self, y: &mut [u8; 16], data: &[u8]) {
        let n = data.len() / 16;
        if n == 0 {
            return;
        }
        let pw = match &self.mul {
            Mul::Pmull(pw) => pw,
            Mul::P8(t) => {
                ghash_neon::update(t, y, data, self.polyval);
                return;
            }
        };
        macro_rules! body {
            ($t:ident) => {
                // SAFETY: FEAT_PMULL (construction); `y` is 16 bytes, the
                // key 64; `data` holds `n` blocks and is only read.
                unsafe {
                    neon_asm!(
                        ".arch_extension aes",
                        "ld1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [{hp}]",
                        "ext v26.16b, v20.16b, v20.16b, #8",
                        "ext v27.16b, v21.16b, v21.16b, #8",
                        "ext v28.16b, v22.16b, v22.16b, #8",
                        "ext v29.16b, v23.16b, v23.16b, #8",
                        "mov {c}, #0x87",
                        "dup v24.2d, {c}",
                        "movi v25.16b, #0",
                        "ld1 {{v16.16b}}, [{y}]",
                        "2:",
                        "cmp {n}, #4",
                        "b.lo 3f",
                        "ld1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}], #64",
                        $t!(0),
                        $t!(1),
                        $t!(2),
                        $t!(3),
                        "eor v0.16b, v0.16b, v16.16b",
                        zacc!(),
                        mulacc!(0, 20, 26),
                        mulacc!(1, 21, 27),
                        mulacc!(2, 22, 28),
                        mulacc!(3, 23, 29),
                        reduce!(),
                        "sub {n}, {n}, #4",
                        "b 2b",
                        "3:",
                        "cbz {n}, 5f",
                        "4:",
                        "ld1 {{v0.16b}}, [{p}], #16",
                        $t!(0),
                        "eor v0.16b, v0.16b, v16.16b",
                        zacc!(),
                        mulacc!(0, 23, 29),
                        reduce!(),
                        "subs {n}, {n}, #1",
                        "b.ne 4b",
                        "5:",
                        "st1 {{v16.16b}}, [{y}]",
                        hp = in(reg) pw.as_ptr(),
                        y = in(reg) y.as_mut_ptr(),
                        p = inout(reg) data.as_ptr() => _,
                        n = inout(reg) n => _,
                        c = out(reg) _,
                    );
                }
            };
        }
        if self.polyval {
            body!(in_polyval);
        } else {
            body!(in_ghash);
        }
    }

    /// The accumulator as GHASH / POLYVAL output bytes.
    pub(crate) fn output(&self, y: &[u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        for (i, o) in out.iter_mut().enumerate() {
            *o = if self.polyval {
                y[15 - i].reverse_bits()
            } else {
                y[i].reverse_bits()
            };
        }
        out
    }

    /// The accumulator for a GHASH / POLYVAL value `v` (the inverse of
    /// [`Key::output`]), to resume from an exported state.
    pub(crate) fn input(&self, v: &[u8; 16]) -> [u8; 16] {
        let mut y = [0u8; 16];
        for (i, o) in y.iter_mut().enumerate() {
            *o = if self.polyval {
                v[15 - i].reverse_bits()
            } else {
                v[i].reverse_bits()
            };
        }
        y
    }
}

/// A running GHASH / POLYVAL over a byte string: whole blocks go
/// straight to [`Key::update`], a partial block is buffered.
pub(crate) struct Hasher<'a> {
    key: &'a Key,
    y: [u8; 16],
    buf: [u8; 16],
    used: usize,
}

impl Drop for Hasher<'_> {
    fn drop(&mut self) {
        self.y.zeroize();
        self.buf.zeroize();
    }
}

impl<'a> Hasher<'a> {
    /// A fresh hasher (`Y = 0`).
    pub(crate) fn new(key: &'a Key) -> Self {
        Self {
            key,
            y: [0; 16],
            buf: [0; 16],
            used: 0,
        }
    }

    /// Continue from the GHASH / POLYVAL value `v` of a block-aligned
    /// prefix.
    pub(crate) fn resume(key: &'a Key, v: &[u8; 16]) -> Self {
        let mut h = Self::new(key);
        h.y = key.input(v);
        h
    }

    /// Append `data`.
    pub(crate) fn update(&mut self, mut data: &[u8]) {
        if self.used > 0 {
            let take = core::cmp::min(16 - self.used, data.len());
            self.buf[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used < 16 {
                return;
            }
            let b = self.buf;
            self.key.update(&mut self.y, &b);
            self.used = 0;
        }
        let whole = data.len() & !15;
        self.key.update(&mut self.y, &data[..whole]);
        let rest = &data[whole..];
        self.buf[..rest.len()].copy_from_slice(rest);
        self.used = rest.len();
    }

    /// Zero-pad a buffered partial block and fold it in (SP 800-38D's
    /// `A ‖ 0^v`).
    pub(crate) fn pad(&mut self) {
        if self.used > 0 {
            self.buf[self.used..].fill(0);
            let b = self.buf;
            self.key.update(&mut self.y, &b);
            self.used = 0;
        }
    }

    /// `update(data)` then [`Hasher::pad`].
    pub(crate) fn update_padded(&mut self, data: &[u8]) {
        self.update(data);
        self.pad();
    }

    /// Pad and return the GHASH / POLYVAL value.
    pub(crate) fn finish(mut self) -> [u8; 16] {
        self.pad();
        self.key.output(&self.y)
    }
}
