// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/x86/poly1305.h,
// lib/crypto/x86/poly1305-x86_64-cryptogams.pl (the scalar base 2^64
// and the AVX2 base 2^26 paths exist there; no code taken),
// lib/crypto/poly1305.c.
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
//! On AVX2, runs of 256 bytes and more go four blocks at a time
//! (Goll & Gueron, "Vectorization of Poly1305 message authentication
//! code", ITNG 2015): four interleaved accumulators in radix 2^26, one
//! per 64-bit lane, each multiplied by `r^4` per step with `vpmuludq`;
//! the last step of a section multiplies the lanes by `r^4, r^3, r^2,
//! r^1` instead, so their sum is the serial result. The sum is folded
//! back into the radix-2^64 state at the end of every 4 KiB section.

use zeroize::Zeroize;

use crate::simd::{caps, section_wide};

/// Shortest run of whole blocks the AVX2 path takes.
const AVX2_MIN: usize = 256;
/// Bytes per AVX2 section (whole 64-byte groups).
const AVX2_CHUNK: usize = 4096;
/// Low 26 bits.
const M26: u64 = (1 << 26) - 1;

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

/// Per-lane multipliers for one AVX2 step: limbs `r0..r4`, then
/// `5·r1..5·r4`, each as four 64-bit lanes.
#[repr(C, align(32))]
struct Table([[u64; 4]; 9]);

impl Table {
    fn new(lanes: [&Limbs; 4]) -> Self {
        let mut t = [[0u64; 4]; 9];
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

impl Drop for Table {
    fn drop(&mut self) {
        self.0.as_flattened_mut().zeroize();
    }
}

/// `t[i]` and `5·t[j]` as memory operands.
macro_rules! mac {
    ($d:literal, $h:literal, $i:literal, first) => {
        concat!("vpmuludq ymm", $d, ", ymm", $h, ", [{t} + 32*", $i, "]\n")
    };
    ($d:literal, $h:literal, $i:literal) => {
        concat!(
            "vpmuludq ymm10, ymm",
            $h,
            ", [{t} + 32*",
            $i,
            "]\n",
            "vpaddq ymm",
            $d,
            ", ymm",
            $d,
            ", ymm10\n",
        )
    };
}

/// `n` (at least 1) steps of four blocks at `m` on the four radix-2^26
/// lane accumulators `h` (limb-major), multiplying by `t`.
///
/// # Safety
/// Inside [`crate::simd::section_wide`] on an AVX2 CPU; `m` holds `64 * n`
/// readable bytes.
unsafe fn steps_avx2(h: &mut [[u64; 4]; 5], m: *const u8, n: usize, t: &Table) {
    // SAFETY: per the contract; `h` is 160 bytes, `t` 288 bytes.
    unsafe {
        core::arch::asm!(
            "vmovdqu ymm0, [{h}]",
            "vmovdqu ymm1, [{h} + 32]",
            "vmovdqu ymm2, [{h} + 64]",
            "vmovdqu ymm3, [{h} + 96]",
            "vmovdqu ymm4, [{h} + 128]",
            "vpcmpeqd ymm15, ymm15, ymm15",
            "vpsrlq ymm14, ymm15, 63",
            "vpsllq ymm14, ymm14, 24",
            "vpsrlq ymm15, ymm15, 38",
            "2:",
            // Four blocks: lanes take blocks 0, 2, 1, 3 (the unpack
            // order), as do the last step's multipliers.
            "vmovdqu ymm5, [{m}]",
            "vmovdqu ymm6, [{m} + 32]",
            "vpunpcklqdq ymm7, ymm5, ymm6",
            "vpunpckhqdq ymm8, ymm5, ymm6",
            "vpand ymm5, ymm7, ymm15",
            "vpsrlq ymm6, ymm7, 26",
            "vpand ymm6, ymm6, ymm15",
            "vpsrlq ymm9, ymm7, 52",
            "vpsllq ymm10, ymm8, 12",
            "vpor ymm9, ymm9, ymm10",
            "vpand ymm9, ymm9, ymm15",
            "vpsrlq ymm10, ymm8, 14",
            "vpand ymm10, ymm10, ymm15",
            "vpsrlq ymm8, ymm8, 40",
            "vpor ymm8, ymm8, ymm14",
            "vpaddq ymm0, ymm0, ymm5",
            "vpaddq ymm1, ymm1, ymm6",
            "vpaddq ymm2, ymm2, ymm9",
            "vpaddq ymm3, ymm3, ymm10",
            "vpaddq ymm4, ymm4, ymm8",
            // d = h * r, the 2^130 overflow folded as 5·r.
            mac!("5", "0", "0", first), mac!("5", "1", "8"), mac!("5", "2", "7"),
            mac!("5", "3", "6"), mac!("5", "4", "5"),
            mac!("6", "0", "1", first), mac!("6", "1", "0"), mac!("6", "2", "8"),
            mac!("6", "3", "7"), mac!("6", "4", "6"),
            mac!("7", "0", "2", first), mac!("7", "1", "1"), mac!("7", "2", "0"),
            mac!("7", "3", "8"), mac!("7", "4", "7"),
            mac!("8", "0", "3", first), mac!("8", "1", "2"), mac!("8", "2", "1"),
            mac!("8", "3", "0"), mac!("8", "4", "8"),
            mac!("9", "0", "4", first), mac!("9", "1", "3"), mac!("9", "2", "2"),
            mac!("9", "3", "1"), mac!("9", "4", "0"),
            // Carry each lane back to 26-bit limbs.
            "vpsrlq ymm10, ymm5, 26",
            "vpand ymm0, ymm5, ymm15",
            "vpaddq ymm6, ymm6, ymm10",
            "vpsrlq ymm10, ymm6, 26",
            "vpand ymm1, ymm6, ymm15",
            "vpaddq ymm7, ymm7, ymm10",
            "vpsrlq ymm10, ymm7, 26",
            "vpand ymm2, ymm7, ymm15",
            "vpaddq ymm8, ymm8, ymm10",
            "vpsrlq ymm10, ymm8, 26",
            "vpand ymm3, ymm8, ymm15",
            "vpaddq ymm9, ymm9, ymm10",
            "vpsrlq ymm10, ymm9, 26",
            "vpand ymm4, ymm9, ymm15",
            "vpsllq ymm11, ymm10, 2",
            "vpaddq ymm10, ymm10, ymm11",
            "vpaddq ymm0, ymm0, ymm10",
            "vpsrlq ymm10, ymm0, 26",
            "vpand ymm0, ymm0, ymm15",
            "vpaddq ymm1, ymm1, ymm10",
            "add {m}, 64",
            "dec {n}",
            "jnz 2b",
            "vmovdqu [{h}], ymm0",
            "vmovdqu [{h} + 32], ymm1",
            "vmovdqu [{h} + 64], ymm2",
            "vmovdqu [{h} + 96], ymm3",
            "vmovdqu [{h} + 128], ymm4",
            "vzeroall",
            h = in(reg) h.as_mut_ptr(),
            m = inout(reg) m => _,
            n = inout(reg) n => _,
            t = in(reg) t.0.as_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack),
        );
    }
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

    /// Absorb whole 64-byte groups of `m` four blocks at a time on AVX2.
    /// Returns the bytes taken: all of them, or fewer if a section was
    /// refused (the rest go through [`Self::blocks`]).
    fn blocks_avx2(&mut self, m: &[u8]) -> usize {
        let r = to26([self.r[0], self.r[1], 0]);
        let r2 = mul26(&r, &r);
        let r3 = mul26(&r2, &r);
        let r4 = mul26(&r3, &r);
        let steady = Table::new([&r4, &r4, &r4, &r4]);
        // Lanes hold blocks 0, 2, 1, 3 of a group.
        let last = Table::new([&r4, &r2, &r3, &r]);
        let mut done = 0;
        for chunk in m.chunks(AVX2_CHUNK) {
            let mut lanes = [[0u64; 4]; 5];
            for (i, l) in to26(self.h).iter().enumerate() {
                lanes[i][0] = *l;
            }
            let groups = chunk.len() / 64;
            let ran = section_wide(false, || {
                if groups > 1 {
                    // SAFETY: in a wide section on an AVX2 CPU; `chunk`
                    // holds `64 * groups` bytes.
                    unsafe { steps_avx2(&mut lanes, chunk.as_ptr(), groups - 1, &steady) };
                }
                // SAFETY: as above, the last group.
                unsafe { steps_avx2(&mut lanes, chunk[64 * (groups - 1)..].as_ptr(), 1, &last) };
            });
            if ran.is_none() {
                lanes.as_flattened_mut().zeroize();
                break;
            }
            let sum: Limbs = core::array::from_fn(|i| lanes[i].iter().sum());
            lanes.as_flattened_mut().zeroize();
            self.h = from26(sum);
            done += chunk.len();
        }
        done
    }

    /// Absorb `data`.
    pub(crate) fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len < 16 {
                return;
            }
            let b = self.buf;
            self.blocks(&b, 1);
            self.buf_len = 0;
        }
        let mut whole = data.len() & !15;
        if whole >= AVX2_MIN && caps().avx2 {
            let done = self.blocks_avx2(&data[..whole & !63]);
            data = &data[done..];
            whole -= done;
        }
        self.blocks(&data[..whole], 1);
        let rest = &data[whole..];
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len();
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
}
