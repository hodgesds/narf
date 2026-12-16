// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/x86/poly1305.h,
// lib/crypto/x86/poly1305-x86_64-cryptogams.pl (the scalar base 2^64
// path exists there; no code taken), lib/crypto/poly1305.c.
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

use zeroize::Zeroize;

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
        let whole = data.len() & !15;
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
            for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 100, 255, 256, 1000] {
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
