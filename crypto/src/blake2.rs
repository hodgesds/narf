// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/blake2s.c,
// lib/crypto/blake2b.c, include/crypto/blake2s.h, include/crypto/blake2b.h,
// crypto/blake2b.c (the library API shape and the crypto API names; the
// algorithm is written from RFC 7693).
// Linux kernel credits: see LICENSES.md.

//! BLAKE2s and BLAKE2b (RFC 7693), keyed or unkeyed, any digest length
//! the RFC allows.
//!
//! The library functions mirror Linux's `lib/crypto` BLAKE2 API: a
//! one-shot [`blake2s`] / [`blake2b`] and streaming [`Blake2s`] /
//! [`Blake2b`] states. The crypto API names are Linux's
//! `blake2b-{160,256,384,512}` and, for BLAKE2s (a library-only
//! algorithm in Linux v7.3), `blake2s-{128,160,224,256}`; the key is
//! optional there, as Linux's `CRYPTO_ALG_OPTIONAL_KEY`.
//!
//! BLAKE2s compressions dispatch to the x86 SSSE3 / AVX-512VL paths
//! (`crate::arch::x86_64::blake2s`) where present.
//!
//! References: RFC 7693 (algorithm, parameter block, Appendix A/B
//! examples); Aumasson, Neves, Wilcox-O'Hearn,
//! Winnerlein, "BLAKE2: simpler, smaller, fast as MD5" (2013).

use core::fmt;

use zeroize::Zeroize;

/// BLAKE2s block size in bytes.
pub const BLAKE2S_BLOCK_SIZE: usize = 64;
/// BLAKE2s maximum digest and key size in bytes.
pub const BLAKE2S_OUT_MAX: usize = 32;
/// BLAKE2b block size in bytes.
pub const BLAKE2B_BLOCK_SIZE: usize = 128;
/// BLAKE2b maximum digest and key size in bytes.
pub const BLAKE2B_OUT_MAX: usize = 64;

/// BLAKE2s IV: the SHA-256 initial hash value (RFC 7693 §2.6).
pub(crate) const IV_S: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

/// BLAKE2b IV: the SHA-512 initial hash value (RFC 7693 §2.6).
const IV_B: [u64; 8] = [
    0x6A09_E667_F3BC_C908,
    0xBB67_AE85_84CA_A73B,
    0x3C6E_F372_FE94_F82B,
    0xA54F_F53A_5F1D_36F1,
    0x510E_527F_ADE6_82D1,
    0x9B05_688C_2B3E_6C1F,
    0x1F83_D9AB_FB41_BD6B,
    0x5BE0_CD19_137E_2179,
];

/// Message word permutations (RFC 7693 §2.7). BLAKE2b's rounds 10 and 11
/// reuse rows 0 and 1.
pub(crate) const SIGMA: [[u8; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// The BLAKE2s compression function F (RFC 7693 §3.2) over `blocks`,
/// adding `inc` to the byte counter `t` before each and with finalization
/// flag `f0` (0 or `!0`), in portable code. Linux's
/// `blake2s_compress_generic(state, block, nblocks, inc)`.
pub(crate) fn blake2s_compress_portable(
    h: &mut [u32; 8],
    t: &mut u64,
    f0: u32,
    blocks: &[[u8; 64]],
    inc: u32,
) {
    for block in blocks {
        *t = t.wrapping_add(u64::from(inc));
        let mut m = [0u32; 16];
        for (w, c) in m.iter_mut().zip(block.chunks_exact(4)) {
            *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV_S);
        v[12] ^= *t as u32;
        v[13] ^= (*t >> 32) as u32;
        v[14] ^= f0;
        for s in &SIGMA {
            macro_rules! g {
                ($a:expr, $b:expr, $c:expr, $d:expr, $x:expr, $y:expr) => {
                    v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add(m[s[$x] as usize]);
                    v[$d] = (v[$d] ^ v[$a]).rotate_right(16);
                    v[$c] = v[$c].wrapping_add(v[$d]);
                    v[$b] = (v[$b] ^ v[$c]).rotate_right(12);
                    v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add(m[s[$y] as usize]);
                    v[$d] = (v[$d] ^ v[$a]).rotate_right(8);
                    v[$c] = v[$c].wrapping_add(v[$d]);
                    v[$b] = (v[$b] ^ v[$c]).rotate_right(7);
                };
            }
            g!(0, 4, 8, 12, 0, 1);
            g!(1, 5, 9, 13, 2, 3);
            g!(2, 6, 10, 14, 4, 5);
            g!(3, 7, 11, 15, 6, 7);
            g!(0, 5, 10, 15, 8, 9);
            g!(1, 6, 11, 12, 10, 11);
            g!(2, 7, 8, 13, 12, 13);
            g!(3, 4, 9, 14, 14, 15);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
        m.zeroize();
        v.zeroize();
    }
}

/// [`blake2s_compress_portable`], on the fastest path this CPU has.
pub(crate) fn blake2s_compress(
    h: &mut [u32; 8],
    t: &mut u64,
    f0: u32,
    blocks: &[[u8; 64]],
    inc: u32,
) {
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
    if crate::arch::x86_64::blake2s::lib_compress(h, t, f0, blocks, inc) {
        return;
    }
    blake2s_compress_portable(h, t, f0, blocks, inc);
}

/// The BLAKE2b compression function F (RFC 7693 §3.2) over `blocks`, with
/// the 128-bit byte counter `t`.
fn blake2b_compress(h: &mut [u64; 8], t: &mut u128, f0: u64, blocks: &[[u8; 128]], inc: u32) {
    for block in blocks {
        *t = t.wrapping_add(u128::from(inc));
        let mut m = [0u64; 16];
        for (w, c) in m.iter_mut().zip(block.chunks_exact(8)) {
            *w = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV_B);
        v[12] ^= *t as u64;
        v[13] ^= (*t >> 64) as u64;
        v[14] ^= f0;
        for r in 0..12 {
            let s = &SIGMA[r % 10];
            macro_rules! g {
                ($a:expr, $b:expr, $c:expr, $d:expr, $x:expr, $y:expr) => {
                    v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add(m[s[$x] as usize]);
                    v[$d] = (v[$d] ^ v[$a]).rotate_right(32);
                    v[$c] = v[$c].wrapping_add(v[$d]);
                    v[$b] = (v[$b] ^ v[$c]).rotate_right(24);
                    v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add(m[s[$y] as usize]);
                    v[$d] = (v[$d] ^ v[$a]).rotate_right(16);
                    v[$c] = v[$c].wrapping_add(v[$d]);
                    v[$b] = (v[$b] ^ v[$c]).rotate_right(63);
                };
            }
            g!(0, 4, 8, 12, 0, 1);
            g!(1, 5, 9, 13, 2, 3);
            g!(2, 6, 10, 14, 4, 5);
            g!(3, 7, 11, 15, 6, 7);
            g!(0, 5, 10, 15, 8, 9);
            g!(1, 6, 11, 12, 10, 11);
            g!(2, 7, 8, 13, 12, 13);
            g!(3, 4, 9, 14, 14, 15);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
        m.zeroize();
        v.zeroize();
    }
}

/// Streaming BLAKE2s (RFC 7693; Linux `struct blake2s_ctx`). The buffered
/// block may hold key or message bytes and is wiped on drop.
#[derive(Clone)]
pub struct Blake2s {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    buf_len: usize,
    out_len: usize,
}

impl fmt::Debug for Blake2s {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Blake2s")
            .field("state", &"<redacted>")
            .field("out_len", &self.out_len)
            .finish()
    }
}

impl Drop for Blake2s {
    fn drop(&mut self) {
        self.h.zeroize();
        self.buf.zeroize();
    }
}

impl Blake2s {
    /// An unkeyed BLAKE2s with an `out_len`-byte digest.
    ///
    /// # Panics
    /// If `out_len` is not in `1..=32`.
    pub fn new(out_len: usize) -> Self {
        Self::new_keyed(out_len, &[])
    }

    /// A keyed BLAKE2s (MAC mode, RFC 7693 §2.5): `key` of up to 32
    /// bytes, empty for an unkeyed hash.
    ///
    /// # Panics
    /// If `out_len` is not in `1..=32` or `key` is longer than 32 bytes.
    pub fn new_keyed(out_len: usize, key: &[u8]) -> Self {
        assert!(
            (1..=BLAKE2S_OUT_MAX).contains(&out_len),
            "BLAKE2s digest length"
        );
        assert!(key.len() <= BLAKE2S_OUT_MAX, "BLAKE2s key length");
        let mut h = IV_S;
        // Parameter block word 0: digest length, key length, fanout 1,
        // depth 1 (RFC 7693 §2.5).
        h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ out_len as u32;
        let mut s = Self {
            h,
            t: 0,
            buf: [0; 64],
            buf_len: 0,
            out_len,
        };
        if !key.is_empty() {
            s.buf[..key.len()].copy_from_slice(key);
            s.buf_len = 64;
        }
        s
    }

    /// Absorb `data`. The last block is held back for [`Self::finalize`],
    /// which compresses it with the finalization flag.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let fill = 64 - self.buf_len;
        if data.len() > fill {
            self.buf[self.buf_len..].copy_from_slice(&data[..fill]);
            let block = self.buf;
            blake2s_compress(&mut self.h, &mut self.t, 0, &[block], 64);
            self.buf_len = 0;
            data = &data[fill..];
        }
        if data.len() > 64 {
            let n = (data.len() - 1) / 64;
            let (blocks, _) = crate::as_blocks::<64>(&data[..n * 64]);
            blake2s_compress(&mut self.h, &mut self.t, 0, blocks, 64);
            data = &data[n * 64..];
        }
        self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
        self.buf_len += data.len();
    }

    /// The digest, into `out[..out_len]`.
    ///
    /// # Panics
    /// If `out` is shorter than the digest length.
    pub fn finalize_into(mut self, out: &mut [u8]) {
        self.buf[self.buf_len..].fill(0);
        let block = self.buf;
        let inc = self.buf_len as u32;
        blake2s_compress(&mut self.h, &mut self.t, !0, &[block], inc);
        let mut full = [0u8; 32];
        for (o, w) in full.chunks_exact_mut(4).zip(&self.h) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        out[..self.out_len].copy_from_slice(&full[..self.out_len]);
        full.zeroize();
    }
}

/// One-shot BLAKE2s of `data` keyed with `key` (empty: unkeyed), digest
/// length `out.len()` (Linux `blake2s(key, keylen, in, inlen, out,
/// outlen)`).
///
/// # Panics
/// If `out.len()` is not in `1..=32` or `key` is longer than 32 bytes.
pub fn blake2s(out: &mut [u8], data: &[u8], key: &[u8]) {
    let mut s = Blake2s::new_keyed(out.len(), key);
    s.update(data);
    s.finalize_into(out);
}

/// Streaming BLAKE2b (RFC 7693; Linux `struct blake2b_ctx`).
#[derive(Clone)]
pub struct Blake2b {
    h: [u64; 8],
    t: u128,
    buf: [u8; 128],
    buf_len: usize,
    out_len: usize,
}

impl fmt::Debug for Blake2b {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Blake2b")
            .field("state", &"<redacted>")
            .field("out_len", &self.out_len)
            .finish()
    }
}

impl Drop for Blake2b {
    fn drop(&mut self) {
        self.h.zeroize();
        self.buf.zeroize();
    }
}

impl Blake2b {
    /// An unkeyed BLAKE2b with an `out_len`-byte digest.
    ///
    /// # Panics
    /// If `out_len` is not in `1..=64`.
    pub fn new(out_len: usize) -> Self {
        Self::new_keyed(out_len, &[])
    }

    /// A keyed BLAKE2b: `key` of up to 64 bytes, empty for unkeyed.
    ///
    /// # Panics
    /// If `out_len` is not in `1..=64` or `key` is longer than 64 bytes.
    pub fn new_keyed(out_len: usize, key: &[u8]) -> Self {
        assert!(
            (1..=BLAKE2B_OUT_MAX).contains(&out_len),
            "BLAKE2b digest length"
        );
        assert!(key.len() <= BLAKE2B_OUT_MAX, "BLAKE2b key length");
        let mut h = IV_B;
        h[0] ^= 0x0101_0000 ^ ((key.len() as u64) << 8) ^ out_len as u64;
        let mut s = Self {
            h,
            t: 0,
            buf: [0; 128],
            buf_len: 0,
            out_len,
        };
        if !key.is_empty() {
            s.buf[..key.len()].copy_from_slice(key);
            s.buf_len = 128;
        }
        s
    }

    /// Absorb `data`; the last block is held back for [`Self::finalize_into`].
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let fill = 128 - self.buf_len;
        if data.len() > fill {
            self.buf[self.buf_len..].copy_from_slice(&data[..fill]);
            let block = self.buf;
            blake2b_compress(&mut self.h, &mut self.t, 0, &[block], 128);
            self.buf_len = 0;
            data = &data[fill..];
        }
        if data.len() > 128 {
            let n = (data.len() - 1) / 128;
            let (blocks, _) = crate::as_blocks::<128>(&data[..n * 128]);
            blake2b_compress(&mut self.h, &mut self.t, 0, blocks, 128);
            data = &data[n * 128..];
        }
        self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
        self.buf_len += data.len();
    }

    /// The digest, into `out[..out_len]`.
    ///
    /// # Panics
    /// If `out` is shorter than the digest length.
    pub fn finalize_into(mut self, out: &mut [u8]) {
        self.buf[self.buf_len..].fill(0);
        let block = self.buf;
        let inc = self.buf_len as u32;
        blake2b_compress(&mut self.h, &mut self.t, !0, &[block], inc);
        let mut full = [0u8; 64];
        for (o, w) in full.chunks_exact_mut(8).zip(&self.h) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        out[..self.out_len].copy_from_slice(&full[..self.out_len]);
        full.zeroize();
    }
}

/// One-shot BLAKE2b of `data` keyed with `key` (empty: unkeyed), digest
/// length `out.len()`.
///
/// # Panics
/// If `out.len()` is not in `1..=64` or `key` is longer than 64 bytes.
pub fn blake2b(out: &mut [u8], data: &[u8], key: &[u8]) {
    let mut s = Blake2b::new_keyed(out.len(), key);
    s.update(data);
    s.finalize_into(out);
}

/// The crypto API side: `blake2b-*` / `blake2s-*` as optionally keyed
/// hashes (`key_sizes` lists 0, which the registry reads as "key
/// optional").
#[cfg(feature = "kernel")]
pub(crate) mod api {
    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec;
    use alloc::vec::Vec;

    use crate::api::{ready, AlgInfo, CryptoError, CryptoFuture, HashImpl, Imp, Kind};

    /// `blake2b-<8 * out>`.
    pub(crate) struct Blake2bHash {
        pub(crate) out: usize,
    }

    impl HashImpl for Blake2bHash {
        fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
            if key.len() > super::BLAKE2B_OUT_MAX {
                return ready(Err(CryptoError::BadKey));
            }
            let mut out = vec![0u8; self.out];
            super::blake2b(&mut out, &data, key);
            ready(Ok(out))
        }
    }

    /// `blake2s-<8 * out>`, in portable code (the generic driver).
    pub(crate) struct Blake2sHash {
        pub(crate) out: usize,
    }

    impl HashImpl for Blake2sHash {
        fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
            if key.len() > super::BLAKE2S_OUT_MAX {
                return ready(Err(CryptoError::BadKey));
            }
            let mut out = vec![0u8; self.out];
            blake2s_with(&mut out, &data, key, super::blake2s_compress_portable);
            ready(Ok(out))
        }
    }

    /// One-shot BLAKE2s over a given compression function (the generic
    /// driver pins the portable one, the x86 drivers their own).
    pub(crate) fn blake2s_with(
        out: &mut [u8],
        data: &[u8],
        key: &[u8],
        mut compress: impl FnMut(&mut [u32; 8], &mut u64, u32, &[[u8; 64]], u32),
    ) {
        use zeroize::Zeroize;
        let mut h = super::IV_S;
        h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ out.len() as u32;
        let mut t = 0u64;
        let mut block = [0u8; 64];
        let mut data = data;
        if !key.is_empty() {
            block[..key.len()].copy_from_slice(key);
            if data.is_empty() {
                compress(&mut h, &mut t, !0, &[block], 64);
            } else {
                compress(&mut h, &mut t, 0, &[block], 64);
            }
            block.zeroize();
        }
        if !data.is_empty() || key.is_empty() {
            // Every whole block but the last, then the last (possibly
            // partial, possibly empty only for an unkeyed empty message)
            // with the finalization flag.
            let n = data.len().saturating_sub(1) / 64;
            let (blocks, _) = crate::as_blocks::<64>(&data[..n * 64]);
            compress(&mut h, &mut t, 0, blocks, 64);
            data = &data[n * 64..];
            block[..data.len()].copy_from_slice(data);
            compress(&mut h, &mut t, !0, &[block], data.len() as u32);
            block.zeroize();
        }
        let mut full = [0u8; 32];
        for (o, w) in full.chunks_exact_mut(4).zip(&h) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        out.copy_from_slice(&full[..out.len()]);
        full.zeroize();
        h.zeroize();
    }

    fn info(name: &str, block: usize, out: usize, key_max: usize) -> AlgInfo {
        AlgInfo {
            name: String::from(name),
            driver: alloc::format!("{name}-generic"),
            priority: crate::api::PRIORITY_GENERIC,
            kind: Kind::Hash,
            block_size: block,
            out_size: out,
            iv_size: 0,
            key_sizes: (0..=key_max).collect(),
            offload: false,
        }
    }

    /// The generic BLAKE2 drivers.
    pub(crate) fn algorithms() -> Vec<(AlgInfo, Imp)> {
        let mut v = Vec::new();
        for out in [20usize, 32, 48, 64] {
            v.push((
                info(&alloc::format!("blake2b-{}", out * 8), 128, out, 64),
                Imp::Hash(Arc::new(Blake2bHash { out }) as Arc<dyn HashImpl>),
            ));
        }
        for out in [16usize, 20, 28, 32] {
            v.push((
                info(&alloc::format!("blake2s-{}", out * 8), 64, out, 32),
                Imp::Hash(Arc::new(Blake2sHash { out }) as Arc<dyn HashImpl>),
            ));
        }
        v
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Input bytes for [`multi_length_aggregate`] (NARF's own pattern).
    fn msg(len: usize, seed: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i * 31 + seed * 17 + (i >> 8)) as u8)
            .collect()
    }

    #[test]
    fn rfc7693_appendix_a_b() {
        let mut out = [0u8; 64];
        blake2b(&mut out, b"abc", &[]);
        assert_eq!(
            out.to_vec(),
            hex(
                "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
                 7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
            )
        );
        let mut out = [0u8; 32];
        blake2s(&mut out, b"abc", &[]);
        assert_eq!(
            out.to_vec(),
            hex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
        );
    }

    /// Every digest length the crypto API names use, over input lengths
    /// around the block size, unkeyed and keyed with `out_len` bytes: the
    /// 48 digests per function, hashed together. The expected values were
    /// generated for NARF with Python 3's `hashlib` over the same inputs.
    #[test]
    fn multi_length_aggregate() {
        let mut ctx = Blake2b::new(32);
        for outlen in [20usize, 32, 48, 64] {
            for inlen in [0usize, 3, 128, 129, 255, 1024] {
                let input = msg(inlen, inlen);
                let mut md = vec![0u8; outlen];
                blake2b(&mut md, &input, &[]);
                ctx.update(&md);
                blake2b(&mut md, &input, &msg(outlen, outlen + 1));
                ctx.update(&md);
            }
        }
        let mut res = [0u8; 32];
        ctx.finalize_into(&mut res);
        assert_eq!(
            res.to_vec(),
            hex("6303cfa69e25d073091d4d4643b5d5db6e8cf4e3072e08913e4e0b64911fb6eb")
        );
        let mut ctx = Blake2s::new(32);
        for outlen in [16usize, 20, 28, 32] {
            for inlen in [0usize, 3, 64, 65, 255, 1024] {
                let input = msg(inlen, inlen);
                let mut md = vec![0u8; outlen];
                blake2s(&mut md, &input, &[]);
                ctx.update(&md);
                blake2s(&mut md, &input, &msg(outlen, outlen + 1));
                ctx.update(&md);
            }
        }
        let mut res = [0u8; 32];
        ctx.finalize_into(&mut res);
        assert_eq!(
            res.to_vec(),
            hex("ee25f936a6f2ae5227c5f0a93483901dd2841aed5c83b0ca32d7f58f7349d478")
        );
    }

    /// Keyed digests (key 00..3f / 00..1f, message 00..n-1), generated
    /// for NARF with Python 3's `hashlib`. The inputs have the pattern of
    /// the BLAKE2 reference KATs (github.com/BLAKE2/BLAKE2, testvectors/;
    /// CC0-1.0; Aumasson, Neves, Wilcox-O'Hearn, Winnerlein), whose
    /// matching entries give the same digests; nothing was copied from
    /// them.
    #[test]
    fn reference_kat_keyed() {
        let kb: Vec<u8> = (0..64).collect();
        let ks: Vec<u8> = (0..32).collect();
        let cases_b: [(usize, &str); 3] = [
            (
                0,
                "10ebb67700b1868efb4417987acf4690ae9d972fb7a590c2f02871799aaa4786\
                 b5e996e8f0f4eb981fc214b005f42d2ff4233499391653df7aefcbc13fc51568",
            ),
            (
                128,
                "72065ee4dd91c2d8509fa1fc28a37c7fc9fa7d5b3f8ad3d0d7a25626b57b1b44\
                   788d4caf806290425f9890a3a2a35a905ab4b37acfd0da6e4517b2525c9651e4",
            ),
            (
                255,
                "142709d62e28fcccd0af97fad0f8465b971e82201dc51070faa0372aa43e9248\
                   4be1c1e73ba10906d5d1853db6a4106e0a7bf9800d373d6dee2d46d62ef2a461",
            ),
        ];
        for (n, want) in cases_b {
            let msg: Vec<u8> = (0..n as u8).collect();
            let mut out = [0u8; 64];
            blake2b(&mut out, &msg, &kb);
            assert_eq!(out.to_vec(), hex(want), "blake2b n={n}");
        }
        let cases_s: [(usize, &str); 4] = [
            (
                0,
                "48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49",
            ),
            (
                64,
                "8975b0577fd35566d750b362b0897a26c399136df07bababbde6203ff2954ed4",
            ),
            (
                65,
                "21fe0ceb0052be7fb0f004187cacd7de67fa6eb0938d927677f2398c132317a8",
            ),
            (
                255,
                "3fb735061abc519dfe979e54c1ee5bfad0a9d858b3315bad34bde999efd724dd",
            ),
        ];
        for (n, want) in cases_s {
            let msg: Vec<u8> = (0..n as u8).collect();
            let mut out = [0u8; 32];
            blake2s(&mut out, &msg, &ks);
            assert_eq!(out.to_vec(), hex(want), "blake2s n={n}");
        }
    }

    /// Streaming in odd pieces equals one shot.
    #[test]
    fn streaming_matches_one_shot() {
        let msg: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        for key in [&[][..], &[9u8; 17][..]] {
            for split in [0usize, 1, 63, 64, 65, 127, 128, 129, 500] {
                let mut a = [0u8; 32];
                blake2s(&mut a, &msg, key);
                let mut s = Blake2s::new_keyed(32, key);
                s.update(&msg[..split]);
                s.update(&msg[split..]);
                let mut b = [0u8; 32];
                s.finalize_into(&mut b);
                assert_eq!(a, b, "blake2s split={split}");
                let mut a = [0u8; 64];
                blake2b(&mut a, &msg, key);
                let mut s = Blake2b::new_keyed(64, key);
                s.update(&msg[..split]);
                s.update(&msg[split..]);
                let mut b = [0u8; 64];
                s.finalize_into(&mut b);
                assert_eq!(a, b, "blake2b split={split}");
            }
        }
    }
}

/// Crypto API smokes for the generic BLAKE2 drivers (subsystem `crypto`).
#[cfg(feature = "kernel")]
mod kernel_tests {
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use crate::api::alloc_hash;

    fn smoke_crypto_blake2_api() -> TestResult {
        let Ok(mut b) = alloc_hash("blake2b-512") else {
            return TestResult::Fail("blake2b-512 not registered");
        };
        // The key is optional: no setkey digests unkeyed (RFC 7693 B).
        let mut want = [0u8; 64];
        super::blake2b(&mut want, b"abc", &[]);
        kt_assert_eq!(&want[..4], &[0xba, 0x80, 0xa5, 0x3f]);
        kt_assert_eq!(b.digest_sync(b"abc"), Ok(want.to_vec()));
        kt_assert!(b.setkey(&[1u8; 65]).is_err());
        kt_assert_eq!(b.setkey(b"Jefe"), Ok(()));
        super::blake2b(&mut want, b"abc", b"Jefe");
        kt_assert_eq!(b.digest_sync(b"abc"), Ok(want.to_vec()));
        for (name, out) in [
            ("blake2b-160", 20),
            ("blake2b-256", 32),
            ("blake2b-384", 48),
            ("blake2s-128", 16),
            ("blake2s-160", 20),
            ("blake2s-224", 28),
            ("blake2s-256", 32),
        ] {
            let Ok(h) = alloc_hash(name) else {
                return TestResult::Fail("a BLAKE2 name is not registered");
            };
            kt_assert_eq!(h.digest_size(), out);
            kt_assert_eq!(h.digest_sync(b"").map(|d| d.len()), Ok(out));
        }
        let Ok(mut s) = alloc_hash("blake2s-256") else {
            return TestResult::Fail("blake2s-256 not registered");
        };
        kt_assert!(s.setkey(&[1u8; 33]).is_err());
        kt_assert_eq!(s.setkey(&[2u8; 32]), Ok(()));
        let mut want = [0u8; 32];
        super::blake2s(&mut want, &[0x61; 1000], &[2u8; 32]);
        kt_assert_eq!(s.digest_sync(&[0x61; 1000]), Ok(want.to_vec()));
        // HMAC over an already keyed hash is refused, as in Linux.
        kt_assert!(alloc_hash("hmac(blake2b-256)").is_err());
        TestResult::Pass
    }
    kernel_test_in!("crypto", smoke_crypto_blake2_api);
}
