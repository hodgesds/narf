// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! MD5 (RFC 1321) and HMAC-MD5 (RFC 2104).
//!
//! The only user is the EAPOL-Key MIC of Key Descriptor Version 1
//! (IEEE 802.11-2020 §12.7.2: "HMAC-MD5 is the EAPOL-Key MIC and the
//! RC4 stream cipher encrypts the Key Data field", used with a TKIP
//! pairwise cipher). The standard fixes that construction; MD5 is not
//! collision resistant and must not be used for anything else. The one
//! other caller is dm-crypt's `lmk` IV generator, which reads loop-AES
//! volumes and needs the raw chaining state ([`Md5::chaining_state`]);
//! the format fixes that too.
//!
//! ## References
//!
//! - RFC 1321 — the MD5 algorithm, §3.1–§3.5, and the A.5 test suite.
//!   <https://datatracker.ietf.org/doc/html/rfc1321>
//! - RFC 2104 — HMAC; RFC 2202 §2 — HMAC-MD5 test cases.
//!   <https://datatracker.ietf.org/doc/html/rfc2202>

use zeroize::Zeroize;

/// MD5 digest / HMAC-MD5 output length.
pub const DIGEST_LEN: usize = 16;
const BLOCK_LEN: usize = 64;

/// RFC 1321 §3.4 per-round shift amounts.
const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// RFC 1321 §3.4 `T[i] = floor(2^32 * abs(sin(i)))`, i = 1..64.
const T: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// Streaming MD5. The buffered input and the chaining state are wiped on
/// drop (HMAC feeds the key-derived pads through here).
#[derive(Clone)]
pub struct Md5 {
    state: [u32; 4],
    /// Total bytes absorbed (RFC 1321 §3.2 appends the bit length mod 2^64).
    len: u64,
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
}

/// Redacted: the buffer holds message (HMAC key-pad) bytes.
impl core::fmt::Debug for Md5 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Md5")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl Drop for Md5 {
    fn drop(&mut self) {
        self.state.zeroize();
        self.buf.zeroize();
    }
}

impl Default for Md5 {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5 {
    /// RFC 1321 §3.3 initial chaining values A, B, C, D.
    pub const fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            len: 0,
            buf: [0; BLOCK_LEN],
            buf_len: 0,
        }
    }

    /// RFC 1321 §3.4: one 16-word block through the four rounds.
    fn compress(state: &mut [u32; 4], block: &[u8; BLOCK_LEN]) {
        let mut x = [0u32; 16];
        for (w, b) in x.iter_mut().zip(block.chunks_exact(4)) {
            *w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        }
        let [mut a, mut b, mut c, mut d] = *state;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let rotated = a
                .wrapping_add(f)
                .wrapping_add(T[i])
                .wrapping_add(x[g])
                .rotate_left(S[i]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(rotated);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        x.zeroize();
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (BLOCK_LEN - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len < BLOCK_LEN {
                return;
            }
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        let mut blocks = data.chunks_exact(BLOCK_LEN);
        for block in &mut blocks {
            Self::compress(&mut self.state, block.try_into().unwrap());
        }
        let rest = blocks.remainder();
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len();
    }

    /// The chaining state A, B, C, D (little-endian) after the absorbed
    /// input, without the §3.1–§3.2 padding: the loop-AES "LMK" IV that
    /// Linux dm-crypt computes by exporting its MD5 transform state.
    /// `None` unless a whole number of 64-byte blocks has been absorbed.
    pub fn chaining_state(&self) -> Option<[u8; DIGEST_LEN]> {
        if self.buf_len != 0 {
            return None;
        }
        let mut out = [0u8; DIGEST_LEN];
        for (o, w) in out.chunks_exact_mut(4).zip(self.state.iter()) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        Some(out)
    }

    /// RFC 1321 §3.1–§3.2 padding (`0x80`, zeros, 64-bit little-endian bit
    /// length) and §3.5 output (A, B, C, D little-endian).
    pub fn finalize(mut self) -> [u8; DIGEST_LEN] {
        let bits = self.len.wrapping_mul(8);
        let mut pad = [0u8; BLOCK_LEN + 8];
        pad[0] = 0x80;
        let pad_len = if self.buf_len < 56 {
            56 - self.buf_len
        } else {
            120 - self.buf_len
        };
        pad[pad_len..pad_len + 8].copy_from_slice(&bits.to_le_bytes());
        // `update` would count the padding into `len`; the length is
        // already captured above.
        self.update(&pad[..pad_len + 8]);
        let mut out = [0u8; DIGEST_LEN];
        for (o, w) in out.chunks_exact_mut(4).zip(self.state.iter()) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// MD5 of `data`.
pub fn md5(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut h = Md5::new();
    h.update(data);
    h.finalize()
}

/// HMAC-MD5 (RFC 2104): `MD5((K ^ opad) || MD5((K ^ ipad) || data))`,
/// with a key longer than the 64-byte block replaced by its MD5.
pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut k = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        k[..DIGEST_LEN].copy_from_slice(&md5(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut pad = [0u8; BLOCK_LEN];
    for (p, b) in pad.iter_mut().zip(k.iter()) {
        *p = b ^ 0x36;
    }
    let mut inner = Md5::new();
    inner.update(&pad);
    inner.update(data);
    let mut inner_digest = inner.finalize();
    for (p, b) in pad.iter_mut().zip(k.iter()) {
        *p = b ^ 0x5c;
    }
    let mut outer = Md5::new();
    outer.update(&pad);
    outer.update(&inner_digest);
    let out = outer.finalize();
    k.zeroize();
    pad.zeroize();
    inner_digest.zeroize();
    out
}

pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// RFC 1321 Appendix A.5 test suite, plus a streamed input that
    /// crosses the block boundary unevenly.
    fn smoke_md5_rfc1321_suite() -> TestResult {
        let cases: [(&[u8], [u8; 16]); 7] = [
            (
                b"",
                [
                    0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec,
                    0xf8, 0x42, 0x7e,
                ],
            ),
            (
                b"a",
                [
                    0x0c, 0xc1, 0x75, 0xb9, 0xc0, 0xf1, 0xb6, 0xa8, 0x31, 0xc3, 0x99, 0xe2, 0x69,
                    0x77, 0x26, 0x61,
                ],
            ),
            (
                b"abc",
                [
                    0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28,
                    0xe1, 0x7f, 0x72,
                ],
            ),
            (
                b"message digest",
                [
                    0xf9, 0x6b, 0x69, 0x7d, 0x7c, 0xb7, 0x93, 0x8d, 0x52, 0x5a, 0x2f, 0x31, 0xaa,
                    0xf1, 0x61, 0xd0,
                ],
            ),
            (
                b"abcdefghijklmnopqrstuvwxyz",
                [
                    0xc3, 0xfc, 0xd3, 0xd7, 0x61, 0x92, 0xe4, 0x00, 0x7d, 0xfb, 0x49, 0x6c, 0xca,
                    0x67, 0xe1, 0x3b,
                ],
            ),
            (
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                [
                    0xd1, 0x74, 0xab, 0x98, 0xd2, 0x77, 0xd9, 0xf5, 0xa5, 0x61, 0x1c, 0x2c, 0x9f,
                    0x41, 0x9d, 0x9f,
                ],
            ),
            (
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                [
                    0x57, 0xed, 0xf4, 0xa2, 0x2b, 0xe3, 0xc9, 0x55, 0xac, 0x49, 0xda, 0x2e, 0x21,
                    0x07, 0xb6, 0x7a,
                ],
            ),
        ];
        for (input, want) in cases {
            if md5(input) != want {
                return TestResult::Fail("RFC 1321 A.5 digest mismatch");
            }
            let mut h = Md5::new();
            for chunk in input.chunks(7) {
                h.update(chunk);
            }
            if h.finalize() != want {
                return TestResult::Fail("streamed MD5 differs from one-shot");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/md5", smoke_md5_rfc1321_suite);

    /// RFC 2202 §2 HMAC-MD5 test cases 1, 2, 3 and 6 (the last with an
    /// 80-byte key, hashed first).
    fn smoke_hmac_md5_rfc2202() -> TestResult {
        let long_key = [0xaa; 80];
        let cases: [(&[u8], &[u8], [u8; 16]); 4] = [
            (
                &[0x0b; 16],
                b"Hi There",
                [
                    0x92, 0x94, 0x72, 0x7a, 0x36, 0x38, 0xbb, 0x1c, 0x13, 0xf4, 0x8e, 0xf8, 0x15,
                    0x8b, 0xfc, 0x9d,
                ],
            ),
            (
                b"Jefe",
                b"what do ya want for nothing?",
                [
                    0x75, 0x0c, 0x78, 0x3e, 0x6a, 0xb0, 0xb5, 0x03, 0xea, 0xa8, 0x6e, 0x31, 0x0a,
                    0x5d, 0xb7, 0x38,
                ],
            ),
            (
                &[0xaa; 16],
                &[0xdd; 50],
                [
                    0x56, 0xbe, 0x34, 0x52, 0x1d, 0x14, 0x4c, 0x88, 0xdb, 0xb8, 0xc7, 0x33, 0xf0,
                    0xe8, 0xb3, 0xf6,
                ],
            ),
            (
                &long_key,
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                [
                    0x6b, 0x1a, 0xb7, 0xfe, 0x4b, 0xd7, 0xbf, 0x8f, 0x0b, 0x62, 0xe6, 0xce, 0x61,
                    0xb9, 0xd0, 0xcd,
                ],
            ),
        ];
        for (key, data, want) in cases {
            if hmac_md5(key, data) != want {
                return TestResult::Fail("RFC 2202 HMAC-MD5 mismatch");
            }
        }
        // A one-bit key change must change the tag.
        if hmac_md5(&[0x0b; 16], b"Hi There") == hmac_md5(&[0x0a; 16], b"Hi There") {
            return TestResult::Fail("HMAC-MD5 ignored the key");
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/md5", smoke_hmac_md5_rfc2202);
}
