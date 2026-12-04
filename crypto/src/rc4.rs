// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RC4 (ARC4) with a discarded keystream prefix.
//!
//! The only user is EAPOL-Key Key Data encryption under Key Descriptor
//! Version 1 (IEEE 802.11-2020 §12.7.2): the key is
//! `EAPOL-Key IV || KEK` and the first 256 keystream octets are
//! discarded (hostap `rc4_skip(ek, 32, 256, ...)`). RC4 is broken as a
//! general-purpose cipher; the standard fixes this legacy construction.
//!
//! ## References
//!
//! - RFC 6229 — test vectors for the stream cipher RC4 (keystream at
//!   offsets 0, 16, 240, 256, ...).
//!   <https://datatracker.ietf.org/doc/html/rfc6229>

use zeroize::Zeroize;

/// RC4 state (KSA permutation and the PRGA indices), wiped on drop.
pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

/// Redacted: the permutation is key material.
impl core::fmt::Debug for Rc4 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rc4").finish_non_exhaustive()
    }
}

impl Drop for Rc4 {
    fn drop(&mut self) {
        self.s.zeroize();
        self.i = 0;
        self.j = 0;
    }
}

impl Rc4 {
    /// The key-scheduling algorithm. `None` for an empty key or one longer
    /// than 256 octets.
    pub fn new(key: &[u8]) -> Option<Self> {
        if key.is_empty() || key.len() > 256 {
            return None;
        }
        let mut s = [0u8; 256];
        for (i, v) in s.iter_mut().enumerate() {
            *v = i as u8;
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Some(Self { s, i: 0, j: 0 })
    }

    fn next_byte(&mut self) -> u8 {
        self.i = self.i.wrapping_add(1);
        self.j = self.j.wrapping_add(self.s[self.i as usize]);
        self.s.swap(self.i as usize, self.j as usize);
        let t = self.s[self.i as usize].wrapping_add(self.s[self.j as usize]);
        self.s[t as usize]
    }

    /// Discard `n` keystream octets.
    pub fn skip(&mut self, n: usize) {
        for _ in 0..n {
            self.next_byte();
        }
    }

    /// XOR the keystream into `data` (encryption and decryption alike).
    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data {
            *b ^= self.next_byte();
        }
    }
}

/// hostap `rc4_skip(key, keylen, skip, data, data_len)`: `false` for an
/// unusable key (nothing is changed then).
pub fn rc4_skip(key: &[u8], skip: usize, data: &mut [u8]) -> bool {
    let Some(mut rc4) = Rc4::new(key) else {
        return false;
    };
    rc4.skip(skip);
    rc4.apply(data);
    true
}

pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// RFC 6229 §2, 40-bit key 0x0102030405: keystream at offsets 0, 16,
    /// 240 and 256 (the last is the first octets EAPOL-Key RC4 uses).
    fn smoke_rc4_rfc6229_40bit_key() -> TestResult {
        let key = [0x01, 0x02, 0x03, 0x04, 0x05];
        let want: [(usize, [u8; 16]); 4] = [
            (
                0,
                [
                    0xb2, 0x39, 0x63, 0x05, 0xf0, 0x3d, 0xc0, 0x27, 0xcc, 0xc3, 0x52, 0x4a, 0x0a,
                    0x11, 0x18, 0xa8,
                ],
            ),
            (
                16,
                [
                    0x69, 0x82, 0x94, 0x4f, 0x18, 0xfc, 0x82, 0xd5, 0x89, 0xc4, 0x03, 0xa4, 0x7a,
                    0x0d, 0x09, 0x19,
                ],
            ),
            (
                240,
                [
                    0x28, 0xcb, 0x11, 0x32, 0xc9, 0x6c, 0xe2, 0x86, 0x42, 0x1d, 0xca, 0xad, 0xb8,
                    0xb6, 0x9e, 0xae,
                ],
            ),
            (
                256,
                [
                    0x1c, 0xfc, 0xf6, 0x2b, 0x03, 0xed, 0xdb, 0x64, 0x1d, 0x77, 0xdf, 0xcf, 0x7f,
                    0x8d, 0x8c, 0x93,
                ],
            ),
        ];
        for (offset, stream) in want {
            let mut block = [0u8; 16];
            if !rc4_skip(&key, offset, &mut block) || block != stream {
                return TestResult::Fail("RFC 6229 keystream mismatch");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/rc4", smoke_rc4_rfc6229_40bit_key);

    /// The classic ARC4 encryption examples (key "Key" / "Wiki" /
    /// "Secret"), the cipher's self-inverse property, and the refused
    /// key lengths.
    fn smoke_rc4_roundtrip_and_key_bounds() -> TestResult {
        let cases: [(&[u8], &[u8], &[u8]); 3] = [
            (
                b"Key",
                b"Plaintext",
                &[0xbb, 0xf3, 0x16, 0xe8, 0xd9, 0x40, 0xaf, 0x0a, 0xd3],
            ),
            (b"Wiki", b"pedia", &[0x10, 0x21, 0xbf, 0x04, 0x20]),
            (
                b"Secret",
                b"Attack at dawn",
                &[
                    0x45, 0xa0, 0x1f, 0x64, 0x5f, 0xc3, 0x5b, 0x38, 0x35, 0x52, 0x54, 0x4b, 0x9b,
                    0xf5,
                ],
            ),
        ];
        for (key, plain, cipher) in cases {
            let mut buf = plain.to_vec();
            if !rc4_skip(key, 0, &mut buf) || buf != cipher {
                return TestResult::Fail("ARC4 example ciphertext mismatch");
            }
            if !rc4_skip(key, 0, &mut buf) || buf != plain {
                return TestResult::Fail("ARC4 is not self-inverse");
            }
        }
        let mut data = [0x5a; 4];
        if rc4_skip(&[], 0, &mut data) || rc4_skip(&[0; 257], 0, &mut data) || data != [0x5a; 4] {
            return TestResult::Fail("empty / oversized key accepted or data changed");
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/rc4", smoke_rc4_roundtrip_and_key_bounds);
}
