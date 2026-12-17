// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2002 James Morris <jmorris@intercode.com.au>
// Copyright (c) 2002 Jean-Francois Dive <jef@linuxbe.org>
// Copyright (c) 2007 Nokia Siemens Networks
// Copyright (c) 2008 Herbert Xu <herbert@gondor.apana.org.au>
// Copyright (c) 2010 Intel Corporation
// Copyright (c) 2019 Google LLC
// Related Linux source (v7.3-rc4): lib/crypto/des.c, crypto/des_generic.c,
// crypto/testmgr.h (des3_ede_tv_template, des3_ede_cbc_tv_template).
// Linux sources for portions of this file (the des3_ede vectors in the
// host tests):
// - crypto/testmgr.h (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/testmgr.h
//   Original authors: James Morris, Jean-Francois Dive, Herbert Xu, Aidan O'Mahony (Intel Corporation), Nokia Siemens Networks, Google LLC
// Linux kernel credits: see LICENSES.md.
// Modified for NARF. Attribution updated 2026-12-15.

//! DES and Triple-DES (TDEA, EDE mode).
//!
//! Written from FIPS 46-3 (the permutation tables, S-boxes and key
//! schedule) and NIST SP 800-67 Rev. 2 (the three-key EDE
//! composition `C = E_K3(D_K2(E_K1(P)))`). It exists for the crypto
//! API's `ecb(des3_ede)` / `cbc(des3_ede)` (the reference an offload
//! engine such as the AMD CCP's 3DES unit is checked against) and for
//! legacy peers; new designs must not use it — the 64-bit block and
//! 112-bit effective strength are why SP 800-131A disallows TDEA
//! encryption after 2023.
//!
//! The implementation is the plain table-driven one (like Linux's
//! `lib/crypto/des.c`): the S-box lookups are indexed by secret data,
//! so it is not constant-time against a cache-timing adversary.
//!
//! ## References
//!
//! - FIPS 46-3 — Data Encryption Standard (tables in the appendix).
//!   <https://csrc.nist.gov/pubs/fips/46-3/final>
//! - NIST SP 800-67 Rev. 2 — TDEA block cipher.
//!   <https://csrc.nist.gov/pubs/sp/800/67/r2/final>

use zeroize::Zeroize;

/// DES / TDEA block size.
pub const BLOCK_LEN: usize = 8;
/// Single DES key length (with the parity bits).
pub const DES_KEY_LEN: usize = 8;
/// Three-key TDEA key length (`DES3_EDE_KEY_SIZE`).
pub const DES3_EDE_KEY_LEN: usize = 24;

/// Initial permutation (FIPS 46-3, "IP"). Entries are 1-based bit
/// numbers counted from the most significant bit.
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

/// Final permutation (FIPS 46-3, "IP⁻¹").
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

/// Expansion E (FIPS 46-3, "E bit-selection table"; 32 → 48 bits).
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

/// Permutation P applied to the S-box output (FIPS 46-3, "P").
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

/// Permuted choice 1 (FIPS 46-3, "Permuted Choice 1"; 64 → 56 bits,
/// drops the parity bits).
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];

/// Permuted choice 2 (FIPS 46-3, "Permuted Choice 2"; 56 → 48 bits).
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

/// Left rotations of C and D per round (FIPS 46-3, key schedule
/// "Number of Left Shifts" table).
const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

/// S1..S8, each four rows of sixteen (FIPS 46-3, "Primitive functions
/// S1, ..., S8").
const S: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

/// Apply a FIPS bit-selection table to the low `in_bits` bits of
/// `x` (bit 1 = the most significant of those).
fn permute(x: u64, in_bits: u32, table: &[u8]) -> u64 {
    let mut out = 0u64;
    for &pos in table {
        let bit = (x >> (in_bits - u32::from(pos))) & 1;
        out = (out << 1) | bit;
    }
    out
}

/// The Feistel function f(R, K).
fn feistel(r: u32, k: u64) -> u32 {
    let x = permute(u64::from(r), 32, &E) ^ k;
    let mut s = 0u32;
    for (i, sbox) in S.iter().enumerate() {
        let six = ((x >> (42 - 6 * i)) & 0x3f) as usize;
        let row = ((six >> 4) & 2) | (six & 1);
        let col = (six >> 1) & 0xf;
        s = (s << 4) | u32::from(sbox[row * 16 + col]);
    }
    permute(u64::from(s), 32, &P) as u32
}

/// One DES key's sixteen 48-bit round keys.
#[derive(Clone)]
pub struct Des {
    subkeys: [u64; 16],
}

impl core::fmt::Debug for Des {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Des { .. }")
    }
}

impl Drop for Des {
    fn drop(&mut self) {
        self.subkeys.zeroize();
    }
}

impl Des {
    /// Key schedule for the 8-byte `key` (parity bits ignored).
    pub fn new(key: &[u8; DES_KEY_LEN]) -> Self {
        let cd = permute(u64::from_be_bytes(*key), 64, &PC1);
        let mut c = (cd >> 28) as u32 & 0x0fff_ffff;
        let mut d = cd as u32 & 0x0fff_ffff;
        let mut subkeys = [0u64; 16];
        for (k, &s) in subkeys.iter_mut().zip(SHIFTS.iter()) {
            c = ((c << s) | (c >> (28 - s))) & 0x0fff_ffff;
            d = ((d << s) | (d >> (28 - s))) & 0x0fff_ffff;
            *k = permute((u64::from(c) << 28) | u64::from(d), 56, &PC2);
        }
        Self { subkeys }
    }

    fn crypt(&self, block: u64, decrypt: bool) -> u64 {
        let ip = permute(block, 64, &IP);
        let (mut l, mut r) = ((ip >> 32) as u32, ip as u32);
        for i in 0..16 {
            let k = if decrypt {
                self.subkeys[15 - i]
            } else {
                self.subkeys[i]
            };
            let next = l ^ feistel(r, k);
            l = r;
            r = next;
        }
        // The last round's halves are not swapped: R16 L16.
        permute((u64::from(r) << 32) | u64::from(l), 64, &FP)
    }

    /// Encrypt one 64-bit block.
    pub fn encrypt_block(&self, block: u64) -> u64 {
        self.crypt(block, false)
    }

    /// Decrypt one 64-bit block.
    pub fn decrypt_block(&self, block: u64) -> u64 {
        self.crypt(block, true)
    }
}

/// Three-key TDEA in EDE mode (`des3_ede`).
#[derive(Clone, Debug)]
pub struct Des3Ede {
    k: [Des; 3],
}

impl Des3Ede {
    /// `key` is `K1 ‖ K2 ‖ K3`. Keys with `K1 == K2` or `K2 == K3`
    /// degenerate to single DES; like Linux's generic driver outside
    /// FIPS mode (`des3_ede_verify_key` without `FORBID_WEAK_KEYS`),
    /// they are accepted.
    pub fn new(key: &[u8; DES3_EDE_KEY_LEN]) -> Self {
        let part = |i: usize| {
            let mut k = [0u8; DES_KEY_LEN];
            k.copy_from_slice(&key[i * 8..i * 8 + 8]);
            let d = Des::new(&k);
            k.zeroize();
            d
        };
        Self {
            k: [part(0), part(1), part(2)],
        }
    }

    /// `E_K3(D_K2(E_K1(block)))`, in place.
    pub fn encrypt_block(&self, block: &mut [u8; BLOCK_LEN]) {
        let x = u64::from_be_bytes(*block);
        let x = self.k[2].encrypt_block(self.k[1].decrypt_block(self.k[0].encrypt_block(x)));
        *block = x.to_be_bytes();
    }

    /// `D_K1(E_K2(D_K3(block)))`, in place.
    pub fn decrypt_block(&self, block: &mut [u8; BLOCK_LEN]) {
        let x = u64::from_be_bytes(*block);
        let x = self.k[0].decrypt_block(self.k[1].encrypt_block(self.k[2].decrypt_block(x)));
        *block = x.to_be_bytes();
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;

    fn unhex(s: &str) -> alloc::vec::Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn des_fips81_known_answer() {
        // FIPS 81 Appendix B, Table B1 (ECB mode): key 0123456789abcdef,
        // "Now is t" → 3fa40e8a984d4815.
        let d = Des::new(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
        let c = d.encrypt_block(0x4e6f_7720_6973_2074);
        assert_eq!(c, 0x3fa4_0e8a_984d_4815);
        assert_eq!(d.decrypt_block(c), 0x4e6f_7720_6973_2074);
    }

    #[test]
    fn des3_ede_linux_testmgr() {
        // Linux crypto/testmgr.h des3_ede_tv_template[0..2] (GPL-2.0-or-later;
        // holders in this file's header).
        for (k, p, c) in [
            (
                "0123456789abcdef5555555555555555fedcba9876543210",
                "736f6d6564617461",
                "18d748e563620572",
            ),
            (
                "0352020767208217860287665908219864056abdfea93457",
                "7371756967676c65",
                "c07d2a0fa566fa30",
            ),
        ] {
            let k: alloc::string::String = k.chars().filter(|c| !c.is_whitespace()).collect();
            let key: [u8; 24] = unhex(&k).try_into().unwrap();
            let t = Des3Ede::new(&key);
            let mut b: [u8; 8] = unhex(p).try_into().unwrap();
            t.encrypt_block(&mut b);
            assert_eq!(b.to_vec(), unhex(c));
            t.decrypt_block(&mut b);
            assert_eq!(b.to_vec(), unhex(p));
        }
    }
}
