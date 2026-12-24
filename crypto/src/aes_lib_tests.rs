// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/aes.c (the library
// cipher; the vectors here are FIPS 197 Appendix C).
// Linux kernel credits: see LICENSES.md.

//! `crate::aes_lib`: FIPS 197 known answers and the CPU engines against
//! the portable cipher.

use super::Aes;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

/// FIPS 197 Appendix C.1-C.3: plaintext 00112233…ff under the keys
/// 000102…, with the ciphertext for 128-, 192- and 256-bit keys.
const PLAIN: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const FIPS197: [(usize, [u8; 16]); 3] = [
    (
        16,
        [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ],
    ),
    (
        24,
        [
            0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d,
            0x71, 0x91,
        ],
    ),
    (
        32,
        [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ],
    ),
];

/// Every constructor of the library cipher, then the portable one.
fn engines(key: &[u8]) -> Option<[Aes; 4]> {
    Some([
        Aes::new(key)?,
        Aes::new_decrypt(key)?,
        Aes::new_bulk(key)?,
        Aes::portable(key)?,
    ])
}

fn smoke_aes_lib_fips197() -> TestResult {
    for (len, want) in FIPS197 {
        let key: Vec<u8> = (0..len as u8).collect();
        let Some(all) = engines(&key) else {
            return TestResult::Fail("aes_lib refused a FIPS 197 key");
        };
        for (i, c) in all.iter().enumerate() {
            let mut b = PLAIN;
            c.encrypt_block(&mut b);
            if b != want {
                return TestResult::Fail("aes_lib: FIPS 197 encryption differs");
            }
            let mut blocks = [PLAIN, PLAIN];
            c.encrypt_blocks(blocks.as_flattened_mut());
            if blocks != [want, want] {
                return TestResult::Fail("aes_lib: FIPS 197 ECB differs");
            }
            // Decryption: the decrypting and the portable key.
            if i == 1 || i == 3 {
                c.decrypt_block(&mut b);
                if b != PLAIN {
                    return TestResult::Fail("aes_lib: FIPS 197 decryption differs");
                }
            }
        }
    }
    if Aes::new(&[0; 20]).is_some() || Aes::new_bulk(&[0; 15]).is_some() {
        return TestResult::Fail("aes_lib accepted a bad key length");
    }
    TestResult::Pass
}
kernel_test_in!("crypto/aes_lib", smoke_aes_lib_fips197);

fn pattern(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        })
        .collect()
}

/// Each engine against the portable cipher: blocks, ECB, CBC-MAC and
/// CTR over lengths around the block and the interleave widths, and
/// counters about to carry across 64 bits and to wrap.
fn agree(key: &[u8]) -> Result<(), &'static str> {
    let Some(all) = engines(key) else {
        return Err("aes_lib refused a key");
    };
    let soft = &all[3];
    let data = pattern(1100, key[0] as u32 + key.len() as u32);
    for c in &all[..3] {
        for off in 0..8usize {
            let mut a: [u8; 16] = data[off..off + 16].try_into().unwrap_or([0; 16]);
            let mut b = a;
            c.encrypt_block(&mut a);
            soft.encrypt_block(&mut b);
            if a != b {
                return Err("encrypt_block differs from the portable cipher");
            }
        }
        for blocks in [1usize, 2, 3, 4, 5, 7, 8, 9, 16, 33] {
            let mut a = data[..blocks * 16 + 5].to_vec();
            let mut b = a.clone();
            c.encrypt_blocks(&mut a);
            soft.encrypt_blocks(&mut b);
            if a != b {
                return Err("encrypt_blocks differs from the portable cipher");
            }
            let (mut sa, mut sb) = ([0x5au8; 16], [0x5au8; 16]);
            c.cbcmac_blocks(&mut sa, &data[3..3 + blocks * 16 + 7]);
            soft.cbcmac_blocks(&mut sb, &data[3..3 + blocks * 16 + 7]);
            if sa != sb {
                return Err("cbcmac_blocks differs from the portable cipher");
            }
        }
        let starts: [[u8; 16]; 3] = [
            [7; 16],
            u128::from(u64::MAX - 2).to_be_bytes(),
            (u128::MAX - 1).to_be_bytes(),
        ];
        for start in starts {
            for len in (0..=70usize).chain([127, 128, 129, 255, 256, 1100]) {
                let mut a = data[..len].to_vec();
                let mut b = a.clone();
                let (mut ca, mut cb) = (start, start);
                c.ctr128(&mut ca, &mut a);
                soft.ctr128(&mut cb, &mut b);
                if a != b || ca != cb {
                    return Err("ctr128 differs from the portable cipher");
                }
            }
        }
    }
    let dec = &all[1];
    for off in 0..8usize {
        let mut a: [u8; 16] = data[off..off + 16].try_into().unwrap_or([0; 16]);
        let mut b = a;
        dec.decrypt_block(&mut a);
        soft.decrypt_block(&mut b);
        if a != b {
            return Err("decrypt_block differs from the portable cipher");
        }
    }
    Ok(())
}

fn smoke_aes_lib_engines_match_portable() -> TestResult {
    for len in [16usize, 24, 32] {
        for seed in [1u32, 0x9e37_79b9] {
            let key = pattern(len, seed);
            if let Err(e) = agree(&key) {
                return TestResult::Fail(e);
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/aes_lib", smoke_aes_lib_engines_match_portable);

/// The library cipher takes the CPU engine where the dispatch offers
/// one, and the portable cipher while the test hook forces it.
fn smoke_aes_lib_dispatch() -> TestResult {
    let key = [0x42u8; 16];
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
    let cpu = crate::arch::x86_64::lib_isa().is_some();
    #[cfg(target_arch = "aarch64")]
    let cpu = crate::arch::aarch64::cpu::lib_has(crate::arch::aarch64::cpu::AES);
    #[cfg(not(any(
        target_arch = "aarch64",
        all(target_arch = "x86_64", any(test, feature = "kernel"))
    )))]
    let cpu = false;
    let Some(c) = Aes::new(&key) else {
        return TestResult::Fail("aes_lib refused a 16-byte key");
    };
    if c.accelerated() != cpu {
        return TestResult::Fail("aes_lib did not follow the library dispatch");
    }
    crate::simd::force_portable_for_test(true);
    let forced = Aes::new(&key).map(|c| c.accelerated());
    let bulk = Aes::new_bulk(&key).map(|c| c.accelerated());
    crate::simd::force_portable_for_test(false);
    if forced != Some(false) || bulk != Some(false) {
        return TestResult::Fail("aes_lib ignored force_portable_for_test");
    }
    TestResult::Pass
}
kernel_test_in!("crypto/aes_lib", smoke_aes_lib_dispatch);

#[cfg(test)]
mod host {
    use narf_kernel_test::TestResult;

    #[test]
    fn kernel_smokes_pass_on_the_host() {
        assert_eq!(super::smoke_aes_lib_fips197(), TestResult::Pass);
        assert_eq!(
            super::smoke_aes_lib_engines_match_portable(),
            TestResult::Pass
        );
        assert_eq!(super::smoke_aes_lib_dispatch(), TestResult::Pass);
    }
}
