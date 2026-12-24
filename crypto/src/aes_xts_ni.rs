// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AES-XTS (IEEE 1619) on AES-NI / VAES, for the dm-crypt
//! `aes-xts-plain64` data path.
//!
//! Each data unit (one encryption sector) uses the tweak
//! `T = AES-Enc(K2, sector)`, with the sector number as a little-endian 128-bit
//! integer (`plain64`). Block `j` of the unit is `C = AES(K1, P ^ T_j) ^ T_j`,
//! with `T_{j+1} = T_j · α` in GF(2^128). Units here are always whole
//! blocks (the callers' sectors are powers of two of at least 16 bytes), so
//! there is no ciphertext stealing. A buffer that is not a whole number of
//! blocks goes to the portable path ([`xts`] returns false).
//!
//! The kernels and the section handling are the x86 AES back end's
//! ([`crate::arch::x86_64::xts_units`]): AES-NI, or VAES on `ymm` / `zmm`
//! once those drivers have passed their self-tests. Keys are expanded on
//! every call and zeroed when it returns.

/// Bytes per SIMD section (the back end's chunk).
#[cfg(test)]
const CHUNK: usize = crate::arch::x86_64::modes::CHUNK;

/// AES-XTS over `data`: `keys` is K1 || K2 (32 bytes for AES-128-XTS, 64 for
/// AES-256-XTS), the first data unit of `unit` bytes is sector
/// `first_sector`, and each later unit is the next sector.
///
/// Returns false, touching nothing, when this path cannot take the request:
/// no AES-NI (or no section in this build), or `data` not a whole number of
/// blocks. The caller then uses the portable path.
pub(crate) fn xts(
    encrypt: bool,
    keys: &[u8],
    first_sector: u64,
    unit: usize,
    data: &mut [u8],
) -> bool {
    if !matches!(keys.len(), 32 | 64)
        || unit < 16
        || !unit.is_power_of_two()
        || data.is_empty()
        || data.len() % 16 != 0
    {
        return false;
    }
    crate::arch::x86_64::xts_units(encrypt, keys, first_sector, unit, data)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use aes::cipher::KeyInit;
    use alloc::vec::Vec;
    use xts_mode::{get_tweak_default, Xts128};

    fn bytes(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    fn reference(encrypt: bool, keys: &[u8], sector: u64, unit: usize, data: &mut [u8]) {
        let (a, b) = keys.split_at(keys.len() / 2);
        if keys.len() == 32 {
            let x = Xts128::new(
                aes::Aes128::new_from_slice(a).unwrap(),
                aes::Aes128::new_from_slice(b).unwrap(),
            );
            if encrypt {
                x.encrypt_area(data, unit, sector.into(), get_tweak_default);
            } else {
                x.decrypt_area(data, unit, sector.into(), get_tweak_default);
            }
        } else {
            let x = Xts128::new(
                aes::Aes256::new_from_slice(a).unwrap(),
                aes::Aes256::new_from_slice(b).unwrap(),
            );
            if encrypt {
                x.encrypt_area(data, unit, sector.into(), get_tweak_default);
            } else {
                x.decrypt_area(data, unit, sector.into(), get_tweak_default);
            }
        }
    }

    /// Both directions, both key sizes, against the RustCrypto
    /// implementation: unit sizes 512-4096; lengths with 1-3 trailing
    /// blocks past a multiple of four, a short final unit, and more than
    /// one section; sector numbers that carry past 2^32.
    #[test]
    fn xts_ni_matches_reference() {
        if !crate::simd::caps().aes {
            std::eprintln!("no AES-NI on this CPU; skipped");
            return;
        }
        let lens = [16usize, 48, 112, 512, 528, 4096, 4096 + 80, 3 * CHUNK + 512];
        for key_len in [32usize, 64] {
            let keys = bytes(key_len as u64, key_len);
            for unit in [512usize, 1024, 4096] {
                for (i, &len) in lens.iter().enumerate() {
                    for sector in [0u64, 7, 0xffff_ffff, 0x1234_5678_9abc] {
                        let plain = bytes(len as u64 ^ sector, len);
                        let mut want = plain.clone();
                        reference(true, &keys, sector, unit, &mut want);
                        let mut got = plain.clone();
                        assert!(xts(true, &keys, sector, unit, &mut got));
                        assert_eq!(
                            got, want,
                            "enc key={key_len} unit={unit} len#{i} sector={sector}"
                        );
                        assert!(xts(false, &keys, sector, unit, &mut got));
                        assert_eq!(
                            got, plain,
                            "dec key={key_len} unit={unit} len#{i} sector={sector}"
                        );
                    }
                }
            }
        }
    }

    /// IEEE 1619-2007 Annex B, vector 10: AES-256-XTS, data unit sequence
    /// number 0xff, 512 bytes of 00..ff twice. Checks the first and last
    /// 16 bytes of the ciphertext.
    #[test]
    fn xts_ni_ieee1619_vector10() {
        if !crate::simd::caps().aes {
            return;
        }
        let mut keys = Vec::new();
        keys.extend_from_slice(&[
            0x27, 0x18, 0x28, 0x18, 0x28, 0x45, 0x90, 0x45, 0x23, 0x53, 0x60, 0x28, 0x74, 0x71,
            0x35, 0x26, 0x62, 0x49, 0x77, 0x57, 0x24, 0x70, 0x93, 0x69, 0x99, 0x59, 0x57, 0x49,
            0x66, 0x96, 0x76, 0x27,
        ]);
        keys.extend_from_slice(&[
            0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93, 0x23, 0x84, 0x62, 0x64, 0x33, 0x83,
            0x27, 0x95, 0x02, 0x88, 0x41, 0x97, 0x16, 0x93, 0x99, 0x37, 0x51, 0x05, 0x82, 0x09,
            0x74, 0x94, 0x45, 0x92,
        ]);
        let mut data: Vec<u8> = (0..512).map(|i| i as u8).collect();
        let mut want = data.clone();
        reference(true, &keys, 0xff, 512, &mut want);
        assert!(xts(true, &keys, 0xff, 512, &mut data));
        assert_eq!(data, want);
        assert_eq!(
            &data[..16],
            &[
                0x1c, 0x3b, 0x3a, 0x10, 0x2f, 0x77, 0x03, 0x86, 0xe4, 0x83, 0x6c, 0x99, 0xe3, 0x70,
                0xcf, 0x9b
            ]
        );
    }

    #[test]
    fn xts_ni_declines_partial_blocks() {
        let keys = [1u8; 64];
        let mut data = [0u8; 40];
        assert!(!xts(true, &keys, 0, 512, &mut data));
        assert_eq!(data, [0u8; 40]);
    }
}
