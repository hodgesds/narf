// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crc/x86/crc-pclmul-template.S,
// lib/crc/arm64/crc-t10dif-core.S, lib/crc/arm64/crc64-neon.c (that one
// folding scheme serves every width and bit order; no code or constants
// taken: the constants here are computed from the generator polynomial).
// Linux kernel credits: see LICENSES.md.

//! Fold constants for carry-less-multiply CRC folding, for any CRC of
//! 8 to 64 bits in either bit order (Gopal et al., "Fast CRC Computation
//! for Generic Polynomials Using PCLMULQDQ Instruction", Intel, 2009).
//!
//! The message is cut into 128-bit lanes. A lane `V` that has `n` bytes
//! after it contributes `V · x^(8n)` to the message polynomial, so the
//! CRC is unchanged when `V` is replaced, `D` bits later, by any
//! `V' ≡ V · x^D (mod G)` of degree below 128. With `V = H · x^64 + L`,
//! `V' = H · (x^(D+64) mod G) ⊕ L · (x^D mod G)`: two 64 × 64-bit
//! carry-less products, each below 128 bits since the constants have
//! degree below the CRC width (at most 64).
//!
//! - MSB-first CRCs load each lane byte-reversed, so the lane read as a
//!   little-endian 128-bit integer has bit `i` = the coefficient of
//!   `x^i`: the high half is `H`, and the products are plain.
//! - LSB-first (reflected) CRCs load the lane as is: bit `i` is the
//!   coefficient of `x^(127-i)`, the low half is `H` bit-reversed, and a
//!   carry-less product of two bit-reversed 64-bit values is the
//!   reversed 127-bit product, i.e. `x · H · K` in lane form. So the
//!   constants are `x^(D+63)` and `x^(D-1)`, bit-reversed.
//!
//! In both orders [`fold_pair`] gives the constant for the low half of
//! a lane first, so one sequence (low × low, high × high, XOR) folds
//! any CRC. The running CRC enters by XOR into the first lane
//! ([`init_lane`]): a raw CRC update from state `s` equals the update
//! from zero with `s` XORed into the first `width / 8` message bytes.
//! The last lane is not Barrett-reduced: written back in message order
//! and run through the table code from state zero, it gives the CRC.

/// A CRC as the folding code sees it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct CrcSpec {
    /// Width in bits: 8 to 64, a multiple of 8.
    pub width: u32,
    /// Generator polynomial without the `x^width` term, normal
    /// (unreflected) form: bit `i` is the coefficient of `x^i`.
    pub poly: u64,
    /// Reflected (LSB-first, "little-endian") CRC.
    pub lsb: bool,
}

/// CRC-T10DIF: `x^16 + 0x8BB7`, MSB first (Linux `crc_t10dif`).
pub(crate) const T10DIF: CrcSpec = CrcSpec {
    width: 16,
    poly: 0x8bb7,
    lsb: false,
};

/// CRC-64/ECMA-182: `x^64 + 0x42F0E1EBA9EA3693`, MSB first (Linux
/// `crc64_be`).
pub(crate) const CRC64_BE: CrcSpec = CrcSpec {
    width: 64,
    poly: 0x42f0_e1eb_a9ea_3693,
    lsb: false,
};

/// CRC-64/NVME: `x^64 + 0xAD93D23594C93659`, LSB first (reflected
/// `0x9A6C9329AC4BC9B5`; Linux `crc64_nvme`).
pub(crate) const CRC64_NVME: CrcSpec = CrcSpec {
    width: 64,
    poly: 0xad93_d235_94c9_3659,
    lsb: true,
};

impl CrcSpec {
    /// The low `width` bits.
    pub(crate) const fn mask(self) -> u64 {
        u64::MAX >> (64 - self.width)
    }
}

/// `x^n mod G`, bit `i` the coefficient of `x^i`.
pub(crate) const fn xpow_mod(n: u32, s: CrcSpec) -> u64 {
    let top = 1u64 << (s.width - 1);
    let mut r = 1u64;
    let mut i = 0;
    while i < n {
        let carry = r & top != 0;
        r = (r << 1) & s.mask();
        if carry {
            r ^= s.poly;
        }
        i += 1;
    }
    r
}

/// The constants folding a lane `d` bits forward: `[for the low half,
/// for the high half]` of the lane as loaded (see the module docs).
pub(crate) const fn fold_pair(d: u32, s: CrcSpec) -> [u64; 2] {
    if s.lsb {
        [
            xpow_mod(d + 63, s).reverse_bits(),
            xpow_mod(d - 1, s).reverse_bits(),
        ]
    } else {
        [xpow_mod(d, s), xpow_mod(d + 64, s)]
    }
}

/// The running CRC `crc` as a lane to XOR into the first lane as
/// loaded (byte-reversed for MSB-first CRCs).
pub(crate) const fn init_lane(crc: u64, s: CrcSpec) -> [u64; 2] {
    let crc = crc & s.mask();
    if s.lsb {
        [crc, 0]
    } else {
        [0, crc << (64 - s.width)]
    }
}

/// The byte-at-a-time table of `s`: entry `b` is the CRC of byte `b`
/// from state zero (LSB-first: in the low bits; MSB-first: the CRC
/// register after feeding `b` into its top byte).
pub(crate) const fn table(s: CrcSpec) -> [u64; 256] {
    let mut t = [0u64; 256];
    let rpoly = s.poly.reverse_bits() >> (64 - s.width);
    let top = 1u64 << (s.width - 1);
    let mut i = 0;
    while i < 256 {
        let mut c = if s.lsb {
            i as u64
        } else {
            (i as u64) << (s.width - 8)
        };
        let mut k = 0;
        while k < 8 {
            c = if s.lsb {
                (c >> 1) ^ if c & 1 != 0 { rpoly } else { 0 }
            } else {
                ((c << 1) & s.mask()) ^ if c & top != 0 { s.poly } else { 0 }
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec::Vec;

    /// Bit-at-a-time reference (Linux `lib/crc/tests/crc_kunit.c`
    /// `crc_ref` shape): no table, no folding.
    fn bitwise(s: CrcSpec, mut crc: u64, data: &[u8]) -> u64 {
        let rpoly = s.poly.reverse_bits() >> (64 - s.width);
        for &b in data {
            for j in 0..8 {
                if s.lsb {
                    crc ^= u64::from(b >> j) & 1;
                    crc = (crc >> 1) ^ if crc & 1 != 0 { rpoly } else { 0 };
                } else {
                    crc ^= (u64::from(b >> (7 - j)) & 1) << (s.width - 1);
                    let carry = crc >> (s.width - 1) & 1 != 0;
                    crc = ((crc << 1) & s.mask()) ^ if carry { s.poly } else { 0 };
                }
            }
        }
        crc
    }

    fn by_table(s: CrcSpec, t: &[u64; 256], mut crc: u64, data: &[u8]) -> u64 {
        for &b in data {
            crc = if s.lsb {
                t[((crc ^ u64::from(b)) & 0xff) as usize] ^ (crc >> 8)
            } else {
                let i = ((crc >> (s.width - 8)) ^ u64::from(b)) & 0xff;
                ((crc << 8) & s.mask()) ^ t[i as usize]
            };
        }
        crc
    }

    fn clmul(a: u64, b: u64) -> u128 {
        let mut r = 0u128;
        for i in 0..64 {
            if b >> i & 1 != 0 {
                r ^= u128::from(a) << i;
            }
        }
        r
    }

    /// One lane as loaded (`[low, high]` halves).
    fn load(s: CrcSpec, b: &[u8]) -> [u64; 2] {
        let mut l: [u8; 16] = b[..16].try_into().unwrap();
        if !s.lsb {
            l.reverse();
        }
        let v = u128::from_le_bytes(l);
        [v as u64, (v >> 64) as u64]
    }

    fn fold(s: CrcSpec, v: [u64; 2], d: u32) -> [u64; 2] {
        let k = fold_pair(d, s);
        let p = clmul(v[0], k[0]) ^ clmul(v[1], k[1]);
        [p as u64, (p >> 64) as u64]
    }

    fn xor(a: [u64; 2], b: [u64; 2]) -> [u64; 2] {
        [a[0] ^ b[0], a[1] ^ b[1]]
    }

    /// The four-lane fold the arm64 code runs (and the x86 `xmm` code),
    /// in software: 64 bytes a step while they last, then 16.
    fn model(s: CrcSpec, crc: u64, data: &[u8]) -> u64 {
        let t = table(s);
        let bulk = data.len() & !15;
        let mut p;
        let mut acc;
        if bulk >= 64 {
            let mut v: [[u64; 2]; 4] = core::array::from_fn(|i| load(s, &data[16 * i..]));
            v[0] = xor(v[0], init_lane(crc, s));
            p = 64;
            while bulk - p >= 64 {
                for (i, l) in v.iter_mut().enumerate() {
                    *l = xor(fold(s, *l, 512), load(s, &data[p + 16 * i..]));
                }
                p += 64;
            }
            for i in 0..3 {
                v[i + 1] = xor(v[i + 1], fold(s, v[i], 128));
            }
            acc = v[3];
        } else {
            acc = xor(load(s, data), init_lane(crc, s));
            p = 16;
        }
        while p < bulk {
            acc = xor(fold(s, acc, 128), load(s, &data[p..]));
            p += 16;
        }
        let v = u128::from(acc[0]) | u128::from(acc[1]) << 64;
        let mut lane = v.to_le_bytes();
        if !s.lsb {
            lane.reverse();
        }
        by_table(s, &t, by_table(s, &t, 0, &lane), &data[bulk..])
    }

    const SPECS: [CrcSpec; 5] = [
        T10DIF,
        CRC64_BE,
        CRC64_NVME,
        // CRC-32 and CRC-32C, normal form.
        CrcSpec {
            width: 32,
            poly: 0x04c1_1db7,
            lsb: true,
        },
        CrcSpec {
            width: 32,
            poly: 0x1edc_6f41,
            lsb: true,
        },
    ];

    #[test]
    fn table_matches_bitwise_and_check_values() {
        for s in SPECS {
            let t = table(s);
            let d: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
            for seed in [0u64, !0, 0x0123_4567_89ab_cdef] {
                let seed = seed & s.mask();
                assert_eq!(by_table(s, &t, seed, &d), bitwise(s, seed, &d), "{s:?}");
            }
        }
        // CRC catalogue check values ("123456789"), Greg Cook's catalogue
        // of parametrised CRC algorithms: CRC-16/T10-DIF, CRC-64/ECMA-182
        // (Linux `crc64_be(0, ..)`), CRC-64/NVME (`!raw(!0, ..)`),
        // CRC-32/ISO-HDLC, CRC-32/ISCSI.
        let c = b"123456789";
        assert_eq!(bitwise(T10DIF, 0, c), 0xd0db);
        assert_eq!(bitwise(CRC64_BE, 0, c), 0x6c40_df5f_0b49_7347);
        assert_eq!(!bitwise(CRC64_NVME, !0, c), 0xae8b_1486_0a79_9888);
        assert_eq!(!bitwise(SPECS[3], 0xffff_ffff, c) as u32, 0xcbf4_3926);
        assert_eq!(!bitwise(SPECS[4], 0xffff_ffff, c) as u32, 0xe306_9283);
    }

    /// The fold scheme and constants agree with the bitwise CRC for
    /// every CRC here, both bit orders, around the 16- and 64-byte steps.
    #[test]
    fn software_fold_matches() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let buf: Vec<u8> = (0..1200)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        for s in SPECS {
            for len in [
                16usize, 17, 31, 32, 47, 63, 64, 65, 79, 80, 127, 128, 129, 200, 1100,
            ] {
                for off in [0usize, 3] {
                    let d = &buf[off..off + len];
                    for seed in [0u64, !0, 0x5a5a_a5a5_1234_5678] {
                        let seed = seed & s.mask();
                        assert_eq!(model(s, seed, d), bitwise(s, seed, d), "{s:?} {len}");
                    }
                }
            }
        }
    }
}
