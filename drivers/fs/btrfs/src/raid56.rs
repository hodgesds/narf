// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RAID5/6 parity arithmetic.
//!
//! Btrfs uses ordinary XOR for P and the Linux RAID6 convention for Q: data
//! stripe `i` is multiplied by `2^i` in GF(2^8), whose reduction polynomial is
//! `x^8 + x^4 + x^3 + x^2 + 1` (`0x1d` after the high bit is shifted out).

use alloc::vec;
use alloc::vec::Vec;

use narf_filesystem::FsError;

/// Build P and, when requested, Q for equal-length data stripes.
pub(crate) fn syndromes(data: &[&[u8]], with_q: bool) -> Result<(Vec<u8>, Vec<u8>), FsError> {
    let len = data.first().map_or(0, |stripe| stripe.len());
    if data.is_empty() || data.iter().any(|stripe| stripe.len() != len) {
        return Err(FsError::InvalidData);
    }
    let mut p = vec![0u8; len];
    let mut q = vec![0u8; if with_q { len } else { 0 }];
    // Q = D0 ^ 2*D1 ^ 4*D2 ^ ... by Horner's rule, last stripe first: one
    // doubling per stripe, eight bytes at a time, instead of a full GF
    // multiplication per byte (Linux `lib/raid6/int.uc`).
    for stripe in data.iter().rev() {
        xor_into(&mut p, stripe);
        if with_q {
            mul2_in_place(&mut q);
            xor_into(&mut q, stripe);
        }
    }
    Ok((p, q))
}

/// Recover one or two absent data stripes from available P/Q syndromes.
///
/// `data` is in btrfs's logical data-stripe order. `None` entries are rebuilt
/// in place. A missing parity slice is represented by `None` as well.
pub(crate) fn recover(
    data: &mut [Option<Vec<u8>>],
    p: Option<&[u8]>,
    q: Option<&[u8]>,
    len: usize,
) -> Result<(), FsError> {
    if data.is_empty()
        || data.iter().flatten().any(|stripe| stripe.len() != len)
        || p.is_some_and(|stripe| stripe.len() != len)
        || q.is_some_and(|stripe| stripe.len() != len)
    {
        return Err(FsError::InvalidData);
    }

    let missing: Vec<usize> = data
        .iter()
        .enumerate()
        .filter_map(|(index, stripe)| stripe.is_none().then_some(index))
        .collect();
    match missing.as_slice() {
        [] => Ok(()),
        &[target] => {
            let mut rebuilt = vec![0u8; len];
            if let Some(parity) = p {
                rebuilt.copy_from_slice(parity);
                for stripe in data.iter().flatten() {
                    xor_into(&mut rebuilt, stripe);
                }
            } else if let Some(syndrome) = q {
                rebuilt.copy_from_slice(syndrome);
                let mut coefficient = 1u8;
                for (index, stripe) in data.iter().enumerate() {
                    if let Some(stripe) = stripe {
                        mul_xor_into(&mut rebuilt, stripe, coefficient);
                    }
                    if index != data.len() - 1 {
                        coefficient = gf_mul2(coefficient);
                    }
                }
                let inverse = gf_inv(gf_pow2(target)).ok_or(FsError::InvalidData)?;
                let table = mul_table(inverse);
                for byte in &mut rebuilt {
                    *byte = table[usize::from(*byte)];
                }
            } else {
                return Err(FsError::InvalidData);
            }
            data[target] = Some(rebuilt);
            Ok(())
        }
        &[first, second] => {
            let (p, q) = p.zip(q).ok_or(FsError::InvalidData)?;
            let mut p_missing = p.to_vec();
            let mut q_missing = q.to_vec();
            let mut coefficient = 1u8;
            for stripe in data.iter() {
                if let Some(stripe) = stripe {
                    xor_into(&mut p_missing, stripe);
                    mul_xor_into(&mut q_missing, stripe, coefficient);
                }
                coefficient = gf_mul2(coefficient);
            }

            // P' = Da ^ Db; Q' = ca*Da ^ cb*Db.
            // Db = (Q' ^ ca*P') / (ca ^ cb), then Da = P' ^ Db.
            let ca = gf_pow2(first);
            let cb = gf_pow2(second);
            let inverse = gf_inv(ca ^ cb).ok_or(FsError::InvalidData)?;
            let mut second_data = vec![0u8; len];
            let mut first_data = vec![0u8; len];
            mul_xor_into(&mut q_missing, &p_missing, ca);
            let table = mul_table(inverse);
            for at in 0..len {
                second_data[at] = table[usize::from(q_missing[at])];
                first_data[at] = p_missing[at] ^ second_data[at];
            }
            data[first] = Some(first_data);
            data[second] = Some(second_data);
            Ok(())
        }
        _ => Err(FsError::InvalidData),
    }
}

fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (dst, src) in dst.iter_mut().zip(src.iter().copied()) {
        *dst ^= src;
    }
}

/// Multiply every byte of `buf` by 2 in GF(2^8), eight at a time.
fn mul2_in_place(buf: &mut [u8]) {
    let mut words = buf.chunks_exact_mut(8);
    for word in &mut words {
        let v = u64::from_le_bytes([
            word[0], word[1], word[2], word[3], word[4], word[5], word[6], word[7],
        ]);
        let carry = (v >> 7) & 0x0101_0101_0101_0101;
        // `carry` has one bit per byte, so the product never crosses bytes.
        let doubled = ((v << 1) & 0xfefe_fefe_fefe_fefe) ^ (carry * 0x1d);
        word.copy_from_slice(&doubled.to_le_bytes());
    }
    for byte in words.into_remainder() {
        *byte = gf_mul2(*byte);
    }
}

/// The products of every byte with `coefficient`.
fn mul_table(coefficient: u8) -> [u8; 256] {
    let mut table = [0u8; 256];
    for (value, product) in (0u8..=255).zip(table.iter_mut()) {
        *product = gf_mul(value, coefficient);
    }
    table
}

fn mul_xor_into(dst: &mut [u8], src: &[u8], coefficient: u8) {
    let table = mul_table(coefficient);
    for (dst, src) in dst.iter_mut().zip(src.iter().copied()) {
        *dst ^= table[usize::from(src)];
    }
}

fn gf_pow2(power: usize) -> u8 {
    let mut value = 1u8;
    for _ in 0..power {
        value = gf_mul2(value);
    }
    value
}

fn gf_mul2(value: u8) -> u8 {
    (value << 1) ^ if value & 0x80 != 0 { 0x1d } else { 0 }
}

fn gf_mul(mut left: u8, mut right: u8) -> u8 {
    let mut product = 0u8;
    while right != 0 {
        if right & 1 != 0 {
            product ^= left;
        }
        left = gf_mul2(left);
        right >>= 1;
    }
    product
}

fn gf_inv(value: u8) -> Option<u8> {
    if value == 0 {
        return None;
    }
    // Every non-zero GF(2^8) element satisfies x^255 = 1.
    let mut result = 1u8;
    let mut base = value;
    let mut exponent = 254u8;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The definition: P = xor of Di, Q = xor of 2^i * Di.
    fn reference(data: &[&[u8]]) -> (Vec<u8>, Vec<u8>) {
        let len = data[0].len();
        let (mut p, mut q) = (vec![0u8; len], vec![0u8; len]);
        for (i, stripe) in data.iter().enumerate() {
            for at in 0..len {
                p[at] ^= stripe[at];
                q[at] ^= gf_mul(stripe[at], gf_pow2(i));
            }
        }
        (p, q)
    }

    #[test]
    fn syndromes_and_recovery_match_the_definition() {
        // Lengths on and off the eight-byte word; every byte value occurs.
        for (stripes, len) in [(1usize, 9usize), (2, 256), (5, 1021), (17, 512)] {
            let owned: Vec<Vec<u8>> = (0..stripes)
                .map(|i| {
                    (0..len)
                        .map(|at| (at * (2 * i + 1) + i * 37) as u8)
                        .collect()
                })
                .collect();
            let data: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
            let (p, q) = syndromes(&data, true).unwrap();
            assert_eq!((p.clone(), q.clone()), reference(&data));
            for a in 0..stripes {
                for b in a..stripes {
                    let lose = || {
                        let mut left: Vec<Option<Vec<u8>>> =
                            owned.iter().cloned().map(Some).collect();
                        left[a] = None;
                        left[b] = None;
                        left
                    };
                    let whole: Vec<Option<Vec<u8>>> = owned.iter().cloned().map(Some).collect();
                    let mut left = lose();
                    recover(&mut left, Some(&p), Some(&q), len).unwrap();
                    assert_eq!(left, whole);
                    if a == b {
                        let mut left = lose();
                        recover(&mut left, None, Some(&q), len).unwrap();
                        assert_eq!(left, whole);
                    }
                }
            }
        }
    }
}
