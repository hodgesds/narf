// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/mldsa.c (ExpandA and
// SampleInBall on the verify side; the code here is written from the
// standard).
// Linux kernel credits: see LICENSES.md.

//! Pseudorandom sampling (FIPS 204 §7.3): `SampleInBall`,
//! `RejNTTPoly`, `RejBoundedPoly`, `ExpandA`, `ExpandS`, `ExpandMask`.
//! Every stream is SHAKE128 or SHAKE256 from [`crate::sha3`], read
//! a rate-sized block at a time.

use super::poly::{Poly, N, Q};
use crate::sha3::{Shake128, Shake256};

/// Algorithm 29, `SampleInBall(ρ)`: the challenge `c` with `τ`
/// coefficients ±1 and the rest 0, from the commitment hash `c̃`.
///
/// The number of SHAKE256 bytes read depends on `c̃` (the rejection
/// loop of step 6); `c̃` is public for the signature that is
/// returned. The swaps are done with a constant memory-access
/// pattern, so the positions of the ±1s do not show in the cache.
pub(crate) fn sample_in_ball(c: &mut Poly, ctilde: &[u8], tau: usize) {
    let mut h = Shake256::new();
    h.update(ctilde);
    let mut xof = h.finalize_xof();
    let mut s = [0u8; 8];
    xof.squeeze(&mut s);
    let signs = u64::from_le_bytes(s);
    *c = Poly::ZERO;
    let mut byte = [0u8; 1];
    for i in (N - tau)..N {
        let j = loop {
            xof.squeeze(&mut byte);
            if usize::from(byte[0]) <= i {
                break byte[0] as i32;
            }
        };
        // c_i ← c_j (c_i is still 0: only indices ≤ i − 1 were written).
        let mut cj = 0i32;
        for (t, x) in c.c.iter().enumerate() {
            cj |= *x & super::poly::ct_eq_mask(t as i32, j);
        }
        c.c[i] = cj;
        // c_j ← (−1)^h[i+τ−256].
        let bit = ((signs >> (i + tau - N)) & 1) as i32;
        let sign = 1 - 2 * bit;
        for (t, x) in c.c.iter_mut().enumerate() {
            let m = super::poly::ct_eq_mask(t as i32, j);
            *x = (*x & !m) | (sign & m);
        }
    }
}

/// Algorithm 30, `RejNTTPoly(ρ)` with `ρ = seed ‖ s ‖ r` (the
/// `ExpandA` index bytes): a uniform element of `T_q`. Public data
/// only (the matrix `Â`).
pub(crate) fn rej_ntt_poly(a: &mut Poly, seed: &[u8; 32], s: u8, r: u8) {
    let mut g = Shake128::new();
    g.update(seed);
    g.update(&[s, r]);
    let mut xof = g.finalize_xof();
    let mut buf = [0u8; Shake128::RATE];
    let mut j = 0usize;
    while j < N {
        xof.squeeze(&mut buf);
        for b in buf.chunks_exact(3) {
            // Algorithm 14, CoeffFromThreeBytes.
            let z = (u32::from(b[2] & 0x7f) << 16) | (u32::from(b[1]) << 8) | u32::from(b[0]);
            if z < Q as u32 {
                a.c[j] = z as i32;
                j += 1;
                if j == N {
                    break;
                }
            }
        }
    }
}

/// Algorithm 15, `CoeffFromHalfByte(b)`: `Some(η − (b mod (2η+1)))`
/// in range, else rejected.
#[inline(always)]
fn coeff_from_half_byte(b: u8, eta: i32) -> Option<i32> {
    if eta == 2 && b < 15 {
        Some(2 - i32::from(b % 5))
    } else if eta == 4 && b < 9 {
        Some(4 - i32::from(b))
    } else {
        None
    }
}

/// Algorithm 31, `RejBoundedPoly(ρ)` with `ρ = seed ‖ IntegerToBytes(r, 2)`:
/// coefficients in `[−η, η]`.
pub(crate) fn rej_bounded_poly(a: &mut Poly, seed: &[u8; 64], r: u16, eta: i32) {
    let mut h = Shake256::new();
    h.update(seed);
    h.update(&r.to_le_bytes());
    let mut xof = h.finalize_xof();
    let mut buf = [0u8; Shake256::RATE];
    let mut j = 0usize;
    'outer: while j < N {
        xof.squeeze(&mut buf);
        for &z in buf.iter() {
            if let Some(v) = coeff_from_half_byte(z & 0x0f, eta) {
                a.c[j] = v;
                j += 1;
            }
            if j < N {
                if let Some(v) = coeff_from_half_byte(z >> 4, eta) {
                    a.c[j] = v;
                    j += 1;
                }
            }
            if j == N {
                break 'outer;
            }
        }
    }
    buf.fill(0);
}

/// Algorithm 34, `ExpandMask(ρ'', μ)` for one entry: `y_r` from
/// `ρ'' ‖ IntegerToBytes(κ + r, 2)` with coefficients in
/// `[−γ1 + 1, γ1]`. `bits` is `1 + bitlen(γ1 − 1)` (18 or 20).
pub(crate) fn expand_mask_poly(y: &mut Poly, seed: &[u8; 64], nonce: u16, gamma1: i32, bits: u32) {
    let mut h = Shake256::new();
    h.update(seed);
    h.update(&nonce.to_le_bytes());
    let mut xof = h.finalize_xof();
    let mut buf = [0u8; 32 * 20];
    let len = 32 * bits as usize;
    xof.squeeze(&mut buf[..len]);
    super::encode::unpack(&buf[..len], bits, &mut y.c);
    for x in y.c.iter_mut() {
        *x = gamma1 - *x;
    }
    buf.fill(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_in_ball_weight_and_signs() {
        for tau in [39usize, 49, 60] {
            let mut c = Poly::ZERO;
            sample_in_ball(&mut c, &[tau as u8; 48], tau);
            assert_eq!(c.c.iter().filter(|&&x| x != 0).count(), tau);
            assert!(c.c.iter().all(|&x| (-1..=1).contains(&x)));
        }
    }

    #[test]
    fn rejection_samplers_ranges() {
        let mut a = Poly::ZERO;
        rej_ntt_poly(&mut a, &[7; 32], 1, 2);
        assert!(a.c.iter().all(|&x| (0..Q).contains(&x)));
        for eta in [2, 4] {
            rej_bounded_poly(&mut a, &[9; 64], 3, eta);
            assert!(a.c.iter().all(|&x| (-eta..=eta).contains(&x)));
            assert!(a.c.contains(&eta) && a.c.contains(&-eta));
        }
        for (gamma1, bits) in [(1 << 17, 18), (1 << 19, 20)] {
            expand_mask_poly(&mut a, &[5; 64], 9, gamma1, bits);
            assert!(a.c.iter().all(|&x| (-gamma1 + 1..=gamma1).contains(&x)));
        }
    }
}
