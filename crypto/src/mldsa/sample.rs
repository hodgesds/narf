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
use crate::sha3x4::{shake256x4, Shake128x4, Shake256x4};
use zeroize::Zeroize;

/// Algorithm 29, `SampleInBall(ρ)`: the challenge `c` with `τ`
/// coefficients ±1 and the rest 0, from the commitment hash `c̃`.
///
/// The number of SHAKE256 bytes read depends on `c̃` (the rejection
/// loop of step 6); `c̃` is public for the signature that is
/// returned. The swaps are done with a constant memory-access
/// pattern, so the positions of the ±1s do not show in the cache.
#[inline(never)]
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
        rej_ntt_block(&buf, a, &mut j);
    }
}

/// Algorithm 30's loop body over one squeezed block: append the
/// accepted coefficients to `a[*j..]`, stopping at `N`.
fn rej_ntt_block(buf: &[u8], a: &mut Poly, j: &mut usize) {
    for b in buf.chunks_exact(3) {
        if *j == N {
            break;
        }
        // Algorithm 14, CoeffFromThreeBytes.
        let z = (u32::from(b[2] & 0x7f) << 16) | (u32::from(b[1]) << 8) | u32::from(b[0]);
        if z < Q as u32 {
            a.c[*j] = z as i32;
            *j += 1;
        }
    }
}

/// [`rej_ntt_poly`] for every entry of `out`: `out[e]` from
/// `seed ‖ idx(e)`, four at a time through the lock-step SHAKE128 of
/// [`crate::sha3x4`], the remainder one by one.
#[inline(never)]
pub(crate) fn rej_ntt_polys(out: &mut [Poly], seed: &[u8; 32], idx: impl Fn(usize) -> (u8, u8)) {
    let mut quads = out.chunks_exact_mut(4);
    let mut e = 0;
    for q in &mut quads {
        let mut seeds = [[0u8; 34]; 4];
        for (t, s) in seeds.iter_mut().enumerate() {
            let (s0, s1) = idx(e + t);
            s[..32].copy_from_slice(seed);
            s[32] = s0;
            s[33] = s1;
        }
        let mut xof = Shake128x4::new([&seeds[0][..], &seeds[1][..], &seeds[2][..], &seeds[3][..]]);
        let mut buf = [[0u8; Shake128::RATE]; 4];
        let mut j = [0usize; 4];
        while j.iter().any(|&c| c < N) {
            let [b0, b1, b2, b3] = &mut buf;
            xof.squeeze([&mut b0[..], &mut b1[..], &mut b2[..], &mut b3[..]]);
            for ((b, a), c) in buf.iter().zip(q.iter_mut()).zip(j.iter_mut()) {
                rej_ntt_block(b, a, c);
            }
        }
        e += 4;
    }
    for a in quads.into_remainder() {
        let (s0, s1) = idx(e);
        rej_ntt_poly(a, seed, s0, s1);
        e += 1;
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
    while j < N {
        xof.squeeze(&mut buf);
        rej_bounded_block(&buf, a, &mut j, eta);
    }
    buf.zeroize();
}

/// Algorithm 31's loop body over one squeezed block: append the
/// accepted coefficients to `a[*j..]`, stopping at `N`.
fn rej_bounded_block(buf: &[u8], a: &mut Poly, j: &mut usize, eta: i32) {
    for &z in buf.iter() {
        if *j == N {
            break;
        }
        if let Some(v) = coeff_from_half_byte(z & 0x0f, eta) {
            a.c[*j] = v;
            *j += 1;
        }
        if *j < N {
            if let Some(v) = coeff_from_half_byte(z >> 4, eta) {
                a.c[*j] = v;
                *j += 1;
            }
        }
    }
}

/// [`rej_bounded_poly`] for every entry of `out`: `out[e]` from
/// `seed ‖ IntegerToBytes(r0 + e, 2)`, four at a time through the
/// lock-step SHAKE256 of [`crate::sha3x4`], the remainder one by one.
pub(crate) fn rej_bounded_polys(out: &mut [Poly], seed: &[u8; 64], r0: u16, eta: i32) {
    let mut quads = out.chunks_exact_mut(4);
    let mut r = r0;
    for q in &mut quads {
        let mut seeds = [[0u8; 66]; 4];
        for (t, s) in seeds.iter_mut().enumerate() {
            s[..64].copy_from_slice(seed);
            s[64..].copy_from_slice(&(r + t as u16).to_le_bytes());
        }
        let mut xof = Shake256x4::new([&seeds[0][..], &seeds[1][..], &seeds[2][..], &seeds[3][..]]);
        let mut buf = [[0u8; Shake256::RATE]; 4];
        let mut j = [0usize; 4];
        while j.iter().any(|&c| c < N) {
            let [b0, b1, b2, b3] = &mut buf;
            xof.squeeze([&mut b0[..], &mut b1[..], &mut b2[..], &mut b3[..]]);
            for ((b, a), c) in buf.iter().zip(q.iter_mut()).zip(j.iter_mut()) {
                rej_bounded_block(b, a, c, eta);
            }
        }
        buf.zeroize();
        seeds.zeroize();
        r += 4;
    }
    for a in quads.into_remainder() {
        rej_bounded_poly(a, seed, r, eta);
        r += 1;
    }
}

/// Algorithm 19, `BitUnpack(v, γ1 − 1, γ1)`: the coefficients
/// `γ1 − z` for the 256 `bits`-bit fields `z` of `v`.
///
/// Out of line: the loop is vectorised and unrolled, and with strict
/// alignment (aarch64) each vector load and store goes through a stack
/// slot of its own. Inlined, that would be 2 KiB per copy in the frame
/// of [`expand_mask_polys`], below the SHAKE calls.
#[inline(never)]
fn unpack_mask(y: &mut Poly, v: &[u8], gamma1: i32, bits: u32) {
    super::encode::unpack(v, bits, &mut y.c);
    for x in y.c.iter_mut() {
        *x = gamma1 - *x;
    }
}

/// Algorithm 34, `ExpandMask(ρ'', μ)` for one entry: `y_r` from
/// `ρ'' ‖ IntegerToBytes(κ + r, 2)` with coefficients in
/// `[−γ1 + 1, γ1]`. `bits` is `1 + bitlen(γ1 − 1)` (18 or 20).
#[inline(never)]
pub(crate) fn expand_mask_poly(y: &mut Poly, seed: &[u8; 64], nonce: u16, gamma1: i32, bits: u32) {
    let mut h = Shake256::new();
    h.update(seed);
    h.update(&nonce.to_le_bytes());
    let mut xof = h.finalize_xof();
    let mut buf = [0u8; 32 * 20];
    let len = 32 * bits as usize;
    xof.squeeze(&mut buf[..len]);
    unpack_mask(y, &buf[..len], gamma1, bits);
    buf.zeroize();
}

/// [`expand_mask_poly`] for every entry of `y`: `y[r]` from nonce
/// `κ + r` (wrapping), four at a time through the lock-step SHAKE256 of
/// [`crate::sha3x4`], the remainder one by one.
#[inline(never)]
pub(crate) fn expand_mask_polys(
    y: &mut [Poly],
    seed: &[u8; 64],
    kappa: u16,
    gamma1: i32,
    bits: u32,
) {
    let len = 32 * bits as usize;
    let mut quads = y.chunks_exact_mut(4);
    let mut nonce = kappa;
    for q in &mut quads {
        let mut seeds = [[0u8; 66]; 4];
        for (t, s) in seeds.iter_mut().enumerate() {
            s[..64].copy_from_slice(seed);
            s[64..].copy_from_slice(&nonce.wrapping_add(t as u16).to_le_bytes());
        }
        let mut buf = [[0u8; 32 * 20]; 4];
        {
            let [b0, b1, b2, b3] = &mut buf;
            shake256x4(
                [&seeds[0][..], &seeds[1][..], &seeds[2][..], &seeds[3][..]],
                [
                    &mut b0[..len],
                    &mut b1[..len],
                    &mut b2[..len],
                    &mut b3[..len],
                ],
            );
        }
        for (b, yr) in buf.iter().zip(q.iter_mut()) {
            unpack_mask(yr, &b[..len], gamma1, bits);
        }
        buf.zeroize();
        seeds.zeroize();
        nonce = nonce.wrapping_add(4);
    }
    for yr in quads.into_remainder() {
        expand_mask_poly(yr, seed, nonce, gamma1, bits);
        nonce = nonce.wrapping_add(1);
    }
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
