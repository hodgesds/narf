// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/mldsa.c (pkDecode, sigDecode
// and HintBitUnpack on the verify side; the code here is written from the
// standard).
// Linux kernel credits: see LICENSES.md.

//! Bit packing and the key / signature encodings (FIPS 204 §7.1,
//! §7.2): `SimpleBitPack`, `BitPack`, their inverses, `HintBitPack`,
//! `HintBitUnpack`, `pkEncode` / `pkDecode`, `skEncode` / `skDecode`,
//! `sigEncode` / `sigDecode` and `w1Encode`.
//!
//! Packing is little-endian in bits (Algorithms 9–13): coefficient `i`
//! of a `b`-bit packing occupies bits `b·i … b·i + b − 1`. The packers
//! are constant time; only `HintBitUnpack` (public input) branches.

use super::params::Params;
use super::poly::{Poly, N};

/// Pack the low `bits` bits of `f(c_i)` for each coefficient into
/// `out` (`32·bits` bytes).
pub(crate) fn pack(out: &mut [u8], p: &Poly, bits: u32, f: impl Fn(i32) -> u32) {
    debug_assert_eq!(out.len(), 32 * bits as usize);
    let mask = (1u64 << bits) - 1;
    let mut acc = 0u64;
    let mut have = 0u32;
    let mut o = 0usize;
    for &c in p.c.iter() {
        acc |= (u64::from(f(c)) & mask) << have;
        have += bits;
        while have >= 8 {
            out[o] = acc as u8;
            o += 1;
            acc >>= 8;
            have -= 8;
        }
    }
}

/// The inverse of [`pack`] without a map: the 256 raw `bits`-bit
/// values of `inp` (`32·bits` bytes).
pub(crate) fn unpack(inp: &[u8], bits: u32, out: &mut [i32; N]) {
    debug_assert_eq!(inp.len(), 32 * bits as usize);
    let mask = (1u64 << bits) - 1;
    let mut acc = 0u64;
    let mut have = 0u32;
    let mut i = 0usize;
    for x in out.iter_mut() {
        while have < bits {
            acc |= u64::from(inp[i]) << have;
            i += 1;
            have += 8;
        }
        *x = (acc & mask) as i32;
        acc >>= bits;
        have -= bits;
    }
}

/// Bits per `t1` coefficient: `bitlen(q − 1) − d`.
pub(crate) const T1_BITS: u32 = 10;
/// Bits per `t0` coefficient: `d`.
pub(crate) const T0_BITS: u32 = 13;

/// Algorithm 22, `pkEncode(ρ, t1)`.
pub(crate) fn pk_encode(out: &mut [u8], rho: &[u8; 32], t1: &[Poly]) {
    out[..32].copy_from_slice(rho);
    for (chunk, p) in out[32..].chunks_exact_mut(32 * T1_BITS as usize).zip(t1) {
        pack(chunk, p, T1_BITS, |c| c as u32);
    }
}

/// Algorithm 23, `pkDecode(pk)`. Every 10-bit value is a valid `t1`
/// coefficient, so only the length is checked (by the caller).
pub(crate) fn pk_decode(pk: &[u8], rho: &mut [u8; 32], t1: &mut [Poly]) {
    rho.copy_from_slice(&pk[..32]);
    for (chunk, p) in pk[32..]
        .chunks_exact(32 * T1_BITS as usize)
        .zip(t1.iter_mut())
    {
        unpack(chunk, T1_BITS, &mut p.c);
    }
}

/// Algorithm 24, `skEncode(ρ, K, tr, s1, s2, t0)`.
pub(crate) fn sk_encode(
    out: &mut [u8],
    par: &Params,
    seeds: (&[u8; 32], &[u8; 32], &[u8; 64]),
    s1: &[Poly],
    s2: &[Poly],
    t0: &[Poly],
) {
    let (rho, key, tr) = seeds;
    out[..32].copy_from_slice(rho);
    out[32..64].copy_from_slice(key);
    out[64..128].copy_from_slice(tr);
    let eb = par.eta_bits() as usize * 32;
    let mut o = 128;
    for p in s1.iter().chain(s2.iter()) {
        let eta = par.eta;
        pack(&mut out[o..o + eb], p, par.eta_bits(), |c| (eta - c) as u32);
        o += eb;
    }
    let tb = T0_BITS as usize * 32;
    for p in t0 {
        pack(&mut out[o..o + tb], p, T0_BITS, |c| {
            ((1 << (T0_BITS - 1)) - c) as u32
        });
        o += tb;
    }
}

/// Algorithm 25, `skDecode(sk)` with the range check the standard
/// leaves to the key's producer: every `s1` / `s2` coefficient must
/// be in `[−η, η]` (a `bitlen(2η)`-bit field can hold more). `t0`
/// fields are full-range by construction. Returns false for an
/// out-of-range key; the check runs over every coefficient.
pub(crate) fn sk_decode(
    sk: &[u8],
    par: &Params,
    seeds: (&mut [u8; 32], &mut [u8; 32], &mut [u8; 64]),
    s1: &mut [Poly],
    s2: &mut [Poly],
    t0: &mut [Poly],
) -> bool {
    let (rho, key, tr) = seeds;
    rho.copy_from_slice(&sk[..32]);
    key.copy_from_slice(&sk[32..64]);
    tr.copy_from_slice(&sk[64..128]);
    let eb = par.eta_bits() as usize * 32;
    let mut o = 128;
    let mut bad = 0i32;
    for p in s1.iter_mut().chain(s2.iter_mut()) {
        unpack(&sk[o..o + eb], par.eta_bits(), &mut p.c);
        for x in p.c.iter_mut() {
            // Raw field r ≤ 2η is in range; the coefficient is η − r.
            bad |= (2 * par.eta - *x) >> 31;
            *x = par.eta - *x;
        }
        o += eb;
    }
    let tb = T0_BITS as usize * 32;
    for p in t0.iter_mut() {
        unpack(&sk[o..o + tb], T0_BITS, &mut p.c);
        for x in p.c.iter_mut() {
            *x = (1 << (T0_BITS - 1)) - *x;
        }
        o += tb;
    }
    bad == 0
}

/// Algorithm 20, `HintBitPack(h)` into the last `ω + k` bytes of a
/// signature. `h` holds 0/1 per coefficient. Public data (part of the
/// returned signature).
pub(crate) fn hint_pack(out: &mut [u8], h: &[Poly], omega: usize) {
    out.fill(0);
    let mut index = 0usize;
    for (i, p) in h.iter().enumerate() {
        for (j, &bit) in p.c.iter().enumerate() {
            if bit != 0 {
                out[index] = j as u8;
                index += 1;
            }
        }
        out[omega + i] = index as u8;
    }
}

/// Algorithm 21, `HintBitUnpack(y)`: false (the standard's ⊥) for a
/// malformed encoding — a cumulative count that decreases or exceeds
/// `ω`, indices not strictly increasing within a polynomial, or
/// non-zero padding.
pub(crate) fn hint_unpack(inp: &[u8], h: &mut [Poly], omega: usize) -> bool {
    let mut index = 0usize;
    for (i, p) in h.iter_mut().enumerate() {
        *p = Poly::ZERO;
        let end = usize::from(inp[omega + i]);
        if end < index || end > omega {
            return false;
        }
        let first = index;
        while index < end {
            if index > first && inp[index - 1] >= inp[index] {
                return false;
            }
            p.c[usize::from(inp[index])] = 1;
            index += 1;
        }
    }
    inp[index..omega].iter().all(|&b| b == 0)
}

/// Algorithm 26, `sigEncode(c̃, z mod± q, h)`. `z` centred.
pub(crate) fn sig_encode(out: &mut [u8], par: &Params, ctilde: &[u8], z: &[Poly], h: &[Poly]) {
    let cl = par.ctilde_len;
    out[..cl].copy_from_slice(ctilde);
    let zb = 32 * par.z_bits() as usize;
    let gamma1 = par.gamma1;
    for (chunk, p) in out[cl..cl + par.l * zb].chunks_exact_mut(zb).zip(z) {
        pack(chunk, p, par.z_bits(), |c| (gamma1 - c) as u32);
    }
    hint_pack(&mut out[cl + par.l * zb..], h, par.omega);
}

/// Algorithm 27, `sigDecode(σ)`: false when the hint encoding is
/// malformed. `z` comes back in `[−γ1 + 1, γ1]`.
pub(crate) fn sig_decode(
    sig: &[u8],
    par: &Params,
    ctilde: &mut [u8],
    z: &mut [Poly],
    h: &mut [Poly],
) -> bool {
    let cl = par.ctilde_len;
    ctilde.copy_from_slice(&sig[..cl]);
    let zb = 32 * par.z_bits() as usize;
    for (chunk, p) in sig[cl..cl + par.l * zb].chunks_exact(zb).zip(z.iter_mut()) {
        unpack(chunk, par.z_bits(), &mut p.c);
        for x in p.c.iter_mut() {
            *x = par.gamma1 - *x;
        }
    }
    hint_unpack(&sig[cl + par.l * zb..], h, par.omega)
}

/// Algorithm 28, `w1Encode(w1)` for one polynomial: `out` gets
/// `32·bitlen((q−1)/(2γ2) − 1)` bytes.
pub(crate) fn w1_encode(out: &mut [u8], w1: &Poly, par: &Params) {
    pack(out, w1, par.w1_bits(), |c| c as u32);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_unpack_round_trip() {
        let mut p = Poly::ZERO;
        for bits in [3u32, 4, 6, 10, 13, 18, 20] {
            for (i, x) in p.c.iter_mut().enumerate() {
                *x = ((i as i32 * 2_654_435) ^ 0x5a5a5a) & ((1 << bits) - 1);
            }
            let mut buf = [0u8; 32 * 20];
            let out = &mut buf[..32 * bits as usize];
            pack(out, &p, bits, |c| c as u32);
            let mut q = Poly::ZERO;
            unpack(out, bits, &mut q.c);
            assert_eq!(p.c, q.c, "bits {bits}");
        }
        // Little-endian bit order (Algorithm 16): 1, 2 in 3 bits.
        let mut p = Poly::ZERO;
        p.c[0] = 1;
        p.c[1] = 2;
        let mut out = [0u8; 96];
        pack(&mut out, &p, 3, |c| c as u32);
        assert_eq!(out[0], 0b010_001);
    }
}
