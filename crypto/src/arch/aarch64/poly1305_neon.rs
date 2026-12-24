// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/arm64/poly1305.h,
// lib/crypto/arm64/poly1305-armv8.pl (the dispatch; this file is written
// from RFC 8439 and the papers below).
// Linux kernel credits: see LICENSES.md.

//! Poly1305 (RFC 8439 §2.5) block processing on NEON, two blocks per
//! step.
//!
//! The accumulator `h` and key `r` are five 26-bit limbs (as
//! `crate::poly1305`), so limb products fit `UMULL`'s 32×32 → 64 bits
//! and five of them sum without overflow. Two accumulators run in the
//! two lanes over the even and odd blocks, each multiplied by `r²`; the
//! last pair multiplies lane 0 by `r²` and lane 1 by `r`, and the lanes
//! are summed — Horner's rule split two ways (the vectorisation of
//! Bernstein's "The Poly1305-AES message-authentication code", §2, as in
//! Goll and Gueron, "Vectorization of Poly1305 message authentication
//! code", ITNG 2015). Reduction uses `2¹³⁰ ≡ 5`: limb products that wrap
//! take `5·r_i`, and the carry out of the top limb is added back times
//! five.
//!
//! Only additions, multiplications, shifts and masks — no
//! data-dependent branch. The sequence was checked against big-integer
//! Poly1305 with an interpreter of the emitted instructions; the
//! `crypto/arm64` kernel tests compare it with `crate::poly1305`.

use zeroize::Zeroize;

const M26: u64 = 0x3ff_ffff;

/// `a·b mod 2¹³⁰ − 5` on 26-bit limbs, the result carried back to
/// (almost) 26-bit limbs.
fn mul(a: &[u32; 5], b: &[u32; 5]) -> [u32; 5] {
    let s = [0, 5 * b[1], 5 * b[2], 5 * b[3], 5 * b[4]];
    let mut d = [0u64; 5];
    for (k, dk) in d.iter_mut().enumerate() {
        for (j, &aj) in a.iter().enumerate() {
            let c = if j <= k { b[k - j] } else { s[5 + k - j] };
            *dk += u64::from(aj) * u64::from(c);
        }
    }
    carry(d)
}

fn carry(mut d: [u64; 5]) -> [u32; 5] {
    let mut c = 0;
    for x in d.iter_mut() {
        *x += c;
        c = *x >> 26;
        *x &= M26;
    }
    d[0] += c * 5;
    d[1] += d[0] >> 26;
    d[0] &= M26;
    [
        d[0] as u32,
        d[1] as u32,
        d[2] as u32,
        d[3] as u32,
        d[4] as u32,
    ]
}

/// Absorb the longest prefix of `data` made of whole pairs of 16-byte
/// blocks (each with the `2¹²⁸` pad bit), at least two pairs, into `h`
/// with key `r` (both 26-bit limbs, `r` clamped). Returns the bytes
/// absorbed: 0 when `data` is under 64 bytes.
pub(crate) fn blocks(h: &mut [u32; 5], r: &[u32; 5], data: &[u8]) -> usize {
    let pairs = data.len() / 32;
    if pairs < 2 {
        return 0;
    }
    let mut r2 = mul(r, r);
    // `r²` and `5·r²` limbs for the by-element multiplies (v0–v2) …
    let mut consts = [
        r2[0],
        r2[1],
        r2[2],
        r2[3],
        r2[4],
        5 * r2[1],
        5 * r2[2],
        5 * r2[3],
        5 * r2[4],
        0,
        0,
        0,
    ];
    // … and `(r², r)` lane pairs for the last step.
    let mut mixed = [0u32; 18];
    for i in 0..5 {
        mixed[2 * i] = r2[i];
        mixed[2 * i + 1] = r[i];
    }
    for i in 1..5 {
        mixed[8 + 2 * i] = 5 * r2[i];
        mixed[8 + 2 * i + 1] = 5 * r[i];
    }
    let mut hl = [0u32; 10];
    for i in 0..5 {
        hl[2 * i] = h[i];
    }
    let mut out = [0u64; 10];
    // SAFETY: plain NEON; `data` holds `2·pairs` blocks, only read;
    // `consts` 48 bytes, `mixed` 72, `hl` 40, `out` 80.
    unsafe {
        neon_asm!(
            "ld1 {{v0.4s, v1.4s, v2.4s}}, [{k}]",
            "movi v29.2d, #0xffffffffffffffff",
            "ushr v29.2d, v29.2d, #38",
            "movi v19.2d, #0xffffffffffffffff",
            "ushr v19.2d, v19.2d, #63",
            "shl v19.2d, v19.2d, #24",
            "ld1 {{v3.2s, v4.2s, v5.2s, v6.2s}}, [{h}]",
            "add {t}, {h}, #32",
            "ld1 {{v7.2s}}, [{t}]",
            "cbz {n}, 3f",
            "2:",
            "ld2 {{v30.2d, v31.2d}}, [{p}], #32",
            "and v25.16b, v30.16b, v29.16b",
            "ushr v26.2d, v30.2d, #26",
            "and v26.16b, v26.16b, v29.16b",
            "ushr v27.2d, v30.2d, #52",
            "shl v28.2d, v31.2d, #12",
            "orr v27.16b, v27.16b, v28.16b",
            "and v27.16b, v27.16b, v29.16b",
            "ushr v28.2d, v31.2d, #14",
            "and v28.16b, v28.16b, v29.16b",
            "ushr v31.2d, v31.2d, #40",
            "orr v31.16b, v31.16b, v19.16b",
            "xtn v25.2s, v25.2d",
            "add v3.2s, v3.2s, v25.2s",
            "xtn v26.2s, v26.2d",
            "add v4.2s, v4.2s, v26.2s",
            "xtn v27.2s, v27.2d",
            "add v5.2s, v5.2s, v27.2s",
            "xtn v28.2s, v28.2d",
            "add v6.2s, v6.2s, v28.2s",
            "xtn v31.2s, v31.2d",
            "add v7.2s, v7.2s, v31.2s",
            "umull v20.2d, v3.2s, v0.s[0]",
            "umlal v20.2d, v4.2s, v2.s[0]",
            "umlal v20.2d, v5.2s, v1.s[3]",
            "umlal v20.2d, v6.2s, v1.s[2]",
            "umlal v20.2d, v7.2s, v1.s[1]",
            "umull v21.2d, v3.2s, v0.s[1]",
            "umlal v21.2d, v4.2s, v0.s[0]",
            "umlal v21.2d, v5.2s, v2.s[0]",
            "umlal v21.2d, v6.2s, v1.s[3]",
            "umlal v21.2d, v7.2s, v1.s[2]",
            "umull v22.2d, v3.2s, v0.s[2]",
            "umlal v22.2d, v4.2s, v0.s[1]",
            "umlal v22.2d, v5.2s, v0.s[0]",
            "umlal v22.2d, v6.2s, v2.s[0]",
            "umlal v22.2d, v7.2s, v1.s[3]",
            "umull v23.2d, v3.2s, v0.s[3]",
            "umlal v23.2d, v4.2s, v0.s[2]",
            "umlal v23.2d, v5.2s, v0.s[1]",
            "umlal v23.2d, v6.2s, v0.s[0]",
            "umlal v23.2d, v7.2s, v2.s[0]",
            "umull v24.2d, v3.2s, v1.s[0]",
            "umlal v24.2d, v4.2s, v0.s[3]",
            "umlal v24.2d, v5.2s, v0.s[2]",
            "umlal v24.2d, v6.2s, v0.s[1]",
            "umlal v24.2d, v7.2s, v0.s[0]",
            "ushr v25.2d, v20.2d, #26",
            "and v20.16b, v20.16b, v29.16b",
            "add v21.2d, v21.2d, v25.2d",
            "ushr v25.2d, v21.2d, #26",
            "and v21.16b, v21.16b, v29.16b",
            "add v22.2d, v22.2d, v25.2d",
            "ushr v25.2d, v22.2d, #26",
            "and v22.16b, v22.16b, v29.16b",
            "add v23.2d, v23.2d, v25.2d",
            "ushr v25.2d, v23.2d, #26",
            "and v23.16b, v23.16b, v29.16b",
            "add v24.2d, v24.2d, v25.2d",
            "ushr v25.2d, v24.2d, #26",
            "and v24.16b, v24.16b, v29.16b",
            "shl v26.2d, v25.2d, #2",
            "add v25.2d, v25.2d, v26.2d",
            "add v20.2d, v20.2d, v25.2d",
            "ushr v25.2d, v20.2d, #26",
            "and v20.16b, v20.16b, v29.16b",
            "add v21.2d, v21.2d, v25.2d",
            "xtn v3.2s, v20.2d",
            "xtn v4.2s, v21.2d",
            "xtn v5.2s, v22.2d",
            "xtn v6.2s, v23.2d",
            "xtn v7.2s, v24.2d",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            "3:",
            "ld2 {{v30.2d, v31.2d}}, [{p}], #32",
            "and v25.16b, v30.16b, v29.16b",
            "ushr v26.2d, v30.2d, #26",
            "and v26.16b, v26.16b, v29.16b",
            "ushr v27.2d, v30.2d, #52",
            "shl v28.2d, v31.2d, #12",
            "orr v27.16b, v27.16b, v28.16b",
            "and v27.16b, v27.16b, v29.16b",
            "ushr v28.2d, v31.2d, #14",
            "and v28.16b, v28.16b, v29.16b",
            "ushr v31.2d, v31.2d, #40",
            "orr v31.16b, v31.16b, v19.16b",
            "xtn v25.2s, v25.2d",
            "add v3.2s, v3.2s, v25.2s",
            "xtn v26.2s, v26.2d",
            "add v4.2s, v4.2s, v26.2s",
            "xtn v27.2s, v27.2d",
            "add v5.2s, v5.2s, v27.2s",
            "xtn v28.2s, v28.2d",
            "add v6.2s, v6.2s, v28.2s",
            "xtn v31.2s, v31.2d",
            "add v7.2s, v7.2s, v31.2s",
            "ld1 {{v8.2s, v9.2s, v10.2s, v11.2s}}, [{m}], #32",
            "ld1 {{v12.2s, v13.2s, v14.2s, v15.2s}}, [{m}], #32",
            "ld1 {{v16.2s}}, [{m}]",
            "umull v20.2d, v3.2s, v8.2s",
            "umlal v20.2d, v4.2s, v16.2s",
            "umlal v20.2d, v5.2s, v15.2s",
            "umlal v20.2d, v6.2s, v14.2s",
            "umlal v20.2d, v7.2s, v13.2s",
            "umull v21.2d, v3.2s, v9.2s",
            "umlal v21.2d, v4.2s, v8.2s",
            "umlal v21.2d, v5.2s, v16.2s",
            "umlal v21.2d, v6.2s, v15.2s",
            "umlal v21.2d, v7.2s, v14.2s",
            "umull v22.2d, v3.2s, v10.2s",
            "umlal v22.2d, v4.2s, v9.2s",
            "umlal v22.2d, v5.2s, v8.2s",
            "umlal v22.2d, v6.2s, v16.2s",
            "umlal v22.2d, v7.2s, v15.2s",
            "umull v23.2d, v3.2s, v11.2s",
            "umlal v23.2d, v4.2s, v10.2s",
            "umlal v23.2d, v5.2s, v9.2s",
            "umlal v23.2d, v6.2s, v8.2s",
            "umlal v23.2d, v7.2s, v16.2s",
            "umull v24.2d, v3.2s, v12.2s",
            "umlal v24.2d, v4.2s, v11.2s",
            "umlal v24.2d, v5.2s, v10.2s",
            "umlal v24.2d, v6.2s, v9.2s",
            "umlal v24.2d, v7.2s, v8.2s",
            "ushr v25.2d, v20.2d, #26",
            "and v20.16b, v20.16b, v29.16b",
            "add v21.2d, v21.2d, v25.2d",
            "ushr v25.2d, v21.2d, #26",
            "and v21.16b, v21.16b, v29.16b",
            "add v22.2d, v22.2d, v25.2d",
            "ushr v25.2d, v22.2d, #26",
            "and v22.16b, v22.16b, v29.16b",
            "add v23.2d, v23.2d, v25.2d",
            "ushr v25.2d, v23.2d, #26",
            "and v23.16b, v23.16b, v29.16b",
            "add v24.2d, v24.2d, v25.2d",
            "ushr v25.2d, v24.2d, #26",
            "and v24.16b, v24.16b, v29.16b",
            "shl v26.2d, v25.2d, #2",
            "add v25.2d, v25.2d, v26.2d",
            "add v20.2d, v20.2d, v25.2d",
            "ushr v25.2d, v20.2d, #26",
            "and v20.16b, v20.16b, v29.16b",
            "add v21.2d, v21.2d, v25.2d",
            "st1 {{v20.2d, v21.2d, v22.2d, v23.2d}}, [{o}], #64",
            "st1 {{v24.2d}}, [{o}]",
            k = in(reg) consts.as_ptr(),
            h = in(reg) hl.as_ptr(),
            m = inout(reg) mixed.as_ptr() => _,
            o = inout(reg) out.as_mut_ptr() => _,
            p = inout(reg) data.as_ptr() => _,
            n = inout(reg) (pairs - 1) as u64 => _,
            t = out(reg) _,
        );
    }
    let mut sum = [0u64; 5];
    for (i, s) in sum.iter_mut().enumerate() {
        *s = out[2 * i] + out[2 * i + 1];
    }
    *h = carry(sum);
    r2.zeroize();
    consts.zeroize();
    mixed.zeroize();
    hl.zeroize();
    out.zeroize();
    sum.zeroize();
    pairs * 32
}
