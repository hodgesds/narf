// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: lib/reed_solomon/reed_solomon.c,
// lib/reed_solomon/decode_rs.c, v6.8.
// Linux kernel credits: see LICENSES.md.

//! Reed-Solomon decoding over GF(256) as `init_rs(8, 0x11d, 0, 1, roots)`
//! sets it up: field polynomial x^8+x^4+x^3+x^2+1, generator roots α^0 ..
//! α^(roots-1), codewords of 255 bytes with the parity last. This is the
//! code `veritysetup --fec-device` writes.

/// Codeword length.
pub(crate) const N: usize = 255;
/// Most parity bytes a decoder handles.
pub(crate) const MAX_ROOTS: usize = 32;

/// α^i for i in 0..510 (twice around, so a sum of two logarithms needs no
/// reduction), and the logarithm of each non-zero element.
struct Tables {
    exp: [u8; 2 * N],
    log: [u8; 256],
}

const fn tables() -> Tables {
    let mut t = Tables {
        exp: [0; 2 * N],
        log: [0; 256],
    };
    let mut x = 1u16;
    let mut i = 0;
    while i < N {
        t.exp[i] = x as u8;
        t.exp[i + N] = x as u8;
        t.log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    t
}

static GF: Tables = tables();

pub(crate) fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    GF.exp[usize::from(GF.log[usize::from(a)]) + usize::from(GF.log[usize::from(b)])]
}

/// α^n.
pub(crate) fn alpha(n: usize) -> u8 {
    GF.exp[n % N]
}

/// `a / b` for a non-zero `b`.
fn div(a: u8, b: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let log = usize::from(GF.log[usize::from(a)]) + N - usize::from(GF.log[usize::from(b)]);
    GF.exp[log % N]
}

/// A polynomial of degree at most [`MAX_ROOTS`], lowest coefficient first.
type Poly = [u8; MAX_ROOTS + 1];

fn eval(poly: &[u8], x: u8) -> u8 {
    poly.iter().rev().fold(0, |acc, c| mul(acc, x) ^ c)
}

/// `poly * x`, dropping what passes the highest degree kept.
fn shift(poly: &Poly) -> Poly {
    let mut out = [0; MAX_ROOTS + 1];
    out[1..].copy_from_slice(&poly[..MAX_ROOTS]);
    out
}

/// Correct `code`, whose last `roots` bytes are parity, in place.
/// `erasures` are positions known to be bad, at most `roots`; every two
/// parity bytes not spent on one find one further error. Returns how many
/// bytes were corrected, or `None` when there are more errors than the
/// parity can locate.
pub(crate) fn decode(code: &mut [u8; N], roots: usize, erasures: &[usize]) -> Option<usize> {
    if roots == 0 || roots > MAX_ROOTS || erasures.len() > roots {
        return None;
    }
    // The received word at each root of the generator; the first byte is the
    // coefficient of the highest power.
    let mut syndromes = [0u8; MAX_ROOTS];
    for (i, s) in syndromes[..roots].iter_mut().enumerate() {
        let root = alpha(i);
        *s = code.iter().fold(0, |acc, c| mul(acc, root) ^ c);
    }
    if syndromes.iter().all(|s| *s == 0) {
        return Some(0);
    }

    // Berlekamp-Massey, starting from the locator of the erasures.
    let mut locator: Poly = [0; MAX_ROOTS + 1];
    locator[0] = 1;
    for &position in erasures {
        let x = alpha(N - 1 - position);
        let shifted = shift(&locator);
        for (l, s) in locator.iter_mut().zip(shifted) {
            *l ^= mul(x, s);
        }
    }
    let known = erasures.len();
    let mut length = known;
    let mut previous = locator;
    for step in known + 1..=roots {
        let discrepancy =
            (0..step).fold(0, |acc, i| acc ^ mul(locator[i], syndromes[step - 1 - i]));
        let shifted = shift(&previous);
        if discrepancy == 0 {
            previous = shifted;
            continue;
        }
        let mut next = locator;
        for (n, s) in next.iter_mut().zip(shifted) {
            *n ^= mul(discrepancy, s);
        }
        if 2 * length < step + known {
            length = step + known - length;
            previous = locator.map(|c| div(c, discrepancy));
        } else {
            previous = shifted;
        }
        locator = next;
    }
    let degree = locator.iter().rposition(|c| *c != 0)?;
    let locator = &locator[..=degree];

    // Error evaluator: syndromes times locator, modulo x^roots.
    let mut evaluator = [0u8; MAX_ROOTS];
    for (i, e) in evaluator[..roots].iter_mut().enumerate() {
        *e = (0..=i.min(degree)).fold(0, |acc, j| acc ^ mul(locator[j], syndromes[i - j]));
    }

    // Every root of the locator is an error position (Chien), with its
    // value from the evaluator (Forney).
    let mut errors = [(0usize, 0u8); MAX_ROOTS];
    let mut found = 0;
    for position in 0..N {
        let x = alpha(N - 1 - position);
        let inverse = div(1, x);
        if eval(locator, inverse) != 0 {
            continue;
        }
        // The formal derivative keeps the odd coefficients.
        let square = mul(inverse, inverse);
        let derivative = locator
            .iter()
            .skip(1)
            .step_by(2)
            .rev()
            .fold(0, |acc, c| mul(acc, square) ^ c);
        if derivative == 0 {
            return None;
        }
        let value = mul(x, div(eval(&evaluator[..roots], inverse), derivative));
        errors[found] = (position, value);
        found += 1;
        // No more roots than the degree.
        if found == degree {
            break;
        }
    }
    if found != degree {
        return None;
    }
    let mut corrected = 0;
    for &(position, value) in &errors[..found] {
        code[position] ^= value;
        corrected += usize::from(value != 0);
    }
    Some(corrected)
}
