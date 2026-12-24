// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/ecc.c.
// Linux kernel credits: see LICENSES.md.

//! The group law on `y² = x³ − 3x + b` in homogeneous projective
//! coordinates `(X : Y : Z)`, identity `(0 : 1 : 0)`, with the complete
//! formulas of Renes, Costello and Batina, "Complete addition formulas
//! for prime order elliptic curves" (Eurocrypt 2016): Algorithm 4
//! (addition, `a = −3`) and Algorithm 6 (doubling, `a = −3`). Both are
//! valid for every input pair, the identity and `P + P` included, so
//! nothing branches on a point. Scalar multiplication is a fixed 4-bit
//! window over all `⌈nbits / 4⌉` nibbles with a masked scan of the
//! (heap-allocated) table.

use alloc::vec::Vec;

use super::{select, Curve};

/// A projective point, coordinates in Montgomery form.
#[derive(Clone, Copy, Debug)]
pub struct Point<const N: usize> {
    /// `X`.
    pub x: [u64; N],
    /// `Y`.
    pub y: [u64; N],
    /// `Z`; zero only for the identity.
    pub z: [u64; N],
}

impl<const N: usize> zeroize::Zeroize for Point<N> {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

impl<const N: usize> Curve<N> {
    /// The identity `(0 : 1 : 0)`.
    pub fn identity(&self) -> Point<N> {
        Point {
            x: [0; N],
            y: self.p.one(),
            z: [0; N],
        }
    }

    /// The generator.
    pub fn generator(&self) -> Point<N> {
        Point {
            x: self.gx,
            y: self.gy,
            z: self.p.one(),
        }
    }

    /// `P + Q` (RCB16 Algorithm 4).
    pub fn add(&self, p: &Point<N>, q: &Point<N>) -> Point<N> {
        let f = &self.p;
        let (x1, y1, z1) = (&p.x, &p.y, &p.z);
        let (x2, y2, z2) = (&q.x, &q.y, &q.z);
        let mut t0 = f.mul(x1, x2);
        let mut t1 = f.mul(y1, y2);
        let mut t2 = f.mul(z1, z2);
        let mut t3 = f.add(x1, y1);
        let mut t4 = f.add(x2, y2);
        t3 = f.mul(&t3, &t4);
        t4 = f.add(&t0, &t1);
        t3 = f.sub(&t3, &t4);
        t4 = f.add(y1, z1);
        let mut x3 = f.add(y2, z2);
        t4 = f.mul(&t4, &x3);
        x3 = f.add(&t1, &t2);
        t4 = f.sub(&t4, &x3);
        x3 = f.add(x1, z1);
        let mut y3 = f.add(x2, z2);
        x3 = f.mul(&x3, &y3);
        y3 = f.add(&t0, &t2);
        y3 = f.sub(&x3, &y3);
        let mut z3 = f.mul(&self.b, &t2);
        x3 = f.sub(&y3, &z3);
        z3 = f.add(&x3, &x3);
        x3 = f.add(&x3, &z3);
        z3 = f.sub(&t1, &x3);
        x3 = f.add(&t1, &x3);
        y3 = f.mul(&self.b, &y3);
        t1 = f.add(&t2, &t2);
        t2 = f.add(&t1, &t2);
        y3 = f.sub(&y3, &t2);
        y3 = f.sub(&y3, &t0);
        t1 = f.add(&y3, &y3);
        y3 = f.add(&t1, &y3);
        t1 = f.add(&t0, &t0);
        t0 = f.add(&t1, &t0);
        t0 = f.sub(&t0, &t2);
        t1 = f.mul(&t4, &y3);
        t2 = f.mul(&t0, &y3);
        y3 = f.mul(&x3, &z3);
        y3 = f.add(&y3, &t2);
        x3 = f.mul(&t3, &x3);
        x3 = f.sub(&x3, &t1);
        z3 = f.mul(&t4, &z3);
        t1 = f.mul(&t3, &t0);
        z3 = f.add(&z3, &t1);
        Point {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `2P` (RCB16 Algorithm 6).
    pub fn double(&self, p: &Point<N>) -> Point<N> {
        let f = &self.p;
        let (x, y, z) = (&p.x, &p.y, &p.z);
        let mut t0 = f.square(x);
        let t1 = f.square(y);
        let mut t2 = f.square(z);
        let mut t3 = f.mul(x, y);
        t3 = f.add(&t3, &t3);
        let mut z3 = f.mul(x, z);
        z3 = f.add(&z3, &z3);
        let mut y3 = f.mul(&self.b, &t2);
        y3 = f.sub(&y3, &z3);
        let mut x3 = f.add(&y3, &y3);
        y3 = f.add(&x3, &y3);
        x3 = f.sub(&t1, &y3);
        y3 = f.add(&t1, &y3);
        y3 = f.mul(&x3, &y3);
        x3 = f.mul(&x3, &t3);
        t3 = f.add(&t2, &t2);
        t2 = f.add(&t2, &t3);
        z3 = f.mul(&self.b, &z3);
        z3 = f.sub(&z3, &t2);
        z3 = f.sub(&z3, &t0);
        t3 = f.add(&z3, &z3);
        z3 = f.add(&z3, &t3);
        t3 = f.add(&t0, &t0);
        t0 = f.add(&t3, &t0);
        t0 = f.sub(&t0, &t2);
        t0 = f.mul(&t0, &z3);
        y3 = f.add(&y3, &t0);
        t0 = f.mul(y, z);
        t0 = f.add(&t0, &t0);
        z3 = f.mul(&t0, &z3);
        x3 = f.sub(&x3, &z3);
        z3 = f.mul(&t0, &t1);
        z3 = f.add(&z3, &z3);
        z3 = f.add(&z3, &z3);
        Point {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `k·P` for a plain (non-Montgomery) scalar `k < 2^(4·⌈nbits/4⌉)`,
    /// constant time in `k` and `P`.
    pub fn mul(&self, k: &[u64; N], p: &Point<N>) -> Point<N> {
        let mut table: Vec<Point<N>> = Vec::with_capacity(16);
        table.push(self.identity());
        table.push(*p);
        for i in 2..16 {
            let next = if i % 2 == 0 {
                self.double(&table[i / 2])
            } else {
                self.add(&table[i - 1], p)
            };
            table.push(next);
        }
        let mut acc = self.identity();
        for i in (0..self.nbits.div_ceil(4)).rev() {
            for _ in 0..4 {
                acc = self.double(&acc);
            }
            let w = (k[i / 16] >> (4 * (i % 16))) & 0xf;
            let mut sel = self.identity();
            for (j, t) in table.iter().enumerate() {
                let hit = super::mask_is_zero(w ^ j as u64);
                sel.x = select(&t.x, &sel.x, hit);
                sel.y = select(&t.y, &sel.y, hit);
                sel.z = select(&t.z, &sel.z, hit);
            }
            acc = self.add(&acc, &sel);
        }
        for t in table.iter_mut() {
            zeroize::Zeroize::zeroize(t);
        }
        acc
    }

    /// The affine coordinates (Montgomery form), or `None` for the
    /// identity.
    pub fn to_affine(&self, p: &Point<N>) -> Option<([u64; N], [u64; N])> {
        if self.p.is_zero(&p.z) != 0 {
            return None;
        }
        let zi = self.p.invert(&p.z);
        Some((self.p.mul(&p.x, &zi), self.p.mul(&p.y, &zi)))
    }

    /// Whether affine `(x, y)` (Montgomery form) is on the curve.
    pub fn on_curve(&self, x: &[u64; N], y: &[u64; N]) -> bool {
        let f = &self.p;
        let y2 = f.square(y);
        let x3 = f.mul(&f.square(x), x);
        let three_x = f.add(&f.add(x, x), x);
        let rhs = f.add(&f.sub(&x3, &three_x), &self.b);
        f.eq(&y2, &rhs) != 0
    }

    /// Decode `X ‖ Y` (each `len` bytes, big-endian, below `p`) and check
    /// it lies on the curve.
    pub fn decode_xy(&self, xy: &[u8]) -> Option<Point<N>> {
        if xy.len() != 2 * self.len {
            return None;
        }
        let x = super::limbs_from_be::<N>(&xy[..self.len])?;
        let y = super::limbs_from_be::<N>(&xy[self.len..])?;
        if self.p.is_reduced(&x) == 0 || self.p.is_reduced(&y) == 0 {
            return None;
        }
        let (xm, ym) = (self.p.to_mont(&x), self.p.to_mont(&y));
        self.on_curve(&xm, &ym).then(|| Point {
            x: xm,
            y: ym,
            z: self.p.one(),
        })
    }

    /// `X ‖ Y` of `P`, or `None` for the identity.
    pub fn encode_xy(&self, p: &Point<N>) -> Option<Vec<u8>> {
        let (x, y) = self.to_affine(p)?;
        let mut out = alloc::vec![0u8; 2 * self.len];
        super::limbs_to_be(&self.p.from_mont(&x), &mut out[..self.len]);
        super::limbs_to_be(&self.p.from_mont(&y), &mut out[self.len..]);
        Some(out)
    }
}
