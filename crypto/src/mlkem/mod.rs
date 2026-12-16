// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no ML-KEM and no KEM
// algorithm type; the registry names here are NARF's).
// Linux kernel credits: see LICENSES.md.

//! ML-KEM (FIPS 203): ML-KEM-512, ML-KEM-768 and ML-KEM-1024.
//!
//! Written from NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation
//! Mechanism Standard* (August 2024):
//! <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf>.
//!
//! - [`keygen_internal`], [`encaps_internal`] and [`decaps_internal`]
//!   are Algorithms 16, 17 and 18: deterministic in their inputs, so
//!   the self-tests and the NIST ACVP vectors pin their outputs.
//!   [`generate`] and [`encapsulate`] draw `d ‖ z` and `m` from the
//!   kernel entropy source (Algorithms 19 and 20).
//! - [`encaps_internal`] runs the §7.2 encapsulation-key check (length
//!   and modulus: `ByteEncode₁₂(ByteDecode₁₂(ek)) = ek`) and refuses a
//!   key that fails it; [`decaps_internal`] runs the §7.3 checks
//!   (ciphertext and key lengths, and `H(ek) = h` inside `dk`).
//! - Decapsulation re-encrypts and compares in constant time, then
//!   selects the real or the implicit-rejection key `J(z ‖ c)` by mask;
//!   nothing branches on the comparison.
//! - Secrets (`s`, `e`, `y`, `e₁`, `e₂`, `m`, `r`, `σ`, the shared
//!   keys) are wiped when they go out of scope. Polynomial vectors live
//!   on the heap: the matrix `Â` is never materialized, each entry is
//!   sampled when it is used.
//!
//! Arithmetic in `R_q` and `T_q` is in [`ntt`]; its three NTT-domain
//! entry points are the seam for a SIMD back end.

pub mod ntt;

use alloc::vec;
use alloc::vec::Vec;

use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use crate::sha3::{Sha3_512, Shake128, Shake256};
use crate::sha3x4::Shake128x4;
use ntt::{Poly, N, Q};

/// Length of the key-generation seed `d ‖ z`.
pub const SEED_LEN: usize = 64;
/// Length of the encapsulation randomness `m`.
pub const MSG_LEN: usize = 32;
/// Length of the shared secret `K`.
pub const SS_LEN: usize = 32;

/// An ML-KEM parameter set (FIPS 203 §8, Table 2).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Params {
    /// Name, e.g. `"ML-KEM-768"`.
    pub name: &'static str,
    /// Module rank.
    pub k: usize,
    /// CBD parameter for `s`, `e`, `y`.
    pub eta1: usize,
    /// CBD parameter for `e₁`, `e₂`.
    pub eta2: usize,
    /// Compression of `u`.
    pub du: u32,
    /// Compression of `v`.
    pub dv: u32,
}

/// ML-KEM-512 (security category 1).
pub const ML_KEM_512: Params = Params {
    name: "ML-KEM-512",
    k: 2,
    eta1: 3,
    eta2: 2,
    du: 10,
    dv: 4,
};
/// ML-KEM-768 (security category 3), NARF's default KEM.
pub const ML_KEM_768: Params = Params {
    name: "ML-KEM-768",
    k: 3,
    eta1: 2,
    eta2: 2,
    du: 10,
    dv: 4,
};
/// ML-KEM-1024 (security category 5).
pub const ML_KEM_1024: Params = Params {
    name: "ML-KEM-1024",
    k: 4,
    eta1: 2,
    eta2: 2,
    du: 11,
    dv: 5,
};

impl Params {
    /// Encapsulation key length, `384k + 32`.
    pub const fn ek_len(&self) -> usize {
        384 * self.k + 32
    }
    /// Decapsulation key length, `768k + 96`.
    pub const fn dk_len(&self) -> usize {
        768 * self.k + 96
    }
    /// Ciphertext length, `32(d_u·k + d_v)`.
    pub const fn ct_len(&self) -> usize {
        32 * (self.du as usize * self.k + self.dv as usize)
    }
}

/// Why an ML-KEM operation refused its input.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The encapsulation key failed the §7.2 check.
    EncapsKey,
    /// The decapsulation key failed the §7.3 check.
    DecapsKey,
    /// The ciphertext has the wrong length (§7.3).
    Ciphertext,
    /// A seed or randomness input has the wrong length.
    Length,
    /// No entropy for the randomized entry points.
    Entropy,
}

// ── Polynomial vectors ─────────────────────────────────────────────

/// `k` polynomials on the heap, wiped on drop.
struct PolyVec(Vec<Poly>);

impl PolyVec {
    fn new(k: usize) -> Self {
        Self(vec![[0u16; N]; k])
    }
}

impl Drop for PolyVec {
    fn drop(&mut self) {
        for p in self.0.iter_mut() {
            p.zeroize();
        }
    }
}

/// One polynomial on the heap, wiped on drop.
struct HeapPoly(alloc::boxed::Box<Poly>);

impl core::ops::Deref for HeapPoly {
    type Target = Poly;
    fn deref(&self) -> &Poly {
        &self.0
    }
}

impl core::ops::DerefMut for HeapPoly {
    fn deref_mut(&mut self) -> &mut Poly {
        &mut self.0
    }
}

impl Drop for HeapPoly {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

fn heap_poly() -> HeapPoly {
    HeapPoly(alloc::boxed::Box::new([0u16; N]))
}

// ── Encodings (§4.2.1) ─────────────────────────────────────────────

/// Algorithm 5, `ByteEncode_d`: 256 `d`-bit integers, little-endian bit
/// order, into `32·d` bytes.
fn byte_encode(d: u32, f: &Poly, out: &mut [u8]) {
    let mut acc: u64 = 0;
    let mut bits = 0u32;
    let mut o = 0;
    for &c in f.iter() {
        acc |= (c as u64) << bits;
        bits += d;
        while bits >= 8 {
            out[o] = acc as u8;
            o += 1;
            acc >>= 8;
            bits -= 8;
        }
    }
}

/// Algorithm 6, `ByteDecode_d` for `d < 12` (the integers are `< 2^d`).
fn byte_decode(d: u32, b: &[u8], f: &mut Poly) {
    let mask = (1u64 << d) - 1;
    let mut acc: u64 = 0;
    let mut bits = 0u32;
    let mut i = 0;
    for c in f.iter_mut() {
        while bits < d {
            acc |= (b[i] as u64) << bits;
            i += 1;
            bits += 8;
        }
        *c = (acc & mask) as u16;
        acc >>= d;
        bits -= d;
    }
}

/// The 12-bit values of `b` (384 bytes) without reduction.
fn decode12_raw(b: &[u8], f: &mut Poly) {
    for (pair, two) in f.chunks_exact_mut(2).zip(b.chunks_exact(3)) {
        let (b0, b1, b2) = (two[0] as u16, two[1] as u16, two[2] as u16);
        pair[0] = b0 | ((b1 & 0x0f) << 8);
        pair[1] = (b1 >> 4) | (b2 << 4);
    }
}

/// Algorithm 6, `ByteDecode₁₂`: reduces mod `q` (by mask; `dk` holds
/// secret coefficients).
fn decode12(b: &[u8], f: &mut Poly) {
    decode12_raw(b, f);
    for c in f.iter_mut() {
        *c = ntt::csub(*c as u32);
    }
}

fn encode12(f: &Poly, out: &mut [u8]) {
    for (pair, three) in f.chunks_exact(2).zip(out.chunks_exact_mut(3)) {
        let (a, b) = (pair[0], pair[1]);
        three[0] = a as u8;
        three[1] = ((a >> 8) | (b << 4)) as u8;
        three[2] = (b >> 4) as u8;
    }
}

// ── Compression (§4.2.1) ───────────────────────────────────────────

/// `⌈2³³/q⌉`: `⌊t/q⌋ = ⌊t·C/2³³⌋` for every `t < q·2¹¹ + q/2` (the
/// widest compression input; checked exhaustively by a host test). A
/// multiply-shift, so no division instruction sees a secret.
const COMPRESS_MUL: u64 = 2_580_335;

/// `Compress_d(x) = ⌈(2^d/q)·x⌋ mod 2^d` for `x ∈ [0, q)`.
#[inline(always)]
fn compress(d: u32, x: u16) -> u16 {
    let t = ((x as u64) << d) + (Q as u64 / 2);
    (((t * COMPRESS_MUL) >> 33) as u16) & ((1u16 << d) - 1)
}

/// `Decompress_d(y) = ⌈(q/2^d)·y⌋` for `y ∈ [0, 2^d)`.
#[inline(always)]
fn decompress(d: u32, y: u16) -> u16 {
    ((Q * y as u32 + (1 << (d - 1))) >> d) as u16
}

// ── Sampling (§4.2.2) ──────────────────────────────────────────────

/// Algorithm 7, `SampleNTT(ρ ‖ j ‖ i)`: rejection-sample a `T_q`
/// element from SHAKE128. `ρ` is public, so branching on it is fine.
fn sample_ntt(rho: &[u8], j: u8, i: u8, a: &mut Poly) {
    let mut x = Shake128::new();
    x.update(rho);
    x.update(&[j, i]);
    let mut xof = x.finalize_xof();
    let mut buf = [0u8; Shake128::RATE];
    let mut n = 0;
    while n < N {
        xof.squeeze(&mut buf);
        sample_ntt_block(&buf, a, &mut n);
    }
}

/// Algorithm 7's loop body over one squeezed block: append the accepted
/// coefficients to `a[*n..]`, stopping at `N`.
fn sample_ntt_block(buf: &[u8], a: &mut Poly, n: &mut usize) {
    for c in buf.chunks_exact(3) {
        if *n == N {
            break;
        }
        let d1 = c[0] as u16 | ((c[1] as u16 & 0x0f) << 8);
        let d2 = (c[1] as u16 >> 4) | ((c[2] as u16) << 4);
        if (d1 as u32) < Q {
            a[*n] = d1;
            *n += 1;
        }
        if (d2 as u32) < Q && *n < N {
            a[*n] = d2;
            *n += 1;
        }
    }
}

/// [`sample_ntt`] for four index pairs at once, through the lock-step
/// SHAKE128 of [`crate::sha3x4`]: `out[e] = SampleNTT(ρ ‖ idx[e])`.
/// The streams are read a block at a time until all four are full.
fn sample_ntt_x4(rho: &[u8], idx: [(u8, u8); 4], out: &mut [Poly]) {
    let mut seeds = [[0u8; 34]; 4];
    for (s, (b0, b1)) in seeds.iter_mut().zip(idx) {
        s[..32].copy_from_slice(rho);
        s[32] = b0;
        s[33] = b1;
    }
    let mut xof = Shake128x4::new([&seeds[0][..], &seeds[1][..], &seeds[2][..], &seeds[3][..]]);
    let mut buf = [[0u8; Shake128::RATE]; 4];
    let mut n = [0usize; 4];
    while n.iter().any(|&c| c < N) {
        let [b0, b1, b2, b3] = &mut buf;
        xof.squeeze([&mut b0[..], &mut b1[..], &mut b2[..], &mut b3[..]]);
        for ((b, a), c) in buf.iter().zip(out.iter_mut()).zip(n.iter_mut()) {
            sample_ntt_block(b, a, c);
        }
    }
}

/// The matrix `Â` (`transpose = false`; entry `i·k + j` is
/// `Â[i][j] = SampleNTT(ρ ‖ j ‖ i)`) or `Âᵀ` (`transpose = true`;
/// entry `i·k + j` is `Â[j][i] = SampleNTT(ρ ‖ i ‖ j)`), four entries at
/// a time. Public data: kept on the heap, not wiped.
fn sample_matrix(rho: &[u8], k: usize, transpose: bool) -> Vec<Poly> {
    let mut m = vec![[0u16; N]; k * k];
    let idx = |e: usize| {
        let (i, j) = ((e / k) as u8, (e % k) as u8);
        if transpose {
            (i, j)
        } else {
            (j, i)
        }
    };
    let mut quads = m.chunks_exact_mut(4);
    let mut e = 0;
    for q in &mut quads {
        sample_ntt_x4(rho, [idx(e), idx(e + 1), idx(e + 2), idx(e + 3)], q);
        e += 4;
    }
    for a in quads.into_remainder() {
        let (b0, b1) = idx(e);
        sample_ntt(rho, b0, b1, a);
        e += 1;
    }
    m
}

/// `PRF_η(s, b) = SHAKE256(s ‖ b, 8·64·η)` followed by Algorithm 8,
/// `SamplePolyCBD_η`, into `f`. Constant-time in the PRF output.
fn sample_cbd(eta: usize, s: &[u8; 32], nonce: u8, f: &mut Poly) {
    let mut buf = Zeroizing::new([0u8; 64 * 3]);
    let out = &mut buf[..64 * eta];
    let mut x = Shake256::new();
    x.update(s);
    x.update(&[nonce]);
    x.finalize_xof().squeeze(out);
    let bit = |k: usize| ((out[k >> 3] >> (k & 7)) & 1) as u32;
    for (i, c) in f.iter_mut().enumerate() {
        let mut x = 0u32;
        let mut y = 0u32;
        for j in 0..eta {
            x += bit(2 * i * eta + j);
            y += bit(2 * i * eta + eta + j);
        }
        *c = ntt::csub(x + Q - y);
    }
}

// ── Hash functions (§4.1) ──────────────────────────────────────────

/// `H(s) = SHA3-256(s)`.
fn hash_h(s: &[u8]) -> [u8; 32] {
    crate::sha3::sha3_256(s)
}

/// `G(a ‖ b) = SHA3-512(a ‖ b)`, split into two 32-byte halves.
fn hash_g(a: &[u8], b: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha3_512::new();
    h.update(a);
    h.update(b);
    Zeroizing::new(h.finalize())
}

/// `J(z ‖ c) = SHAKE256(z ‖ c, 8·32)`.
fn hash_j(z: &[u8], c: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    let mut x = Shake256::new();
    x.update(z);
    x.update(c);
    x.finalize_xof().squeeze(&mut out[..]);
    out
}

// ── K-PKE (§5) ─────────────────────────────────────────────────────

/// Algorithm 13, `K-PKE.KeyGen(d)`: writes `ek_PKE` (`384k + 32`) and
/// `dk_PKE` (`384k`).
fn kpke_keygen(p: &Params, d: &[u8; 32], ek: &mut [u8], dk: &mut [u8]) {
    let k = p.k;
    let g = hash_g(d, &[k as u8]);
    let rho: [u8; 32] = g[..32].try_into().unwrap_or([0; 32]);
    let mut sigma = Zeroizing::new([0u8; 32]);
    sigma.copy_from_slice(&g[32..]);

    let mut s = PolyVec::new(k);
    let mut e = PolyVec::new(k);
    let mut nonce = 0u8;
    for si in s.0.iter_mut() {
        sample_cbd(p.eta1, &sigma, nonce, si);
        nonce += 1;
    }
    for ei in e.0.iter_mut() {
        sample_cbd(p.eta1, &sigma, nonce, ei);
        nonce += 1;
    }
    for (si, ei) in s.0.iter_mut().zip(e.0.iter_mut()) {
        ntt::ntt(si);
        ntt::ntt(ei);
    }

    // t̂ = Â∘ŝ + ê, row by row; Â[i][j] = SampleNTT(ρ ‖ j ‖ i).
    let a = sample_matrix(&rho, k, false);
    for i in 0..k {
        let mut t = heap_poly();
        *t = e.0[i];
        for j in 0..k {
            ntt::basemul_acc(&mut t, &a[i * k + j], &s.0[j]);
        }
        encode12(&t, &mut ek[384 * i..384 * (i + 1)]);
        encode12(&s.0[i], &mut dk[384 * i..384 * (i + 1)]);
    }
    ek[384 * k..].copy_from_slice(&rho);
}

/// Algorithm 14, `K-PKE.Encrypt(ek_PKE, m, r)` into `c`. `ek` is
/// decoded with the reducing `ByteDecode₁₂`, as the algorithm states;
/// the modulus check happens before, in [`encaps_internal`].
fn kpke_encrypt(p: &Params, ek: &[u8], m: &[u8; 32], r: &[u8; 32], c: &mut [u8]) {
    let k = p.k;
    let rho = &ek[384 * k..384 * k + 32];

    let mut y = PolyVec::new(k);
    let mut e1 = PolyVec::new(k);
    let mut nonce = 0u8;
    for yi in y.0.iter_mut() {
        sample_cbd(p.eta1, r, nonce, yi);
        nonce += 1;
    }
    for ei in e1.0.iter_mut() {
        sample_cbd(p.eta2, r, nonce, ei);
        nonce += 1;
    }
    let mut e2 = heap_poly();
    sample_cbd(p.eta2, r, nonce, &mut e2);
    for yi in y.0.iter_mut() {
        ntt::ntt(yi);
    }

    let a = sample_matrix(rho, k, true);
    let du_bytes = 32 * p.du as usize;
    // u = NTT⁻¹(Âᵀ∘ŷ) + e₁; (Âᵀ)[i][j] = Â[j][i] = SampleNTT(ρ ‖ i ‖ j).
    for i in 0..k {
        let mut u = heap_poly();
        for j in 0..k {
            ntt::basemul_acc(&mut u, &a[i * k + j], &y.0[j]);
        }
        ntt::invntt(&mut u);
        ntt::poly_add(&mut u, &e1.0[i]);
        for x in u.iter_mut() {
            *x = compress(p.du, *x);
        }
        byte_encode(p.du, &u, &mut c[du_bytes * i..du_bytes * (i + 1)]);
    }

    // v = NTT⁻¹(t̂ᵀ∘ŷ) + e₂ + μ, μ = Decompress₁(ByteDecode₁(m)).
    let mut v = heap_poly();
    let mut t = heap_poly();
    for i in 0..k {
        decode12(&ek[384 * i..384 * (i + 1)], &mut t);
        ntt::basemul_acc(&mut v, &t, &y.0[i]);
    }
    ntt::invntt(&mut v);
    ntt::poly_add(&mut v, &e2);
    for (idx, x) in v.iter_mut().enumerate() {
        let bit = ((m[idx >> 3] >> (idx & 7)) & 1) as u16;
        *x = ntt::add(*x, decompress(1, bit));
        *x = compress(p.dv, *x);
    }
    byte_encode(p.dv, &v, &mut c[du_bytes * k..]);
}

/// Algorithm 15, `K-PKE.Decrypt(dk_PKE, c)`.
fn kpke_decrypt(p: &Params, dk: &[u8], c: &[u8]) -> Zeroizing<[u8; 32]> {
    let k = p.k;
    let du_bytes = 32 * p.du as usize;
    let mut acc = heap_poly();
    let mut u = heap_poly();
    let mut s = heap_poly();
    for i in 0..k {
        byte_decode(p.du, &c[du_bytes * i..du_bytes * (i + 1)], &mut u);
        for x in u.iter_mut() {
            *x = decompress(p.du, *x);
        }
        ntt::ntt(&mut u);
        decode12(&dk[384 * i..384 * (i + 1)], &mut s);
        ntt::basemul_acc(&mut acc, &s, &u);
    }
    ntt::invntt(&mut acc);
    // w = v′ − NTT⁻¹(ŝᵀ∘NTT(u′)).
    let mut w = heap_poly();
    byte_decode(p.dv, &c[du_bytes * k..], &mut w);
    for x in w.iter_mut() {
        *x = decompress(p.dv, *x);
    }
    ntt::poly_sub(&mut w, &acc);
    let mut m = Zeroizing::new([0u8; 32]);
    for (idx, x) in w.iter().enumerate() {
        m[idx >> 3] |= (compress(1, *x) as u8) << (idx & 7);
    }
    m
}

// ── ML-KEM (§6, §7) ────────────────────────────────────────────────

/// §7.2 encapsulation-key check: length, and every 12-bit coefficient
/// already reduced (`ByteEncode₁₂(ByteDecode₁₂(ek)) = ek`).
pub fn check_encaps_key(p: &Params, ek: &[u8]) -> bool {
    if ek.len() != p.ek_len() {
        return false;
    }
    let mut f = [0u16; N];
    ek[..384 * p.k].chunks_exact(384).all(|chunk| {
        decode12_raw(chunk, &mut f);
        f.iter().all(|&c| (c as u32) < Q)
    })
}

/// §7.3 decapsulation-key check: length, and `H(ek) = h` for the `ek`
/// and `h` stored inside `dk`.
pub fn check_decaps_key(p: &Params, dk: &[u8]) -> bool {
    if dk.len() != p.dk_len() {
        return false;
    }
    let k = p.k;
    let ek = &dk[384 * k..768 * k + 32];
    let h = &dk[768 * k + 32..768 * k + 64];
    bool::from(hash_h(ek)[..].ct_eq(h))
}

/// Algorithm 16, `ML-KEM.KeyGen_internal(d, z)`: `(ek, dk)`.
pub fn keygen_internal(p: &Params, d: &[u8; 32], z: &[u8; 32]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let k = p.k;
    let mut ek = vec![0u8; p.ek_len()];
    let mut dk = Zeroizing::new(vec![0u8; p.dk_len()]);
    kpke_keygen(p, d, &mut ek, &mut dk[..384 * k]);
    dk[384 * k..768 * k + 32].copy_from_slice(&ek);
    dk[768 * k + 32..768 * k + 64].copy_from_slice(&hash_h(&ek));
    dk[768 * k + 64..].copy_from_slice(z);
    (ek, dk)
}

/// Algorithm 17, `ML-KEM.Encaps_internal(ek, m)`: `(c, K)`, after the
/// §7.2 input check.
pub fn encaps_internal(
    p: &Params,
    ek: &[u8],
    m: &[u8; 32],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), Error> {
    if !check_encaps_key(p, ek) {
        return Err(Error::EncapsKey);
    }
    let g = hash_g(m, &hash_h(ek));
    let mut key = Zeroizing::new([0u8; 32]);
    let mut r = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&g[..32]);
    r.copy_from_slice(&g[32..]);
    let mut c = vec![0u8; p.ct_len()];
    kpke_encrypt(p, ek, m, &r, &mut c);
    Ok((c, key))
}

/// Algorithm 18, `ML-KEM.Decaps_internal(dk, c)`, after the §7.3 input
/// checks. A well-formed but wrong `c` yields the implicit-rejection key
/// `J(z ‖ c)`; the choice is made without branching.
pub fn decaps_internal(p: &Params, dk: &[u8], c: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    if c.len() != p.ct_len() {
        return Err(Error::Ciphertext);
    }
    if !check_decaps_key(p, dk) {
        return Err(Error::DecapsKey);
    }
    let k = p.k;
    let dk_pke = &dk[..384 * k];
    let ek_pke = &dk[384 * k..768 * k + 32];
    let h = &dk[768 * k + 32..768 * k + 64];
    let z = &dk[768 * k + 64..];

    let m = kpke_decrypt(p, dk_pke, c);
    let g = hash_g(&m[..], h);
    let mut r = Zeroizing::new([0u8; 32]);
    r.copy_from_slice(&g[32..]);
    let reject = hash_j(z, c);
    let mut c2 = Zeroizing::new(vec![0u8; p.ct_len()]);
    kpke_encrypt(p, ek_pke, &m, &r, &mut c2);

    let same = c.ct_eq(&c2[..]);
    let mut key = Zeroizing::new([0u8; 32]);
    for (out, (good, bad)) in key.iter_mut().zip(g[..32].iter().zip(reject.iter())) {
        *out = u8::conditional_select(bad, good, same);
    }
    Ok(key)
}

/// Algorithm 19, `ML-KEM.KeyGen()`: `(ek, dk)` from fresh entropy.
pub fn generate(p: &Params) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    let mut seed = Zeroizing::new([0u8; 64]);
    crate::try_fill_random_bytes(&mut seed[..]).map_err(|_| Error::Entropy)?;
    let (d, z) = seed.split_at(32);
    let (Ok(d), Ok(z)) = (<&[u8; 32]>::try_from(d), <&[u8; 32]>::try_from(z)) else {
        return Err(Error::Length);
    };
    Ok(keygen_internal(p, d, z))
}

/// Algorithm 20, `ML-KEM.Encaps(ek)`: `(c, K)` with fresh `m`.
pub fn encapsulate(p: &Params, ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), Error> {
    let mut m = Zeroizing::new([0u8; 32]);
    crate::try_fill_random_bytes(&mut m[..]).map_err(|_| Error::Entropy)?;
    encaps_internal(p, ek, &m)
}

/// Algorithm 21, `ML-KEM.Decaps(dk, c)`.
pub fn decapsulate(p: &Params, dk: &[u8], c: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    decaps_internal(p, dk, c)
}

#[cfg(feature = "kernel")]
pub(crate) mod api;

#[cfg(test)]
mod tests;
