// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no SLH-DSA).
// Linux kernel credits: see LICENSES.md.

//! SLH-DSA addresses (FIPS 205 §4.2) and the tweakable hash functions
//! `PRF`, `F`, `H`, `T_ℓ`, `H_msg` and `PRF_msg` (§11.1 SHAKE, §11.2
//! SHA-2).
//!
//! The SHA-2 instances hash `PK.seed ‖ toByte(0, 64 − n)` (or
//! `128 − n` for SHA-512) as their first block; that block is
//! compressed once per key and each call continues from a copy of the
//! state.

use super::params::{Params, MAX_N};
use crate::sha256::Sha256;
use crate::sha3::Shake256;
use crate::sha512::Sha512;

/// Address types (FIPS 205 §4.2).
pub const WOTS_HASH: u32 = 0;
pub const WOTS_PK: u32 = 1;
pub const TREE: u32 = 2;
pub const FORS_TREE: u32 = 3;
pub const FORS_ROOTS: u32 = 4;
pub const WOTS_PRF: u32 = 5;
pub const FORS_PRF: u32 = 6;

/// A 32-byte hash address `ADRS` (FIPS 205 §4.2, Figure 2): layer
/// (4 bytes), tree (12), type (4), then three 4-byte words.
#[derive(Copy, Clone, Debug, Default)]
pub struct Adrs([u8; 32]);

impl Adrs {
    fn put(&mut self, at: usize, v: u32) {
        self.0[at..at + 4].copy_from_slice(&v.to_be_bytes());
    }

    fn get(&self, at: usize) -> u32 {
        u32::from_be_bytes([self.0[at], self.0[at + 1], self.0[at + 2], self.0[at + 3]])
    }

    pub fn set_layer(&mut self, l: u32) {
        self.put(0, l);
    }

    /// The tree address; indices fit 64 bits for every set, so the
    /// high four bytes stay zero.
    pub fn set_tree(&mut self, t: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&t.to_be_bytes());
    }

    /// `setTypeAndClear`.
    pub fn set_type(&mut self, ty: u32) {
        self.put(16, ty);
        self.0[20..].fill(0);
    }

    pub fn set_keypair(&mut self, i: u32) {
        self.put(20, i);
    }

    pub fn keypair(&self) -> u32 {
        self.get(20)
    }

    pub fn set_chain(&mut self, i: u32) {
        self.put(24, i);
    }

    pub fn set_tree_height(&mut self, z: u32) {
        self.put(24, z);
    }

    pub fn set_hash(&mut self, i: u32) {
        self.put(28, i);
    }

    pub fn set_tree_index(&mut self, i: u32) {
        self.put(28, i);
    }

    pub fn tree_index(&self) -> u32 {
        self.get(28)
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `ADRSᶜ` (FIPS 205 §11.2): `ADRS[3] ‖ ADRS[8:16] ‖ ADRS[19] ‖
    /// ADRS[20:32]`, 22 bytes.
    pub fn compressed(&self) -> [u8; 22] {
        let mut c = [0u8; 22];
        c[0] = self.0[3];
        c[1..9].copy_from_slice(&self.0[8..16]);
        c[9] = self.0[19];
        c[10..].copy_from_slice(&self.0[20..]);
        c
    }
}

/// One `n`-byte hash value.
pub type Node = [u8; MAX_N];

/// The tweakable hash functions of one parameter set and one `PK.seed`.
pub trait Hasher {
    /// Bind to `pk_seed`.
    fn new(p: &Params, pk_seed: &[u8]) -> Self;
    /// `PRF(PK.seed, SK.seed, ADRS)`.
    fn prf(&self, adrs: &Adrs, sk_seed: &[u8]) -> Node;
    /// `F(PK.seed, ADRS, M₁)`, `M₁` of `n` bytes.
    fn f(&self, adrs: &Adrs, m: &[u8]) -> Node;
    /// `H(PK.seed, ADRS, M₂)`, `M₂ = left ‖ right`.
    fn h(&self, adrs: &Adrs, left: &[u8], right: &[u8]) -> Node;
    /// `T_ℓ(PK.seed, ADRS, M_ℓ)`, `M_ℓ` of `ℓ·n` bytes.
    fn t(&self, adrs: &Adrs, m: &[u8]) -> Node;
    /// `H_msg(R, PK.seed, PK.root, M)`: `out.len() = m` bytes.
    fn h_msg(&self, r: &[u8], pk_root: &[u8], msg: &[&[u8]], out: &mut [u8]);
    /// `PRF_msg(SK.prf, opt_rand, M)`.
    fn prf_msg(&self, sk_prf: &[u8], opt_rand: &[u8], msg: &[&[u8]]) -> Node;
}

// ── SHAKE (§11.1) ──────────────────────────────────────────────────

/// The SHAKE256 instances.
pub struct ShakeHash {
    n: usize,
    seed: Node,
}

impl ShakeHash {
    fn run(&self, parts: &[&[u8]]) -> Node {
        let mut x = Shake256::new();
        for p in parts {
            x.update(p);
        }
        let mut out = [0u8; MAX_N];
        x.finalize_xof().squeeze(&mut out[..self.n]);
        out
    }
}

impl Hasher for ShakeHash {
    fn new(p: &Params, pk_seed: &[u8]) -> Self {
        let mut seed = [0u8; MAX_N];
        seed[..p.n].copy_from_slice(pk_seed);
        Self { n: p.n, seed }
    }

    fn prf(&self, adrs: &Adrs, sk_seed: &[u8]) -> Node {
        self.run(&[&self.seed[..self.n], adrs.bytes(), sk_seed])
    }

    fn f(&self, adrs: &Adrs, m: &[u8]) -> Node {
        self.run(&[&self.seed[..self.n], adrs.bytes(), m])
    }

    fn h(&self, adrs: &Adrs, left: &[u8], right: &[u8]) -> Node {
        self.run(&[&self.seed[..self.n], adrs.bytes(), left, right])
    }

    fn t(&self, adrs: &Adrs, m: &[u8]) -> Node {
        self.run(&[&self.seed[..self.n], adrs.bytes(), m])
    }

    fn h_msg(&self, r: &[u8], pk_root: &[u8], msg: &[&[u8]], out: &mut [u8]) {
        let mut x = Shake256::new();
        x.update(r);
        x.update(&self.seed[..self.n]);
        x.update(pk_root);
        for p in msg {
            x.update(p);
        }
        x.finalize_xof().squeeze(out);
    }

    fn prf_msg(&self, sk_prf: &[u8], opt_rand: &[u8], msg: &[&[u8]]) -> Node {
        let mut x = Shake256::new();
        x.update(sk_prf);
        x.update(opt_rand);
        for p in msg {
            x.update(p);
        }
        let mut out = [0u8; MAX_N];
        x.finalize_xof().squeeze(&mut out[..self.n]);
        out
    }
}

// ── SHA-2 (§11.2) ──────────────────────────────────────────────────

/// SHA-256 or SHA-512, whichever the set uses for `H`, `T_ℓ`, `H_msg`
/// and `PRF_msg` (SHA-256 for category 1, SHA-512 for 3 and 5).
#[derive(Clone)]
enum Big {
    S256(Sha256),
    S512(Sha512),
}

impl Big {
    fn update(&mut self, d: &[u8]) {
        match self {
            Big::S256(h) => h.update(d),
            Big::S512(h) => h.update(d),
        }
    }

    /// Finish into `out` (at most the digest length).
    fn finish(self, out: &mut [u8]) {
        match self {
            Big::S256(h) => {
                let d = h.finalize();
                out.copy_from_slice(&d[..out.len()]);
            }
            Big::S512(h) => {
                let d = h.finalize();
                out.copy_from_slice(&d[..out.len()]);
            }
        }
    }

    fn fresh(wide: bool) -> Self {
        if wide {
            Big::S512(Sha512::new())
        } else {
            Big::S256(Sha256::new())
        }
    }

    fn block(wide: bool) -> usize {
        if wide {
            128
        } else {
            64
        }
    }
}

/// The SHA-2 instances.
pub struct Sha2Hash {
    n: usize,
    wide: bool,
    seed: Node,
    /// SHA-256 after `PK.seed ‖ toByte(0, 64 − n)` (`PRF`, `F`).
    mid256: Sha256,
    /// The `H` / `T_ℓ` hash after `PK.seed ‖ toByte(0, block − n)`.
    mid_big: Big,
}

impl Sha2Hash {
    fn finish256(h: Sha256, n: usize) -> Node {
        let d = h.finalize();
        let mut out = [0u8; MAX_N];
        out[..n].copy_from_slice(&d[..n]);
        out
    }

    /// `H` and `T_ℓ`: SHA-256 for category 1, SHA-512 for 3 and 5.
    fn big(&self, adrs: &Adrs, m: &[&[u8]]) -> Node {
        let mut h = self.mid_big.clone();
        h.update(&adrs.compressed());
        for p in m {
            h.update(p);
        }
        let mut out = [0u8; MAX_N];
        h.finish(&mut out[..self.n]);
        out
    }

    /// `HMAC-SHA-X(key, parts)` truncated to `n` (RFC 2104; `key` is
    /// shorter than the block).
    fn hmac(&self, key: &[u8], parts: &[&[u8]]) -> Node {
        let block = Big::block(self.wide);
        let mut pad = [0u8; 128];
        pad[..key.len()].copy_from_slice(key);
        let mut inner = Big::fresh(self.wide);
        let ipad: [u8; 128] = core::array::from_fn(|i| pad[i] ^ 0x36);
        inner.update(&ipad[..block]);
        for p in parts {
            inner.update(p);
        }
        let mut ih = [0u8; 64];
        let ilen = if self.wide { 64 } else { 32 };
        inner.finish(&mut ih[..ilen]);
        let mut outer = Big::fresh(self.wide);
        let opad: [u8; 128] = core::array::from_fn(|i| pad[i] ^ 0x5c);
        outer.update(&opad[..block]);
        outer.update(&ih[..ilen]);
        let mut out = [0u8; MAX_N];
        outer.finish(&mut out[..self.n]);
        zeroize::Zeroize::zeroize(&mut pad);
        out
    }
}

impl Hasher for Sha2Hash {
    fn new(p: &Params, pk_seed: &[u8]) -> Self {
        let wide = p.n > 16;
        let zeros = [0u8; 128];
        let mut mid256 = Sha256::new();
        mid256.update(pk_seed);
        mid256.update(&zeros[..64 - p.n]);
        let mut mid_big = Big::fresh(wide);
        mid_big.update(pk_seed);
        mid_big.update(&zeros[..Big::block(wide) - p.n]);
        let mut seed = [0u8; MAX_N];
        seed[..p.n].copy_from_slice(pk_seed);
        Self {
            n: p.n,
            wide,
            seed,
            mid256,
            mid_big,
        }
    }

    fn prf(&self, adrs: &Adrs, sk_seed: &[u8]) -> Node {
        let mut h = self.mid256.clone();
        h.update(&adrs.compressed());
        h.update(sk_seed);
        Self::finish256(h, self.n)
    }

    fn f(&self, adrs: &Adrs, m: &[u8]) -> Node {
        // F is SHA-256 in every category.
        let mut h = self.mid256.clone();
        h.update(&adrs.compressed());
        h.update(m);
        Self::finish256(h, self.n)
    }

    fn h(&self, adrs: &Adrs, left: &[u8], right: &[u8]) -> Node {
        self.big(adrs, &[left, right])
    }

    fn t(&self, adrs: &Adrs, m: &[u8]) -> Node {
        self.big(adrs, &[m])
    }

    fn h_msg(&self, r: &[u8], pk_root: &[u8], msg: &[&[u8]], out: &mut [u8]) {
        // MGF1-SHA-X(R ‖ PK.seed ‖ SHA-X(R ‖ PK.seed ‖ PK.root ‖ M), m).
        let seed = &self.seed[..self.n];
        let mut inner = Big::fresh(self.wide);
        inner.update(r);
        inner.update(seed);
        inner.update(pk_root);
        for p in msg {
            inner.update(p);
        }
        let dlen = if self.wide { 64 } else { 32 };
        let mut digest = [0u8; 64];
        inner.finish(&mut digest[..dlen]);
        for (counter, chunk) in out.chunks_mut(dlen).enumerate() {
            let mut h = Big::fresh(self.wide);
            h.update(r);
            h.update(seed);
            h.update(&digest[..dlen]);
            h.update(&(counter as u32).to_be_bytes());
            let mut block = [0u8; 64];
            h.finish(&mut block[..dlen]);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }

    fn prf_msg(&self, sk_prf: &[u8], opt_rand: &[u8], msg: &[&[u8]]) -> Node {
        let mut parts: alloc::vec::Vec<&[u8]> = alloc::vec::Vec::with_capacity(msg.len() + 1);
        parts.push(opt_rand);
        parts.extend_from_slice(msg);
        self.hmac(sk_prf, &parts)
    }
}
