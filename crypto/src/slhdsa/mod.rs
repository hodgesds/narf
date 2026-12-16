// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no SLH-DSA; its
// post-quantum signature is lib/crypto/mldsa.c).
// Linux kernel credits: see LICENSES.md.

//! SLH-DSA, the stateless hash-based signature (FIPS 205): all twelve
//! parameter sets (SHA2 and SHAKE × 128/192/256 × small `s` / fast `f`).
//!
//! Written from NIST FIPS 205, *Stateless Hash-Based Digital Signature
//! Standard* (August 2024):
//! <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf>.
//! NARF's hash-based fallback for code signing (spec §9.4): its
//! security rests on the hash functions alone.
//!
//! - [`keygen_internal`] (Algorithm 18) builds the top XMSS tree from
//!   `SK.seed`, `SK.prf` and `PK.seed`.
//! - [`sign_internal`] / [`verify_internal`] (Algorithms 19, 20) take
//!   the message as is. [`sign`] / [`verify`] (Algorithms 22, 24) are
//!   pure SLH-DSA with a context string; [`hash_sign`] /
//!   [`hash_verify`] (Algorithms 23, 25) are HashSLH-DSA over a
//!   [`PreHash`].
//! - Signing is hedged when given `addrnd` (`n` fresh bytes) and
//!   deterministic (`opt_rand = PK.seed`) otherwise.
//!
//! Cost: one signature hashes the `2^h′`-leaf XMSS tree on each of the
//! `d` layers plus `k` FORS trees of `2^a` leaves. For the `f` sets that
//! is about 10⁵ hash calls; the `s` sets need about 2·10⁶ (seconds in
//! portable code). Key generation builds one XMSS tree (`2^h′` WOTS⁺
//! keys: cheap for `f`, ~3·10⁵ hashes for `s`). Verification is a few
//! thousand hashes for every set.
//!
//! Stack use is bounded by the tree heights (recursion of at most 14
//! frames of a few hash values each); WOTS⁺ chain buffers, roots and
//! signatures live on the heap.

mod hash;
pub mod params;

use alloc::vec;
use alloc::vec::Vec;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use hash::{Adrs, Hasher, Node, Sha2Hash, ShakeHash};
pub use params::{Family, Params};
use params::{LG_W, MAX_N, W};

/// Why an SLH-DSA operation refused its input.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A key has the wrong length.
    Key,
    /// The context string is longer than 255 bytes, or `addrnd` is not
    /// `n` bytes.
    Length,
    /// No entropy for [`generate`] or a hedged signature.
    Entropy,
}

/// Algorithm 4, `base_2^b(X, b, out_len)`.
fn base_2b(x: &[u8], b: usize, out: &mut [u32]) {
    let mut i = 0;
    let mut bits = 0usize;
    let mut total = 0u32;
    for o in out.iter_mut() {
        while bits < b {
            total = (total << 8) | x[i] as u32;
            i += 1;
            bits += 8;
        }
        bits -= b;
        *o = (total >> bits) & ((1 << b) - 1);
    }
}

/// `toInt(X, n)`: big-endian bytes to an integer.
fn to_int(x: &[u8]) -> u64 {
    x.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64)
}

/// The algorithms of §5–§9 for one parameter set and hash family.
struct Slh<'a, H: Hasher> {
    p: &'a Params,
    h: H,
    /// `len·n` bytes of WOTS⁺ chain values (heap; reused).
    scratch: Zeroizing<Vec<u8>>,
}

impl<'a, H: Hasher> Slh<'a, H> {
    fn new(p: &'a Params, pk_seed: &[u8]) -> Self {
        Self {
            p,
            h: H::new(p, pk_seed),
            scratch: Zeroizing::new(vec![0u8; p.wots_len() * p.n]),
        }
    }

    /// Algorithm 5, `chain(X, i, s, PK.seed, ADRS)`.
    fn chain(&self, x: &[u8], i: u32, s: u32, adrs: &mut Adrs) -> Node {
        let n = self.p.n;
        let mut tmp = [0u8; MAX_N];
        tmp[..n].copy_from_slice(x);
        for j in i..i + s {
            adrs.set_hash(j);
            tmp = self.h.f(adrs, &tmp[..n]);
        }
        tmp
    }

    /// The `len` base-`w` digits WOTS⁺ signs for `msg`: the message
    /// digits and the checksum (Algorithm 7, lines 1–7).
    fn wots_digits(&self, msg: &[u8], digits: &mut [u32; 2 * MAX_N + 3]) {
        let (len1, len2) = (self.p.len1(), self.p.len2());
        base_2b(msg, LG_W, &mut digits[..len1]);
        let mut csum: u32 = digits[..len1].iter().map(|&d| W - 1 - d).sum();
        let shift = (8 - (len2 * LG_W) % 8) % 8;
        csum <<= shift;
        let nbytes = (len2 * LG_W).div_ceil(8);
        let cb = csum.to_be_bytes();
        base_2b(&cb[4 - nbytes..], LG_W, &mut digits[len1..len1 + len2]);
    }

    /// The `ADRS` WOTS⁺ secret values are drawn under (Algorithms 6, 7).
    fn wots_sk_adrs(adrs: &Adrs) -> Adrs {
        let mut sk = *adrs;
        sk.set_type(hash::WOTS_PRF);
        sk.set_keypair(adrs.keypair());
        sk
    }

    /// `T_len` over the chain ends in `scratch` (Algorithms 6, 8).
    fn wots_compress(&self, adrs: &Adrs) -> Node {
        let mut pk = *adrs;
        pk.set_type(hash::WOTS_PK);
        pk.set_keypair(adrs.keypair());
        self.h.t(&pk, &self.scratch)
    }

    /// Algorithm 6, `wots_pkGen`.
    fn wots_pkgen(&mut self, sk_seed: &[u8], adrs: &mut Adrs) -> Node {
        let n = self.p.n;
        let mut sk_adrs = Self::wots_sk_adrs(adrs);
        for i in 0..self.p.wots_len() {
            sk_adrs.set_chain(i as u32);
            let mut sk = self.h.prf(&sk_adrs, sk_seed);
            adrs.set_chain(i as u32);
            let end = self.chain(&sk[..n], 0, W - 1, adrs);
            sk.zeroize();
            self.scratch[i * n..(i + 1) * n].copy_from_slice(&end[..n]);
        }
        self.wots_compress(adrs)
    }

    /// Algorithm 7, `wots_sign`, into `sig` (`len·n` bytes).
    fn wots_sign(&self, msg: &[u8], sk_seed: &[u8], adrs: &mut Adrs, sig: &mut [u8]) {
        let n = self.p.n;
        let mut digits = [0u32; 2 * MAX_N + 3];
        self.wots_digits(msg, &mut digits);
        let mut sk_adrs = Self::wots_sk_adrs(adrs);
        for (i, &d) in digits[..self.p.wots_len()].iter().enumerate() {
            sk_adrs.set_chain(i as u32);
            let mut sk = self.h.prf(&sk_adrs, sk_seed);
            adrs.set_chain(i as u32);
            let v = self.chain(&sk[..n], 0, d, adrs);
            sk.zeroize();
            sig[i * n..(i + 1) * n].copy_from_slice(&v[..n]);
        }
    }

    /// Algorithm 8, `wots_pkFromSig`.
    fn wots_pk_from_sig(&mut self, sig: &[u8], msg: &[u8], adrs: &mut Adrs) -> Node {
        let n = self.p.n;
        let mut digits = [0u32; 2 * MAX_N + 3];
        self.wots_digits(msg, &mut digits);
        for (i, &d) in digits[..self.p.wots_len()].iter().enumerate() {
            adrs.set_chain(i as u32);
            let end = self.chain(&sig[i * n..(i + 1) * n], d, W - 1 - d, adrs);
            self.scratch[i * n..(i + 1) * n].copy_from_slice(&end[..n]);
        }
        self.wots_compress(adrs)
    }

    /// Algorithm 9, `xmss_node(SK.seed, i, z, PK.seed, ADRS)`.
    fn xmss_node(&mut self, sk_seed: &[u8], i: u32, z: u32, adrs: &mut Adrs) -> Node {
        if z == 0 {
            adrs.set_type(hash::WOTS_HASH);
            adrs.set_keypair(i);
            return self.wots_pkgen(sk_seed, adrs);
        }
        let n = self.p.n;
        let l = self.xmss_node(sk_seed, 2 * i, z - 1, adrs);
        let r = self.xmss_node(sk_seed, 2 * i + 1, z - 1, adrs);
        adrs.set_type(hash::TREE);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        self.h.h(adrs, &l[..n], &r[..n])
    }

    /// Algorithm 10, `xmss_sign`, into `sig` (`(len + h′)·n` bytes).
    fn xmss_sign(&mut self, msg: &[u8], sk_seed: &[u8], idx: u32, adrs: &mut Adrs, sig: &mut [u8]) {
        let n = self.p.n;
        let wots = self.p.wots_len() * n;
        for j in 0..self.p.hp {
            let k = (idx >> j) ^ 1;
            let node = self.xmss_node(sk_seed, k, j as u32, adrs);
            sig[wots + j * n..wots + (j + 1) * n].copy_from_slice(&node[..n]);
        }
        adrs.set_type(hash::WOTS_HASH);
        adrs.set_keypair(idx);
        self.wots_sign(msg, sk_seed, adrs, &mut sig[..wots]);
    }

    /// Algorithm 11, `xmss_pkFromSig`.
    fn xmss_pk_from_sig(&mut self, idx: u32, sig: &[u8], msg: &[u8], adrs: &mut Adrs) -> Node {
        let n = self.p.n;
        let wots = self.p.wots_len() * n;
        adrs.set_type(hash::WOTS_HASH);
        adrs.set_keypair(idx);
        let mut node = self.wots_pk_from_sig(&sig[..wots], msg, adrs);
        adrs.set_type(hash::TREE);
        adrs.set_tree_index(idx);
        for k in 0..self.p.hp {
            let auth = &sig[wots + k * n..wots + (k + 1) * n];
            adrs.set_tree_height(k as u32 + 1);
            let ti = adrs.tree_index();
            if (idx >> k) & 1 == 0 {
                adrs.set_tree_index(ti / 2);
                node = self.h.h(adrs, &node[..n], auth);
            } else {
                adrs.set_tree_index((ti - 1) / 2);
                node = self.h.h(adrs, auth, &node[..n]);
            }
        }
        node
    }

    /// Algorithm 12, `ht_sign`, into `sig` (`d·(len + h′)·n` bytes).
    fn ht_sign(
        &mut self,
        msg: &[u8],
        sk_seed: &[u8],
        mut tree: u64,
        mut leaf: u32,
        sig: &mut [u8],
    ) {
        let n = self.p.n;
        let xl = self.p.xmss_len();
        let mut adrs = Adrs::default();
        adrs.set_tree(tree);
        self.xmss_sign(msg, sk_seed, leaf, &mut adrs, &mut sig[..xl]);
        let mut root = self.xmss_pk_from_sig(leaf, &sig[..xl], msg, &mut adrs);
        for j in 1..self.p.d {
            leaf = (tree & ((1u64 << self.p.hp) - 1)) as u32;
            tree >>= self.p.hp;
            adrs.set_layer(j as u32);
            adrs.set_tree(tree);
            let layer = &mut sig[j * xl..(j + 1) * xl];
            self.xmss_sign(&root[..n], sk_seed, leaf, &mut adrs, layer);
            if j < self.p.d - 1 {
                root = self.xmss_pk_from_sig(leaf, layer, &root[..n], &mut adrs);
            }
        }
    }

    /// Algorithm 13, `ht_verify`.
    fn ht_verify(
        &mut self,
        msg: &[u8],
        sig: &[u8],
        mut tree: u64,
        mut leaf: u32,
        root: &[u8],
    ) -> bool {
        let n = self.p.n;
        let xl = self.p.xmss_len();
        let mut adrs = Adrs::default();
        adrs.set_tree(tree);
        let mut node = self.xmss_pk_from_sig(leaf, &sig[..xl], msg, &mut adrs);
        for j in 1..self.p.d {
            leaf = (tree & ((1u64 << self.p.hp) - 1)) as u32;
            tree >>= self.p.hp;
            adrs.set_layer(j as u32);
            adrs.set_tree(tree);
            node = self.xmss_pk_from_sig(leaf, &sig[j * xl..(j + 1) * xl], &node[..n], &mut adrs);
        }
        bool::from(node[..n].ct_eq(root))
    }

    /// Algorithm 14, `fors_skGen`.
    fn fors_sk(&self, sk_seed: &[u8], adrs: &Adrs, idx: u32) -> Node {
        let mut sk = *adrs;
        sk.set_type(hash::FORS_PRF);
        sk.set_keypair(adrs.keypair());
        sk.set_tree_index(idx);
        self.h.prf(&sk, sk_seed)
    }

    /// Algorithm 15, `fors_node`.
    fn fors_node(&self, sk_seed: &[u8], i: u32, z: u32, adrs: &mut Adrs) -> Node {
        let n = self.p.n;
        if z == 0 {
            let mut sk = self.fors_sk(sk_seed, adrs, i);
            adrs.set_tree_height(0);
            adrs.set_tree_index(i);
            let node = self.h.f(adrs, &sk[..n]);
            sk.zeroize();
            return node;
        }
        let l = self.fors_node(sk_seed, 2 * i, z - 1, adrs);
        let r = self.fors_node(sk_seed, 2 * i + 1, z - 1, adrs);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        self.h.h(adrs, &l[..n], &r[..n])
    }

    /// Algorithm 16, `fors_sign`, into `sig` (`k(a + 1)·n` bytes).
    fn fors_sign(&self, md: &[u8], sk_seed: &[u8], adrs: &mut Adrs, sig: &mut [u8]) {
        let (n, a) = (self.p.n, self.p.a);
        let mut indices = [0u32; 64];
        base_2b(md, a, &mut indices[..self.p.k]);
        for (i, &idx) in indices[..self.p.k].iter().enumerate() {
            let base = i * (a + 1) * n;
            let i = i as u32;
            let mut sk = self.fors_sk(sk_seed, adrs, (i << a) + idx);
            sig[base..base + n].copy_from_slice(&sk[..n]);
            sk.zeroize();
            for j in 0..a {
                let s = (idx >> j) ^ 1;
                let node = self.fors_node(sk_seed, (i << (a - j)) + s, j as u32, adrs);
                let at = base + (1 + j) * n;
                sig[at..at + n].copy_from_slice(&node[..n]);
            }
        }
    }

    /// Algorithm 17, `fors_pkFromSig`.
    fn fors_pk_from_sig(&self, sig: &[u8], md: &[u8], adrs: &mut Adrs) -> Node {
        let (n, a, k) = (self.p.n, self.p.a, self.p.k);
        let mut indices = [0u32; 64];
        base_2b(md, a, &mut indices[..k]);
        let mut roots = vec![0u8; k * n];
        for (i, &idx) in indices[..k].iter().enumerate() {
            let base = i * (a + 1) * n;
            adrs.set_tree_height(0);
            adrs.set_tree_index(((i as u32) << a) + idx);
            let mut node = self.h.f(adrs, &sig[base..base + n]);
            for j in 0..a {
                let auth = &sig[base + (1 + j) * n..base + (2 + j) * n];
                adrs.set_tree_height(j as u32 + 1);
                let ti = adrs.tree_index();
                if (idx >> j) & 1 == 0 {
                    adrs.set_tree_index(ti / 2);
                    node = self.h.h(adrs, &node[..n], auth);
                } else {
                    adrs.set_tree_index((ti - 1) / 2);
                    node = self.h.h(adrs, auth, &node[..n]);
                }
            }
            roots[i * n..(i + 1) * n].copy_from_slice(&node[..n]);
        }
        let mut pk = *adrs;
        pk.set_type(hash::FORS_ROOTS);
        pk.set_keypair(adrs.keypair());
        self.h.t(&pk, &roots)
    }

    /// Split `H_msg`'s digest into `md`, the tree index and the leaf
    /// index (Algorithm 19, lines 7–12).
    fn split_digest<'d>(&self, digest: &'d [u8]) -> (&'d [u8], u64, u32) {
        let p = self.p;
        let md_len = (p.k * p.a).div_ceil(8);
        let tree_bits = p.h - p.hp;
        let tree_len = tree_bits.div_ceil(8);
        let leaf_len = p.hp.div_ceil(8);
        let md = &digest[..md_len];
        let tree = to_int(&digest[md_len..md_len + tree_len]);
        let tree = if tree_bits >= 64 {
            tree
        } else {
            tree & ((1u64 << tree_bits) - 1)
        };
        let leaf = to_int(&digest[md_len + tree_len..md_len + tree_len + leaf_len]);
        let leaf = (leaf & ((1u64 << p.hp) - 1)) as u32;
        (md, tree, leaf)
    }

    /// The FORS key-pair address of a signature.
    fn fors_adrs(tree: u64, leaf: u32) -> Adrs {
        let mut adrs = Adrs::default();
        adrs.set_tree(tree);
        adrs.set_type(hash::FORS_TREE);
        adrs.set_keypair(leaf);
        adrs
    }

    /// Algorithm 19, `slh_sign_internal`, with `M` in parts.
    fn sign(&mut self, msg: &[&[u8]], sk: &[u8], addrnd: Option<&[u8]>) -> Vec<u8> {
        let p = self.p;
        let n = p.n;
        let (sk_seed, sk_prf) = (&sk[..n], &sk[n..2 * n]);
        let (pk_seed, pk_root) = (&sk[2 * n..3 * n], &sk[3 * n..4 * n]);
        let opt_rand = addrnd.unwrap_or(pk_seed);
        let r = self.h.prf_msg(sk_prf, opt_rand, msg);
        let mut sig = vec![0u8; p.sig_len()];
        sig[..n].copy_from_slice(&r[..n]);
        let mut digest = [0u8; 64];
        self.h.h_msg(&r[..n], pk_root, msg, &mut digest[..p.m]);
        let (md, tree, leaf) = self.split_digest(&digest[..p.m]);
        let mut adrs = Self::fors_adrs(tree, leaf);
        let fl = p.fors_len();
        let (fors, ht) = sig[n..].split_at_mut(fl);
        self.fors_sign(md, sk_seed, &mut adrs, fors);
        let pk_fors = self.fors_pk_from_sig(fors, md, &mut adrs);
        self.ht_sign(&pk_fors[..n], sk_seed, tree, leaf, ht);
        sig
    }

    /// Algorithm 20, `slh_verify_internal`, with `M` in parts.
    fn verify(&mut self, msg: &[&[u8]], sig: &[u8], pk: &[u8]) -> bool {
        let p = self.p;
        let n = p.n;
        if sig.len() != p.sig_len() || pk.len() != p.pk_len() {
            return false;
        }
        let pk_root = &pk[n..];
        let r = &sig[..n];
        let fors = &sig[n..n + p.fors_len()];
        let ht = &sig[n + p.fors_len()..];
        let mut digest = [0u8; 64];
        self.h.h_msg(r, pk_root, msg, &mut digest[..p.m]);
        let (md, tree, leaf) = self.split_digest(&digest[..p.m]);
        let mut adrs = Self::fors_adrs(tree, leaf);
        let pk_fors = self.fors_pk_from_sig(fors, md, &mut adrs);
        self.ht_verify(&pk_fors[..n], ht, tree, leaf, pk_root)
    }

    /// Algorithm 18, `slh_keygen_internal`: `PK.root`.
    fn root(&mut self, sk_seed: &[u8]) -> Node {
        let mut adrs = Adrs::default();
        adrs.set_layer(self.p.d as u32 - 1);
        self.xmss_node(sk_seed, 0, self.p.hp as u32, &mut adrs)
    }
}

/// Run `f` with the algorithms of `p`'s hash family bound to `pk_seed`.
macro_rules! with_slh {
    ($p:expr, $pk_seed:expr, |$s:ident| $body:expr) => {
        match $p.family {
            Family::Sha2 => {
                let mut $s = Slh::<Sha2Hash>::new($p, $pk_seed);
                $body
            }
            Family::Shake => {
                let mut $s = Slh::<ShakeHash>::new($p, $pk_seed);
                $body
            }
        }
    };
}

/// Algorithm 18, `slh_keygen_internal(SK.seed, SK.prf, PK.seed)`:
/// `(SK, PK)` with `SK = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root` and
/// `PK = PK.seed ‖ PK.root`.
pub fn keygen_internal(
    p: &Params,
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), Error> {
    let n = p.n;
    if sk_seed.len() != n || sk_prf.len() != n || pk_seed.len() != n {
        return Err(Error::Key);
    }
    let root = with_slh!(p, pk_seed, |s| s.root(sk_seed));
    let mut sk = Zeroizing::new(Vec::with_capacity(4 * n));
    sk.extend_from_slice(sk_seed);
    sk.extend_from_slice(sk_prf);
    sk.extend_from_slice(pk_seed);
    sk.extend_from_slice(&root[..n]);
    let pk = sk[2 * n..].to_vec();
    Ok((sk, pk))
}

/// Algorithm 21, `slh_keygen()`: a key pair from fresh entropy.
pub fn generate(p: &Params) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), Error> {
    let mut seeds = Zeroizing::new(vec![0u8; 3 * p.n]);
    crate::try_fill_random_bytes(&mut seeds).map_err(|_| Error::Entropy)?;
    let n = p.n;
    keygen_internal(p, &seeds[..n], &seeds[n..2 * n], &seeds[2 * n..])
}

fn check_sign_inputs(p: &Params, sk: &[u8], addrnd: Option<&[u8]>) -> Result<(), Error> {
    if sk.len() != p.sk_len() {
        return Err(Error::Key);
    }
    if addrnd.is_some_and(|r| r.len() != p.n) {
        return Err(Error::Length);
    }
    Ok(())
}

fn sign_parts(
    p: &Params,
    msg: &[&[u8]],
    sk: &[u8],
    addrnd: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    check_sign_inputs(p, sk, addrnd)?;
    let n = p.n;
    Ok(with_slh!(p, &sk[2 * n..3 * n], |s| s.sign(msg, sk, addrnd)))
}

fn verify_parts(p: &Params, msg: &[&[u8]], sig: &[u8], pk: &[u8]) -> bool {
    if pk.len() != p.pk_len() {
        return false;
    }
    with_slh!(p, &pk[..p.n], |s| s.verify(msg, sig, pk))
}

/// Algorithm 19, `slh_sign_internal(M, SK, addrnd)`: no message
/// prefix. `addrnd = None` is the deterministic variant.
pub fn sign_internal(
    p: &Params,
    msg: &[u8],
    sk: &[u8],
    addrnd: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    sign_parts(p, &[msg], sk, addrnd)
}

/// Algorithm 20, `slh_verify_internal(M, SIG, PK)`.
pub fn verify_internal(p: &Params, msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    verify_parts(p, &[msg], sig, pk)
}

/// Algorithm 22, `slh_sign(M, ctx, SK)`: pure SLH-DSA,
/// `M′ = 0 ‖ |ctx| ‖ ctx ‖ M`.
pub fn sign(
    p: &Params,
    msg: &[u8],
    ctx: &[u8],
    sk: &[u8],
    addrnd: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    let Ok(cl) = u8::try_from(ctx.len()) else {
        return Err(Error::Length);
    };
    sign_parts(p, &[&[0, cl], ctx, msg], sk, addrnd)
}

/// Algorithm 24, `slh_verify(M, SIG, ctx, PK)`.
pub fn verify(p: &Params, msg: &[u8], ctx: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    let Ok(cl) = u8::try_from(ctx.len()) else {
        return false;
    };
    verify_parts(p, &[&[0, cl], ctx, msg], sig, pk)
}

/// A HashSLH-DSA pre-hash function (FIPS 205 §10.2.2), identified in
/// `M′` by its DER-encoded OID under `2.16.840.1.101.3.4.2`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PreHash {
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha512_224,
    Sha512_256,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    /// SHAKE128 with 256 bits of output.
    Shake128,
    /// SHAKE256 with 512 bits of output.
    Shake256,
}

impl PreHash {
    /// The last arc of the OID `2.16.840.1.101.3.4.2.x`.
    const fn arc(self) -> u8 {
        match self {
            PreHash::Sha256 => 1,
            PreHash::Sha384 => 2,
            PreHash::Sha512 => 3,
            PreHash::Sha224 => 4,
            PreHash::Sha512_224 => 5,
            PreHash::Sha512_256 => 6,
            PreHash::Sha3_224 => 7,
            PreHash::Sha3_256 => 8,
            PreHash::Sha3_384 => 9,
            PreHash::Sha3_512 => 10,
            PreHash::Shake128 => 11,
            PreHash::Shake256 => 12,
        }
    }

    /// `OID ‖ PH(M)` (Algorithm 23, lines 6–20).
    fn encode(self, msg: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        let mut out = vec![
            0x06,
            0x09,
            0x60,
            0x86,
            0x48,
            0x01,
            0x65,
            0x03,
            0x04,
            0x02,
            self.arc(),
        ];
        match self {
            PreHash::Sha224 => out.extend_from_slice(&sha2::Sha224::digest(msg)),
            PreHash::Sha256 => out.extend_from_slice(&sha2::Sha256::digest(msg)),
            PreHash::Sha384 => out.extend_from_slice(&sha2::Sha384::digest(msg)),
            PreHash::Sha512 => out.extend_from_slice(&sha2::Sha512::digest(msg)),
            PreHash::Sha512_224 => out.extend_from_slice(&sha2::Sha512_224::digest(msg)),
            PreHash::Sha512_256 => out.extend_from_slice(&sha2::Sha512_256::digest(msg)),
            PreHash::Sha3_224 => out.extend_from_slice(&crate::sha3::sha3_224(msg)),
            PreHash::Sha3_256 => out.extend_from_slice(&crate::sha3::sha3_256(msg)),
            PreHash::Sha3_384 => out.extend_from_slice(&crate::sha3::sha3_384(msg)),
            PreHash::Sha3_512 => out.extend_from_slice(&crate::sha3::sha3_512(msg)),
            PreHash::Shake128 => {
                let mut d = [0u8; 32];
                crate::sha3::shake128(msg, &mut d);
                out.extend_from_slice(&d);
            }
            PreHash::Shake256 => {
                let mut d = [0u8; 64];
                crate::sha3::shake256(msg, &mut d);
                out.extend_from_slice(&d);
            }
        }
        out
    }
}

/// Algorithm 23, `hash_slh_sign(M, ctx, PH, SK)`:
/// `M′ = 1 ‖ |ctx| ‖ ctx ‖ OID(PH) ‖ PH(M)`.
pub fn hash_sign(
    p: &Params,
    msg: &[u8],
    ctx: &[u8],
    ph: PreHash,
    sk: &[u8],
    addrnd: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    let Ok(cl) = u8::try_from(ctx.len()) else {
        return Err(Error::Length);
    };
    let tail = ph.encode(msg);
    sign_parts(p, &[&[1, cl], ctx, &tail], sk, addrnd)
}

/// Algorithm 25, `hash_slh_verify(M, SIG, ctx, PH, PK)`.
pub fn hash_verify(p: &Params, msg: &[u8], ctx: &[u8], ph: PreHash, sig: &[u8], pk: &[u8]) -> bool {
    let Ok(cl) = u8::try_from(ctx.len()) else {
        return false;
    };
    let tail = ph.encode(msg);
    verify_parts(p, &[&[1, cl], ctx, &tail], sig, pk)
}

#[cfg(feature = "kernel")]
pub(crate) mod api;

#[cfg(test)]
mod tests;
