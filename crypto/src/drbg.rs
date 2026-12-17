// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/drbg.c; the Hash_DRBG and
// CTR_DRBG cores Linux carried until v7.2 (crypto/drbg.c, drbg_cores[]).
// Linux kernel credits: see LICENSES.md.

//! SP 800-90A Rev. 1 deterministic random bit generator mechanisms —
//! clean-room from NIST SP 800-90A Rev. 1 (June 2015) §10.1.1
//! (Hash_DRBG), §10.1.2 (HMAC_DRBG) and §10.2.1 (CTR_DRBG with the
//! Block_Cipher_df derivation function, §10.3.2).
//!   <https://csrc.nist.gov/pubs/sp/800/90/a/r1/final>
//!
//! This module is the raw mechanism: instantiate, reseed and generate
//! exactly as the specification's algorithms state them, with no
//! reseed policy and no entropy source. The crypto API's `stdrng`
//! algorithms (`api::drbg`) put Linux's policy around it — reseed
//! interval, prediction resistance, request splitting and fresh
//! kernel entropy. Keeping the mechanism pure lets the host unit
//! tests run it over the NIST CAVP vectors.
//!
//! Every working value is a fixed-size array zeroized on drop.
//!
//! CTR_DRBG runs on the library AES (`crate::aes_lib`): AES-NI on
//! x86_64 and the ARMv8 Crypto Extensions on aarch64 where the CPU has
//! them, the generate keystream also on the bit-sliced NEON cipher of
//! aarch64 cores without FEAT_AES, else the portable cipher.

use sha2::Digest;
use zeroize::Zeroize;

/// Largest state field: Hash_DRBG `seedlen` for SHA-384/512 (888
/// bits).
const MAX_SEEDLEN: usize = 111;
/// Largest digest (SHA-512).
const MAX_OUT: usize = 64;

/// The DRBG mechanism and its primitive.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Mech {
    /// HMAC_DRBG over SHA-256.
    HmacSha256,
    /// HMAC_DRBG over SHA-384.
    HmacSha384,
    /// HMAC_DRBG over SHA-512.
    HmacSha512,
    /// Hash_DRBG over SHA-256.
    HashSha256,
    /// Hash_DRBG over SHA-384.
    HashSha384,
    /// Hash_DRBG over SHA-512.
    HashSha512,
    /// CTR_DRBG over AES-128, derivation function in use.
    CtrAes128,
    /// CTR_DRBG over AES-192, derivation function in use.
    CtrAes192,
    /// CTR_DRBG over AES-256, derivation function in use.
    CtrAes256,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    const fn out(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    const fn block(self) -> usize {
        match self {
            Hash::Sha256 => 64,
            Hash::Sha384 | Hash::Sha512 => 128,
        }
    }

    /// `Hash(parts[0] ‖ parts[1] ‖ …)` into `out[..self.out()]`.
    fn digest(self, parts: &[&[u8]], out: &mut [u8]) {
        fn run<D: Digest>(parts: &[&[u8]], out: &mut [u8]) {
            let mut h = D::new();
            for p in parts {
                h.update(p);
            }
            let mut d = h.finalize();
            out[..d.len()].copy_from_slice(&d);
            d.as_mut_slice().zeroize();
        }
        match self {
            Hash::Sha256 => run::<sha2::Sha256>(parts, out),
            Hash::Sha384 => run::<sha2::Sha384>(parts, out),
            Hash::Sha512 => run::<sha2::Sha512>(parts, out),
        }
    }

    /// `HMAC(key, parts…)` (FIPS 198-1) into `out[..self.out()]`; `key`
    /// is never longer than the block here.
    fn hmac(self, key: &[u8], parts: &[&[u8]], out: &mut [u8]) {
        let b = self.block();
        debug_assert!(key.len() <= b);
        let mut ipad = [0x36u8; 128];
        let mut opad = [0x5cu8; 128];
        for (i, k) in key.iter().enumerate() {
            ipad[i] ^= k;
            opad[i] ^= k;
        }
        let mut inner = [0u8; MAX_OUT];
        let mut all: [&[u8]; 8] = [&[]; 8];
        all[0] = &ipad[..b];
        let n = parts.len().min(7);
        all[1..=n].copy_from_slice(&parts[..n]);
        self.digest(&all[..=n], &mut inner);
        self.digest(&[&opad[..b], &inner[..self.out()]], out);
        ipad.zeroize();
        opad.zeroize();
        inner.zeroize();
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Aes {
    K128,
    K192,
    K256,
}

impl Aes {
    const fn keylen(self) -> usize {
        match self {
            Aes::K128 => 16,
            Aes::K192 => 24,
            Aes::K256 => 32,
        }
    }

    /// The library AES under `key` (`crate::aes_lib`: AES-NI or the
    /// ARMv8 Crypto Extensions where the CPU has them); `bulk` for the
    /// generate keystream, which on aarch64 without FEAT_AES also takes
    /// the bit-sliced NEON cipher. The key is always `keylen` bytes.
    fn cipher(self, key: &[u8], bulk: bool) -> crate::aes_lib::Aes {
        let key = &key[..self.keylen()];
        let c = if bulk {
            crate::aes_lib::Aes::new_bulk(key)
        } else {
            crate::aes_lib::Aes::new(key)
        };
        // `keylen` is 16, 24 or 32, which every engine takes.
        c.unwrap_or_else(|| unreachable!("CTR_DRBG: AES key of {} bytes", key.len()))
    }
}

enum Kind {
    Hmac(Hash),
    Hash(Hash),
    Ctr(Aes),
}

impl Mech {
    fn kind(self) -> Kind {
        match self {
            Mech::HmacSha256 => Kind::Hmac(Hash::Sha256),
            Mech::HmacSha384 => Kind::Hmac(Hash::Sha384),
            Mech::HmacSha512 => Kind::Hmac(Hash::Sha512),
            Mech::HashSha256 => Kind::Hash(Hash::Sha256),
            Mech::HashSha384 => Kind::Hash(Hash::Sha384),
            Mech::HashSha512 => Kind::Hash(Hash::Sha512),
            Mech::CtrAes128 => Kind::Ctr(Aes::K128),
            Mech::CtrAes192 => Kind::Ctr(Aes::K192),
            Mech::CtrAes256 => Kind::Ctr(Aes::K256),
        }
    }

    /// Security strength in bytes (SP 800-90A Table 2 / Table 3; the
    /// hash and HMAC mechanisms here all reach 256 bits).
    pub const fn strength(self) -> usize {
        match self {
            Mech::CtrAes128 => 16,
            Mech::CtrAes192 => 24,
            _ => 32,
        }
    }

    /// `seedlen` in bytes for Hash_DRBG and CTR_DRBG (Tables 2 and 3);
    /// for HMAC_DRBG the length of `V` and `Key` (outlen).
    const fn seedlen(self) -> usize {
        match self {
            Mech::HmacSha256 => 32,
            Mech::HmacSha384 => 48,
            Mech::HmacSha512 => 64,
            Mech::HashSha256 => 55,
            Mech::HashSha384 | Mech::HashSha512 => 111,
            Mech::CtrAes128 => 32,
            Mech::CtrAes192 => 40,
            Mech::CtrAes256 => 48,
        }
    }
}

/// A running DRBG instance (SP 800-90A "internal state"). For
/// HMAC_DRBG `a` is `V` and `b` is `Key`; for Hash_DRBG `a` is `V`
/// and `b` is `C`; for CTR_DRBG `a` is `V` (one block) and `b` is
/// `Key`.
pub struct Drbg {
    mech: Mech,
    a: [u8; MAX_SEEDLEN],
    b: [u8; MAX_SEEDLEN],
    reseed_counter: u64,
}

impl core::fmt::Debug for Drbg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Drbg")
            .field("mech", &self.mech)
            .field("reseed_counter", &self.reseed_counter)
            .finish_non_exhaustive()
    }
}

impl Drop for Drbg {
    fn drop(&mut self) {
        self.a.zeroize();
        self.b.zeroize();
        self.reseed_counter = 0;
    }
}

/// `(x + y) mod 2^(8*x.len())`, both big-endian; `y` may be shorter.
fn add_be(x: &mut [u8], y: &[u8]) {
    let mut carry = 0u16;
    let mut yi = y.len();
    for xb in x.iter_mut().rev() {
        let yb = if yi > 0 {
            yi -= 1;
            u16::from(y[yi])
        } else {
            0
        };
        let s = u16::from(*xb) + yb + carry;
        *xb = s as u8;
        carry = s >> 8;
    }
}

impl Drbg {
    /// The mechanism.
    pub fn mech(&self) -> Mech {
        self.mech
    }

    /// Requests since the last (re)seed, plus one (SP 800-90A
    /// `reseed_counter`).
    pub fn reseed_counter(&self) -> u64 {
        self.reseed_counter
    }

    /// Instantiate (§10.1.1.2 / §10.1.2.3 / §10.2.1.3.2) from
    /// `entropy_nonce` (entropy input ‖ nonce) and a personalization
    /// string.
    pub fn instantiate(mech: Mech, entropy_nonce: &[u8], pers: &[u8]) -> Self {
        let mut d = Drbg {
            mech,
            a: [0; MAX_SEEDLEN],
            b: [0; MAX_SEEDLEN],
            reseed_counter: 1,
        };
        let sl = mech.seedlen();
        match mech.kind() {
            Kind::Hmac(_) => {
                d.b[..sl].fill(0x00);
                d.a[..sl].fill(0x01);
                d.hmac_update(&[entropy_nonce, pers]);
            }
            Kind::Hash(h) => {
                hash_df(h, &[entropy_nonce, pers], &mut d.a[..sl]);
                d.hash_derive_c();
            }
            Kind::Ctr(aes) => {
                let mut seed = [0u8; 48];
                block_cipher_df(aes, &[entropy_nonce, pers], &mut seed[..sl]);
                d.ctr_update(&seed[..sl]);
                seed.zeroize();
            }
        }
        d
    }

    /// Reseed (§10.1.1.3 / §10.1.2.4 / §10.2.1.4.2) with fresh
    /// `entropy` and additional input.
    pub fn reseed(&mut self, entropy: &[u8], addtl: &[u8]) {
        let sl = self.mech.seedlen();
        match self.mech.kind() {
            Kind::Hmac(_) => self.hmac_update(&[entropy, addtl]),
            Kind::Hash(h) => {
                let mut v = [0u8; MAX_SEEDLEN];
                v[..sl].copy_from_slice(&self.a[..sl]);
                hash_df(h, &[&[0x01], &v[..sl], entropy, addtl], &mut self.a[..sl]);
                v.zeroize();
                self.hash_derive_c();
            }
            Kind::Ctr(aes) => {
                let mut seed = [0u8; 48];
                block_cipher_df(aes, &[entropy, addtl], &mut seed[..sl]);
                self.ctr_update(&seed[..sl]);
                seed.zeroize();
            }
        }
        self.reseed_counter = 1;
    }

    /// Generate (§10.1.1.4 / §10.1.2.5 / §10.2.1.5.2) `out.len()`
    /// bytes with additional input. The caller enforces the request
    /// size and reseed interval.
    pub fn generate(&mut self, addtl: &[u8], out: &mut [u8]) {
        match self.mech.kind() {
            Kind::Hmac(h) => self.hmac_generate(h, addtl, out),
            Kind::Hash(h) => self.hash_generate(h, addtl, out),
            Kind::Ctr(aes) => self.ctr_generate(aes, addtl, out),
        }
        self.reseed_counter += 1;
    }

    // ── HMAC_DRBG (§10.1.2) ──────────────────────────────────────────

    /// HMAC_DRBG_Update (§10.1.2.2) with `provided_data` the
    /// concatenation of `data`.
    fn hmac_update(&mut self, data: &[&[u8]]) {
        let Kind::Hmac(h) = self.mech.kind() else {
            return;
        };
        let n = h.out();
        let empty = data.iter().all(|d| d.is_empty());
        let mut k = [0u8; MAX_OUT];
        for round in [0x00u8, 0x01] {
            let mut parts: [&[u8]; 6] = [&[]; 6];
            let v = self.a;
            parts[0] = &v[..n];
            parts[1] = core::slice::from_ref(&round);
            let m = data.len().min(4);
            parts[2..2 + m].copy_from_slice(&data[..m]);
            h.hmac(&self.b[..n], &parts[..2 + m], &mut k);
            self.b[..n].copy_from_slice(&k[..n]);
            let v = self.a;
            h.hmac(&self.b[..n], &[&v[..n]], &mut self.a);
            if empty {
                break;
            }
        }
        k.zeroize();
    }

    fn hmac_generate(&mut self, h: Hash, addtl: &[u8], out: &mut [u8]) {
        let n = h.out();
        if !addtl.is_empty() {
            self.hmac_update(&[addtl]);
        }
        for chunk in out.chunks_mut(n) {
            let v = self.a;
            h.hmac(&self.b[..n], &[&v[..n]], &mut self.a);
            chunk.copy_from_slice(&self.a[..chunk.len()]);
        }
        self.hmac_update(&[addtl]);
    }

    // ── Hash_DRBG (§10.1.1) ──────────────────────────────────────────

    /// `C = Hash_df(0x00 ‖ V, seedlen)`.
    fn hash_derive_c(&mut self) {
        let Kind::Hash(h) = self.mech.kind() else {
            return;
        };
        let sl = self.mech.seedlen();
        let v = self.a;
        hash_df(h, &[&[0x00], &v[..sl]], &mut self.b[..sl]);
    }

    fn hash_generate(&mut self, h: Hash, addtl: &[u8], out: &mut [u8]) {
        let sl = self.mech.seedlen();
        let n = h.out();
        let mut w = [0u8; MAX_OUT];
        if !addtl.is_empty() {
            let v = self.a;
            h.digest(&[&[0x02], &v[..sl], addtl], &mut w);
            add_be(&mut self.a[..sl], &w[..n]);
        }
        // Hashgen (§10.1.1.4): hash successive values of `data = V`.
        let mut data = [0u8; MAX_SEEDLEN];
        data[..sl].copy_from_slice(&self.a[..sl]);
        for chunk in out.chunks_mut(n) {
            h.digest(&[&data[..sl]], &mut w);
            chunk.copy_from_slice(&w[..chunk.len()]);
            add_be(&mut data[..sl], &[1]);
        }
        data.zeroize();
        // V = (V + H + C + reseed_counter) mod 2^seedlen.
        let v = self.a;
        h.digest(&[&[0x03], &v[..sl]], &mut w);
        let c = self.b;
        add_be(&mut self.a[..sl], &w[..n]);
        add_be(&mut self.a[..sl], &c[..sl]);
        add_be(&mut self.a[..sl], &self.reseed_counter.to_be_bytes());
        w.zeroize();
    }

    // ── CTR_DRBG with derivation function (§10.2.1) ──────────────────

    fn ctr_aes(&self) -> Aes {
        match self.mech.kind() {
            Kind::Ctr(aes) => aes,
            _ => Aes::K128,
        }
    }

    /// CTR_DRBG_Update (§10.2.1.2): `provided_data` is `seedlen` bytes.
    /// `temp` is the CTR keystream of `V + 1, V + 2, …` under `Key`.
    fn ctr_update(&mut self, provided: &[u8]) {
        let aes = self.ctr_aes();
        let kl = aes.keylen();
        let sl = self.mech.seedlen();
        let nb = sl.div_ceil(16);
        let mut temp = [0u8; 48];
        let mut ctr = [0u8; 16];
        ctr.copy_from_slice(&self.a[..16]);
        add_be(&mut ctr, &[1]);
        aes.cipher(&self.b, false)
            .ctr128(&mut ctr, &mut temp[..nb * 16]);
        for (t, p) in temp[..sl].iter_mut().zip(provided) {
            *t ^= p;
        }
        self.b[..kl].copy_from_slice(&temp[..kl]);
        self.a[..16].copy_from_slice(&temp[kl..kl + 16]);
        ctr.zeroize();
        temp.zeroize();
    }

    fn ctr_generate(&mut self, aes: Aes, addtl: &[u8], out: &mut [u8]) {
        let sl = self.mech.seedlen();
        let mut adf = [0u8; 48];
        if !addtl.is_empty() {
            block_cipher_df(aes, &[addtl], &mut adf[..sl]);
            self.ctr_update(&adf[..sl]);
        }
        // §10.2.1.5.2 step 4: `V = V + 1; output E(Key, V)` per block,
        // i.e. the CTR keystream from `V + 1`, after which `V` has moved
        // by the blocks used (a partial last block included).
        let mut ctr = [0u8; 16];
        ctr.copy_from_slice(&self.a[..16]);
        add_be(&mut ctr, &[1]);
        out.fill(0);
        aes.cipher(&self.b, true).ctr128(&mut ctr, out);
        add_be(
            &mut self.a[..16],
            &(out.len().div_ceil(16) as u64).to_be_bytes(),
        );
        ctr.zeroize();
        self.ctr_update(&adf[..sl]);
        adf.zeroize();
    }
}

/// Hash_df (§10.3.1): `out.len()` bytes derived from the concatenation
/// of `input`.
fn hash_df(h: Hash, input: &[&[u8]], out: &mut [u8]) {
    let n = h.out();
    let bits = ((out.len() * 8) as u32).to_be_bytes();
    let mut counter = 1u8;
    let mut buf = [0u8; MAX_OUT];
    let m = input.len().min(6);
    for chunk in out.chunks_mut(n) {
        let c = [counter];
        let mut parts: [&[u8]; 8] = [&[]; 8];
        parts[0] = &c;
        parts[1] = &bits;
        parts[2..2 + m].copy_from_slice(&input[..m]);
        h.digest(&parts[..2 + m], &mut buf);
        chunk.copy_from_slice(&buf[..chunk.len()]);
        counter = counter.wrapping_add(1);
    }
    buf.zeroize();
}

/// Block_Cipher_df (§10.3.2): `out.len()` bytes (at most 48) derived
/// from the concatenation of `input`. Each BCC (§10.3.3) is a CBC-MAC
/// under the fixed key `00 01 … 1F` (truncated to the key length).
fn block_cipher_df(aes: Aes, input: &[&[u8]], out: &mut [u8]) {
    let kl = aes.keylen();
    let l: usize = input.iter().map(|p| p.len()).sum();
    // S = L ‖ N ‖ input ‖ 0x80, zero-padded to a block multiple; each
    // BCC input is IV ‖ S with the 16-byte IV = i ‖ 0^96.
    let s_len = (8 + l + 1).div_ceil(16) * 16;
    let mut data = alloc::vec![0u8; 16 + s_len];
    data[16..20].copy_from_slice(&(l as u32).to_be_bytes());
    data[20..24].copy_from_slice(&(out.len() as u32).to_be_bytes());
    let mut pos = 24;
    for p in input {
        data[pos..pos + p.len()].copy_from_slice(p);
        pos += p.len();
    }
    data[pos] = 0x80;
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut temp = [0u8; 48];
    let bcc = aes.cipher(&k, false);
    let mut i = 0u32;
    while (i as usize) * 16 < kl + 16 {
        data[..4].copy_from_slice(&i.to_be_bytes());
        let mut chain = [0u8; 16];
        bcc.cbcmac_blocks(&mut chain, &data);
        temp[i as usize * 16..i as usize * 16 + 16].copy_from_slice(&chain);
        chain.zeroize();
        i += 1;
    }
    drop(bcc);
    k[..kl].copy_from_slice(&temp[..kl]);
    let mut x = [0u8; 16];
    x.copy_from_slice(&temp[kl..kl + 16]);
    let c = aes.cipher(&k, false);
    for chunk in out.chunks_mut(16) {
        c.encrypt_block(&mut x);
        chunk.copy_from_slice(&x[..chunk.len()]);
    }
    data.zeroize();
    k.zeroize();
    temp.zeroize();
    x.zeroize();
}

/// Kernel tests: CTR_DRBG on the CPU engines against the portable AES.
/// (The NIST CAVP vectors run in the host unit tests and, per driver,
/// in `api::drbg`'s registration self-test.)
pub mod kernel_tests {
    use super::{Drbg, Mech};
    use alloc::vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// One instance's outputs over requests that cross the bit-sliced
    /// and AES-NI interleave widths, the 8 KiB section size and SP
    /// 800-90A's 64 KiB request, with and without additional input.
    fn transcript(mech: Mech, seed: &[u8]) -> alloc::vec::Vec<u8> {
        let mut d = Drbg::instantiate(mech, seed, b"narf ctr_drbg");
        let mut all = alloc::vec::Vec::new();
        for (i, len) in [1usize, 15, 16, 17, 64, 127, 128, 129, 4096, 8193, 65536]
            .into_iter()
            .enumerate()
        {
            let mut out = vec![0u8; len];
            let addtl = [i as u8; 21];
            d.generate(if i % 2 == 0 { &addtl[..] } else { &[] }, &mut out);
            if i == 5 {
                d.reseed(&seed[..32], b"reseed");
            }
            all.extend_from_slice(&out);
        }
        all
    }

    /// CTR_DRBG-AES-128/192/256 through instantiate, reseed and
    /// generate gives the same bytes on the library's CPU AES as on the
    /// portable cipher.
    pub(crate) fn ctr_cpu_matches_portable() -> Result<(), &'static str> {
        let seed: alloc::vec::Vec<u8> = (0..48u32)
            .map(|i| (i.wrapping_mul(0x9e37_79b9) >> 13) as u8)
            .collect();
        for mech in [Mech::CtrAes128, Mech::CtrAes192, Mech::CtrAes256] {
            let fast = transcript(mech, &seed);
            crate::simd::force_portable_for_test(true);
            let slow = transcript(mech, &seed);
            crate::simd::force_portable_for_test(false);
            if fast != slow {
                return Err("CTR_DRBG: CPU AES differs from the portable cipher");
            }
        }
        Ok(())
    }

    fn smoke_drbg_ctr_cpu_matches_portable() -> TestResult {
        match ctr_cpu_matches_portable() {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("crypto/drbg", smoke_drbg_ctr_cpu_matches_portable);
}

#[cfg(test)]
#[path = "drbg_tests.rs"]
mod tests;
