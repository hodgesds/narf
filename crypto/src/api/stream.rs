// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v6.12): crypto/ahash.c, crypto/hmac.c,
// crypto/cmac.c, crypto/xcbc.c, crypto/ccm.c (cbcmac), crypto/nhpoly1305.c,
// crypto/algif_hash.c.
// Linux kernel credits: see LICENSES.md.

//! Digests fed in pieces: `crypto_ahash_init`, `_update` and `_final`, and
//! with `Clone` `_export` and `_import`.
//!
//! [`super::HashImpl`] digests a whole message at once. [`HashStream`] keeps
//! only the running state between pieces, on the library code of the hash
//! (which takes this CPU's fast path by itself), so its result is that of
//! every implementation registered under the name. Every name that a hash can
//! be registered under has one: `testmgr` has vectors for those names alone.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use aes::cipher::generic_array::GenericArray;
use ghash::universal_hash::{KeyInit as _, UniversalHash};
use sha2::Digest;
use zeroize::Zeroizing;

use super::{AlgInfo, CipherKey, CryptoError, HashTfm, Imp, Kind};
use crate::adiantum::{absorb_nh, nh_dispatch, NHPOLY1305_KEY_LEN, NH_CHUNK, NH_KEY_WORDS};
use crate::blake2::{Blake2b, Blake2s};
use crate::poly1305::Poly1305;
use crate::sha3::Keccak;
use crate::{md5::Md5, pbkdf2_sha1::Sha1, sha256::Sha256, sha512::Sha512};

/// An expanded key of a block cipher, which wipes itself.
struct BlockKey(Box<dyn CipherKey>);

/// `cbcmac(<cipher>)`, and `cmac(<cipher>)` (SP 800-38B) and `xcbc(<cipher>)`
/// (RFC 3566) on it, over the blocks seen so far.
#[derive(Clone)]
struct BlockMac {
    key: Arc<BlockKey>,
    /// The cipher's block size, at most 16. Of the arrays below the rest is 0.
    bs: usize,
    /// What a whole last block is whitened with, and a padded one. CBC-MAC does
    /// neither.
    whiten: Option<Zeroizing<[[u8; 16]; 2]>>,
    chain: Zeroizing<[u8; 16]>,
    /// The latest block, held back because the last one is whitened.
    last: Zeroizing<[u8; 16]>,
    len: usize,
}

fn xor(to: &mut [u8; 16], with: &[u8; 16]) {
    to.iter_mut().zip(with).for_each(|(a, b)| *a ^= b);
}

impl BlockMac {
    /// The MAC `name` at its start. [`CryptoError::NotFound`] if it is none.
    fn new(name: &str, key: &[u8]) -> Result<Self, CryptoError> {
        let (mode, cipher) = name
            .strip_suffix(')')
            .and_then(|name| name.split_once('('))
            .filter(|(mode, _)| matches!(*mode, "cbcmac" | "cmac" | "xcbc"))
            .ok_or(CryptoError::NotFound)?;
        let entry = super::lookup(cipher, Kind::Cipher)?;
        let bs = entry.info.block_size;
        let Imp::Cipher(cipher) = &entry.imp else {
            return Err(CryptoError::NotFound);
        };
        if !(1..=16).contains(&bs) || (mode == "xcbc" && bs != 16) {
            return Err(CryptoError::NotFound);
        }
        let mut expanded = cipher.expand(key)?;
        let mut whiten = Zeroizing::new([[0u8; 16]; 2]);
        match mode {
            "cmac" => {
                let mut l = Zeroizing::new([0u8; 16]);
                expanded.encrypt(&mut l[..bs]);
                let whole = super::templates_sym::dbl(&l[..bs]);
                let padded = super::templates_sym::dbl(&whole);
                whiten[0][..bs].copy_from_slice(&whole);
                whiten[1][..bs].copy_from_slice(&padded);
            }
            "xcbc" => {
                let mut keys = Zeroizing::new([[1u8; 16], [2u8; 16], [3u8; 16]]);
                keys.iter_mut().for_each(|key| expanded.encrypt(key));
                expanded = cipher.expand(&keys[0])?;
                whiten.copy_from_slice(&keys[1..]);
            }
            _ => {}
        }
        Ok(Self {
            key: Arc::new(BlockKey(expanded)),
            bs,
            whiten: (mode != "cbcmac").then_some(whiten),
            chain: Zeroizing::new([0u8; 16]),
            last: Zeroizing::new([0u8; 16]),
            len: 0,
        })
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.len == self.bs {
                xor(&mut self.chain, &self.last);
                self.key.0.encrypt(&mut self.chain[..self.bs]);
                self.len = 0;
            }
            let take = (self.bs - self.len).min(data.len());
            self.last[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
        }
    }

    fn finish(&self) -> Vec<u8> {
        let mut out = self.chain.clone();
        let mut last = Zeroizing::new([0u8; 16]);
        last[..self.len].copy_from_slice(&self.last[..self.len]);
        match self.whiten.as_deref() {
            // Nothing at all gives the zero block.
            None if self.len == 0 => return out[..self.bs].to_vec(),
            None => {}
            Some([whole, _]) if self.len == self.bs => xor(&mut last, whole),
            Some([_, padded]) => {
                last[self.len] = 0x80;
                xor(&mut last, padded);
            }
        }
        xor(&mut out, &last);
        self.key.0.encrypt(&mut out[..self.bs]);
        out[..self.bs].to_vec()
    }
}

/// `ghash` or `polyval` over the blocks seen so far; a partial last one is
/// zero-padded.
#[derive(Clone)]
struct Universal<H> {
    hash: H,
    last: Zeroizing<[u8; 16]>,
    len: usize,
}

impl<H: UniversalHash + Clone> Universal<H> {
    fn new(hash: H) -> Self {
        Self {
            hash,
            last: Zeroizing::new([0u8; 16]),
            len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.len != 0 {
            let take = (16 - self.len).min(data.len());
            self.last[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len < 16 {
                return;
            }
            self.hash.update_padded(&self.last[..]);
        }
        let (blocks, rest) = data.split_at(data.len() - data.len() % 16);
        self.hash.update_padded(blocks);
        self.last[..rest.len()].copy_from_slice(rest);
        self.len = rest.len();
    }

    fn finish(&self) -> Vec<u8> {
        let mut hash = self.hash.clone();
        hash.update_padded(&self.last[..self.len]);
        hash.finalize().to_vec()
    }
}

/// `nhpoly1305` over the chunks seen so far.
#[derive(Clone)]
struct NhPoly {
    key: Arc<Zeroizing<[u32; NH_KEY_WORDS]>>,
    poly: Poly1305,
    /// The latest chunk, [`NH_CHUNK`] bytes of which `len` are filled.
    chunk: Zeroizing<Vec<u8>>,
    len: usize,
}

impl NhPoly {
    fn new(key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != NHPOLY1305_KEY_LEN {
            return Err(CryptoError::BadKey);
        }
        let mut poly = Zeroizing::new([0u8; 32]);
        poly[..16].copy_from_slice(&key[..16]);
        let mut words = Zeroizing::new([0u32; NH_KEY_WORDS]);
        for (word, bytes) in words.iter_mut().zip(key[16..].chunks_exact(4)) {
            *word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
        Ok(Self {
            key: Arc::new(words),
            poly: Poly1305::new(&poly),
            chunk: Zeroizing::new(vec![0u8; NH_CHUNK]),
            len: 0,
        })
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (NH_CHUNK - self.len).min(data.len());
            self.chunk[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len == NH_CHUNK {
                absorb_nh(&mut self.poly, nh_dispatch(&self.key[..], &self.chunk[..]));
                self.len = 0;
            }
        }
    }

    fn finish(&self) -> Vec<u8> {
        let mut poly = self.poly.clone();
        if self.len != 0 {
            let mut last = self.chunk.clone();
            last[self.len..].fill(0);
            let units = self.len.next_multiple_of(16);
            absorb_nh(&mut poly, nh_dispatch(&self.key[..], &last[..units]));
        }
        poly.finalize().to_vec()
    }
}

/// One hash part way through a message.
#[derive(Clone)]
enum Running {
    Md5(Md5),
    Sha1(Sha1),
    Sha224(sha2::Sha224),
    Sha256(Sha256),
    Sha384(sha2::Sha384),
    Sha512(Sha512),
    /// With the digest length, as the next two.
    Sha3(Keccak, usize),
    Blake2b(Blake2b, usize),
    Blake2s(Blake2s, usize),
    Mac(BlockMac),
    Ghash(Universal<ghash::GHash>),
    Polyval(Universal<polyval::Polyval>),
    NhPoly(NhPoly),
    Crc {
        castagnoli: bool,
        crc: u32,
    },
    Null,
}

impl Running {
    /// The unkeyed hash `name` at its start.
    fn new(name: &str) -> Option<Self> {
        let sha3 = |out: usize| Running::Sha3(Keccak::new(200 - 2 * out, 0x06), out);
        Some(match name {
            "md5" => Running::Md5(Md5::new()),
            "sha1" => Running::Sha1(Sha1::new()),
            "sha224" => Running::Sha224(sha2::Sha224::new()),
            "sha256" => Running::Sha256(Sha256::new()),
            "sha384" => Running::Sha384(sha2::Sha384::new()),
            "sha512" => Running::Sha512(Sha512::new()),
            "sha3-224" => sha3(28),
            "sha3-256" => sha3(32),
            "sha3-384" => sha3(48),
            "sha3-512" => sha3(64),
            _ => return None,
        })
    }

    /// A hash that takes a `key` itself, at its start; an optional key that is
    /// not there is empty.
    fn keyed(info: &AlgInfo, key: &[u8]) -> Result<Self, CryptoError> {
        let (name, out) = (info.name.as_str(), info.out_size);
        Ok(match name {
            "digest_null" => Running::Null,
            "crc32" | "crc32c" => {
                let castagnoli = name == "crc32c";
                let crc = match key {
                    [a, b, c, d] => u32::from_le_bytes([*a, *b, *c, *d]),
                    [] if castagnoli => !0,
                    [] => 0,
                    _ => return Err(CryptoError::BadKey),
                };
                Running::Crc { castagnoli, crc }
            }
            "ghash" | "polyval" if key.len() != 16 => return Err(CryptoError::BadKey),
            "ghash" => {
                let hash = ghash::GHash::new(GenericArray::from_slice(key));
                Running::Ghash(Universal::new(hash))
            }
            "polyval" => {
                let hash = polyval::Polyval::new(GenericArray::from_slice(key));
                Running::Polyval(Universal::new(hash))
            }
            "nhpoly1305" => Running::NhPoly(NhPoly::new(key)?),
            _ if name.starts_with("blake2b-") => {
                Running::Blake2b(Blake2b::new_keyed(out, key), out)
            }
            _ if name.starts_with("blake2s-") => {
                Running::Blake2s(Blake2s::new_keyed(out, key), out)
            }
            _ => Running::Mac(BlockMac::new(name, key)?),
        })
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Running::Md5(h) => h.update(data),
            Running::Sha1(h) => h.update(data),
            Running::Sha224(h) => h.update(data),
            Running::Sha256(h) => h.update(data),
            Running::Sha384(h) => h.update(data),
            Running::Sha512(h) => h.update(data),
            Running::Sha3(h, _) => h.absorb(data),
            Running::Blake2b(h, _) => h.update(data),
            Running::Blake2s(h, _) => h.update(data),
            Running::Mac(h) => h.update(data),
            Running::Ghash(h) => h.update(data),
            Running::Polyval(h) => h.update(data),
            Running::NhPoly(h) => h.update(data),
            Running::Crc { castagnoli, crc } => {
                *crc = if *castagnoli {
                    narf_lib::crc32c::crc32c(*crc, data)
                } else {
                    narf_lib::crc32::crc32_le(*crc, data)
                };
            }
            Running::Null => {}
        }
    }

    fn finish(&self) -> Vec<u8> {
        match self {
            Running::Md5(h) => h.clone().finalize().to_vec(),
            Running::Sha1(h) => h.clone().finalize().to_vec(),
            Running::Sha224(h) => h.clone().finalize().to_vec(),
            Running::Sha256(h) => h.clone().finalize().to_vec(),
            Running::Sha384(h) => h.clone().finalize().to_vec(),
            Running::Sha512(h) => h.clone().finalize().to_vec(),
            Running::Sha3(h, out) => {
                let mut digest = vec![0u8; *out];
                h.clone().squeeze(&mut digest);
                digest
            }
            Running::Blake2b(h, out) => {
                let mut digest = vec![0u8; *out];
                h.clone().finalize_into(&mut digest);
                digest
            }
            Running::Blake2s(h, out) => {
                let mut digest = vec![0u8; *out];
                h.clone().finalize_into(&mut digest);
                digest
            }
            Running::Mac(h) => h.finish(),
            Running::Ghash(h) => h.finish(),
            Running::Polyval(h) => h.finish(),
            Running::NhPoly(h) => h.finish(),
            Running::Crc { castagnoli, crc } => {
                let crc = if *castagnoli { !crc } else { *crc };
                crc.to_le_bytes().to_vec()
            }
            Running::Null => Vec::new(),
        }
    }
}

impl Drop for Running {
    /// Leaves nothing of the message or the key in the freed memory.
    fn drop(&mut self) {
        match self {
            // These wipe themselves, or have nothing to wipe.
            Running::Md5(_)
            | Running::Sha3(..)
            | Running::Blake2b(..)
            | Running::Blake2s(..)
            | Running::Mac(_)
            | Running::Ghash(_)
            | Running::Polyval(_)
            | Running::Crc { .. }
            | Running::Null => return,
            Running::Sha1(h) => *h = Sha1::new(),
            Running::Sha224(h) => *h = sha2::Sha224::new(),
            Running::Sha256(h) => *h = Sha256::new(),
            Running::Sha384(h) => *h = sha2::Sha384::new(),
            Running::Sha512(h) => *h = Sha512::new(),
            Running::NhPoly(h) => h.poly = Poly1305::new(&[0u8; 32]),
        }
        // Keeps the stores above.
        core::hint::black_box(&*self);
    }
}

/// A digest or MAC part way through its message. A clone goes on on its own.
#[derive(Clone)]
pub struct HashStream {
    inner: Running,
    /// The outer hash of an HMAC, with its key pad absorbed.
    outer: Option<Running>,
}

impl core::fmt::Debug for HashStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HashStream").finish_non_exhaustive()
    }
}

impl HashStream {
    /// Absorb the next piece (`crypto_ahash_update`).
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// The digest of everything absorbed (`crypto_ahash_final`).
    pub fn finish(&self) -> Vec<u8> {
        let digest = self.inner.finish();
        let Some(outer) = &self.outer else {
            return digest;
        };
        let digest = Zeroizing::new(digest);
        let mut outer = outer.clone();
        outer.update(&digest);
        outer.finish()
    }
}

impl HashTfm {
    /// `crypto_ahash_init`: the start of a digest to be fed in pieces, under
    /// the handle's key.
    pub fn stream(&self) -> Result<HashStream, CryptoError> {
        let info = self.info();
        let key = self.digest_key()?;
        let plain = |inner| HashStream { inner, outer: None };
        if let Some(inner) = Running::new(&info.name) {
            return Ok(plain(inner));
        }
        let hash = info.name.strip_prefix("hmac(");
        let hash = hash.and_then(|name| name.strip_suffix(')'));
        let Some(fresh) = hash.and_then(Running::new) else {
            return Running::keyed(info, key).map(plain);
        };
        let mut block = Zeroizing::new(vec![0u8; info.block_size]);
        if key.len() > block.len() {
            let mut hashed = fresh.clone();
            hashed.update(key);
            let hashed = Zeroizing::new(hashed.finish());
            block[..hashed.len()].copy_from_slice(&hashed);
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let padded = |pad: u8| {
            let bytes: Vec<u8> = block.iter().map(|b| b ^ pad).collect();
            let bytes = Zeroizing::new(bytes);
            let mut hash = fresh.clone();
            hash.update(&bytes);
            hash
        };
        Ok(HashStream {
            inner: padded(0x36),
            outer: Some(padded(0x5c)),
        })
    }
}
