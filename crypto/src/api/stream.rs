// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v6.12): crypto/ahash.c, crypto/hmac.c,
// crypto/cmac.c, crypto/algif_hash.c.
// Linux kernel credits: see LICENSES.md.

//! Digests fed in pieces: `crypto_ahash_init`, `_update` and `_final`, and
//! with `Clone` `_export` and `_import`.
//!
//! [`super::HashImpl`] digests a whole message at once. [`HashStream`] keeps
//! only the running state between pieces, on the library code of the hash
//! (which takes this CPU's fast path by itself), so its result is that of
//! every implementation registered under the name. MD5, SHA-1, SHA-2, the
//! HMACs over them and AES-CMAC have one.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use sha2::Digest;
use zeroize::Zeroizing;

use super::generic::{dbl_be, Aes};
use super::{CryptoError, HashTfm};
use crate::{md5::Md5, pbkdf2_sha1::Sha1, sha256::Sha256, sha512::Sha512};

/// `cmac(aes)` (SP 800-38B) over the blocks seen so far.
#[derive(Clone)]
struct CmacAes {
    aes: Arc<Aes>,
    k_full: Zeroizing<[u8; 16]>,
    k_part: Zeroizing<[u8; 16]>,
    chain: Zeroizing<[u8; 16]>,
    /// The latest block, held back because the last one is whitened.
    last: Zeroizing<[u8; 16]>,
    len: usize,
}

fn xor(to: &mut [u8; 16], with: &[u8; 16]) {
    to.iter_mut().zip(with).for_each(|(a, b)| *a ^= b);
}

impl CmacAes {
    fn new(key: &[u8]) -> Result<Self, CryptoError> {
        let aes = Aes::new(key)?;
        let mut l = Zeroizing::new([0u8; 16]);
        aes.enc(&mut l[..]);
        let k_full = Zeroizing::new(dbl_be(&l));
        let k_part = Zeroizing::new(dbl_be(&k_full));
        Ok(Self {
            aes: Arc::new(aes),
            k_full,
            k_part,
            chain: Zeroizing::new([0u8; 16]),
            last: Zeroizing::new([0u8; 16]),
            len: 0,
        })
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.len == 16 {
                xor(&mut self.chain, &self.last);
                self.aes.enc(&mut self.chain[..]);
                self.len = 0;
            }
            let take = (16 - self.len).min(data.len());
            self.last[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
        }
    }

    fn finish(&self) -> Vec<u8> {
        let mut out = self.chain.clone();
        let mut last = Zeroizing::new([0u8; 16]);
        last[..self.len].copy_from_slice(&self.last[..self.len]);
        let whiten = if self.len == 16 {
            &self.k_full
        } else {
            last[self.len] = 0x80;
            &self.k_part
        };
        xor(&mut out, &last);
        xor(&mut out, whiten);
        self.aes.enc(&mut out[..]);
        out.to_vec()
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
    CmacAes(CmacAes),
}

impl Running {
    /// The unkeyed hash `name` at its start.
    fn new(name: &str) -> Option<Self> {
        Some(match name {
            "md5" => Running::Md5(Md5::new()),
            "sha1" => Running::Sha1(Sha1::new()),
            "sha224" => Running::Sha224(sha2::Sha224::new()),
            "sha256" => Running::Sha256(Sha256::new()),
            "sha384" => Running::Sha384(sha2::Sha384::new()),
            "sha512" => Running::Sha512(Sha512::new()),
            _ => return None,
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
            Running::CmacAes(h) => h.update(data),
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
            Running::CmacAes(h) => h.finish(),
        }
    }
}

impl Drop for Running {
    /// Leaves nothing of the message or the key in the freed memory.
    fn drop(&mut self) {
        match self {
            // These wipe themselves.
            Running::Md5(_) | Running::CmacAes(_) => return,
            Running::Sha1(h) => *h = Sha1::new(),
            Running::Sha224(h) => *h = sha2::Sha224::new(),
            Running::Sha256(h) => *h = Sha256::new(),
            Running::Sha384(h) => *h = sha2::Sha384::new(),
            Running::Sha512(h) => *h = Sha512::new(),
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
    /// the handle's key. `None` for a hash that has no [`HashStream`]; it
    /// takes its message whole ([`HashTfm::digest`]).
    pub fn stream(&self) -> Option<Result<HashStream, CryptoError>> {
        let info = self.info();
        let plain = |inner| HashStream { inner, outer: None };
        if let Some(inner) = Running::new(&info.name) {
            return Some(Ok(plain(inner)));
        }
        if info.name == "cmac(aes)" {
            return Some(match &self.key {
                Some(key) => CmacAes::new(key).map(|mac| plain(Running::CmacAes(mac))),
                None => Err(CryptoError::NoKey),
            });
        }
        let hash = info.name.strip_prefix("hmac(")?.strip_suffix(')')?;
        let fresh = Running::new(hash)?;
        let Some(key) = &self.key else {
            return Some(Err(CryptoError::NoKey));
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
        Some(Ok(HashStream {
            inner: padded(0x36),
            outer: Some(padded(0x5c)),
        }))
    }
}
