// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AES-GCM and GMAC (NIST SP 800-38D) with a 96-bit nonce and a 128-bit
//! tag, for 802.11 GCMP-128/256 (IEEE 802.11-2020 §12.5.5) and
//! BIP-GMAC-128/256 (§12.5.4): a 128- or 256-bit key selects the variant.
//!
//! The block cipher and GHASH are the RustCrypto `aes` / `polyval` backends
//! behind `aes-gcm`. Both are constant-time in this build: `aes` is the
//! fixsliced (fully bitsliced, no lookup tables) software implementation,
//! pinned by `--cfg aes_force_soft` on x86_64 and the default (no
//! `aes_armv8`) on aarch64; `polyval` is BearSSL's `ghash_ctmul64`
//! carry-less multiply with no secret-indexed table, pinned by
//! `--cfg polyval_force_soft` on x86_64 and the default (no
//! `polyval_armv8`) on aarch64. Tag comparison is `subtle::ConstantTimeEq`.
//!
//! Callers own nonce uniqueness (the 48-bit PN/IPN) and commit replay
//! state only after `open` / a GMAC comparison succeeds.

use aes_gcm::aead::{generic_array::GenericArray, AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use alloc::boxed::Box;
use subtle::ConstantTimeEq;

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The key is neither 16 nor 32 octets.
    Key,
    /// The message exceeds the GCM length bound.
    Length,
    Authentication,
}

/// Boxed: the expanded key schedules differ in size.
enum Cipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
}
impl Cipher {
    fn new(key: &[u8]) -> Result<Self, Error> {
        match key.len() {
            16 => Ok(Self::Aes128(Box::new(Aes128Gcm::new(
                GenericArray::from_slice(key),
            )))),
            32 => Ok(Self::Aes256(Box::new(Aes256Gcm::new(
                GenericArray::from_slice(key),
            )))),
            _ => Err(Error::Key),
        }
    }
    fn seal(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        body: &mut [u8],
    ) -> Result<[u8; TAG_LEN], Error> {
        let nonce = GenericArray::from_slice(nonce);
        let tag = match self {
            Self::Aes128(cipher) => cipher.encrypt_in_place_detached(nonce, aad, body),
            Self::Aes256(cipher) => cipher.encrypt_in_place_detached(nonce, aad, body),
        }
        .map_err(|_| Error::Length)?;
        Ok(tag.into())
    }
    fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        body: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), Error> {
        let nonce = GenericArray::from_slice(nonce);
        let tag = GenericArray::from_slice(tag);
        // aes-gcm compares the tag over the ciphertext (constant time)
        // before it applies the keystream: a failure leaves `body` as is.
        match self {
            Self::Aes128(cipher) => cipher.decrypt_in_place_detached(nonce, aad, body, tag),
            Self::Aes256(cipher) => cipher.decrypt_in_place_detached(nonce, aad, body, tag),
        }
        .map_err(|_| Error::Authentication)
    }
}

/// Encrypt `body` in place and return the detached tag. A nonce must never
/// be reused with the same key.
pub fn seal(
    key: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
) -> Result<[u8; TAG_LEN], Error> {
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
    if matches!(key.len(), 16 | 32) {
        if let Some(tag) = crate::arch::x86_64::gcm_seal(key, nonce, aad, body) {
            return Ok(tag);
        }
    }
    #[cfg(target_arch = "aarch64")]
    if let Some(k) = crate::arch::aarch64::GcmKey::new(key) {
        return k.seal(nonce, aad, body);
    }
    Cipher::new(key)?.seal(nonce, aad, body)
}

/// Authenticate and decrypt in place. Every error leaves `body` unchanged.
pub fn open(
    key: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), Error> {
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
    if matches!(key.len(), 16 | 32) {
        if let Some(ok) = crate::arch::x86_64::gcm_open(key, nonce, aad, body, tag) {
            return if ok {
                Ok(())
            } else {
                Err(Error::Authentication)
            };
        }
    }
    #[cfg(target_arch = "aarch64")]
    if let Some(k) = crate::arch::aarch64::GcmKey::new(key) {
        return k.open(nonce, aad, body, tag);
    }
    Cipher::new(key)?.open(nonce, aad, body, tag)
}

/// GMAC: GCM over `aad` with an empty plaintext (SP 800-38D §3).
pub fn gmac(key: &[u8], nonce: &[u8; NONCE_LEN], aad: &[u8]) -> Result<[u8; TAG_LEN], Error> {
    seal(key, nonce, aad, &mut [])
}

/// Linux `crypto_gcm_check_authsize`: a GCM tag is 4, 8 or 12..=16 octets.
pub const fn authsize_ok(len: usize) -> bool {
    matches!(len, 4 | 8 | 12..=16)
}

/// The raw block cipher, for the hash subkey and `E(K, J0)` of a truncated
/// tag check.
enum BlockCipher {
    Aes128(Box<aes::Aes128>),
    Aes256(Box<aes::Aes256>),
}
impl BlockCipher {
    fn encrypt(&self, block: &mut [u8; 16]) {
        use aes::cipher::BlockEncrypt;
        let b = GenericArray::from_mut_slice(block);
        match self {
            Self::Aes128(c) => c.encrypt_block(b),
            Self::Aes256(c) => c.encrypt_block(b),
        }
    }
}

/// An expanded AES-GCM key with a fixed tag length: Linux
/// `crypto_alloc_aead("gcm(aes)")` + `crypto_aead_setkey` +
/// `crypto_aead_setauthsize` (MACsec `macsec_alloc_tfm`). The tag is the
/// leftmost `tag_len` octets of the full GCM tag (SP 800-38D §5.2.1.2).
/// The key schedules are zeroed on drop; `Debug` prints only the lengths.
pub struct Key {
    cipher: Cipher,
    block: BlockCipher,
    tag_len: usize,
    /// The raw key, for the CPU fast path (which expands it per call).
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
    raw: zeroize::Zeroizing<alloc::vec::Vec<u8>>,
    /// The arm64 path (Crypto Extensions + `PMULL`, or NEON without
    /// them), unless the NEON paths are hidden.
    #[cfg(target_arch = "aarch64")]
    ce: Option<crate::arch::aarch64::GcmKey>,
}
impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let bits = match self.block {
            BlockCipher::Aes128(_) => 128,
            BlockCipher::Aes256(_) => 256,
        };
        f.debug_struct("gcm::Key")
            .field("bits", &bits)
            .field("tag_len", &self.tag_len)
            .finish_non_exhaustive()
    }
}
impl Key {
    /// `Error::Key` for a key that is neither 16 nor 32 octets, and for a
    /// tag length [`authsize_ok`] refuses (Linux: `-EINVAL` from
    /// `crypto_aead_setkey` / `crypto_aead_setauthsize`).
    pub fn new(key: &[u8], tag_len: usize) -> Result<Self, Error> {
        use aes::cipher::KeyInit as _;
        if !authsize_ok(tag_len) {
            return Err(Error::Key);
        }
        let block = match key.len() {
            16 => BlockCipher::Aes128(Box::new(aes::Aes128::new(GenericArray::from_slice(key)))),
            32 => BlockCipher::Aes256(Box::new(aes::Aes256::new(GenericArray::from_slice(key)))),
            _ => return Err(Error::Key),
        };
        Ok(Self {
            cipher: Cipher::new(key)?,
            block,
            tag_len,
            #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
            raw: zeroize::Zeroizing::new(key.to_vec()),
            #[cfg(target_arch = "aarch64")]
            ce: crate::arch::aarch64::GcmKey::new(key),
        })
    }
    pub fn tag_len(&self) -> usize {
        self.tag_len
    }
    /// Encrypt `body` in place and write the `tag_len`-octet tag to `tag`
    /// (which must be that long). With an empty `body` this is GMAC.
    pub fn seal(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        body: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        if tag.len() != self.tag_len {
            return Err(Error::Length);
        }
        #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
        if let Some(full) = crate::arch::x86_64::gcm_seal(&self.raw, nonce, aad, body) {
            tag.copy_from_slice(&full[..self.tag_len]);
            return Ok(());
        }
        #[cfg(target_arch = "aarch64")]
        if let Some(ce) = &self.ce {
            let full = ce.seal(nonce, aad, body)?;
            tag.copy_from_slice(&full[..self.tag_len]);
            return Ok(());
        }
        let full = self.cipher.seal(nonce, aad, body)?;
        tag.copy_from_slice(&full[..self.tag_len]);
        Ok(())
    }
    /// Authenticate (constant-time compare of the truncated tag) and
    /// decrypt `body` in place. Every error leaves `body` unchanged.
    pub fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        body: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        if tag.len() != self.tag_len {
            return Err(Error::Authentication);
        }
        #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
        if let Some(ok) = crate::arch::x86_64::gcm_open(&self.raw, nonce, aad, body, tag) {
            return if ok {
                Ok(())
            } else {
                Err(Error::Authentication)
            };
        }
        #[cfg(target_arch = "aarch64")]
        if let Some(ce) = &self.ce {
            return ce.open(nonce, aad, body, tag);
        }
        if self.tag_len == TAG_LEN {
            let full: &[u8; TAG_LEN] = tag.try_into().map_err(|_| Error::Authentication)?;
            return self.cipher.open(nonce, aad, body, full);
        }
        let expected = zeroize::Zeroizing::new(self.tag_over(nonce, aad, body)?);
        if !bool::from(expected[..self.tag_len].ct_eq(tag)) {
            return Err(Error::Authentication);
        }
        // GCM encryption and decryption apply the same CTR keystream
        // (from inc32(J0)); the tag `seal` computes is discarded.
        self.cipher.seal(nonce, aad, body).map(|_| ())
    }
    /// The full GCM tag of ciphertext `ct` under `aad` (SP 800-38D
    /// Algorithm 5 steps 1, 5-6): `GHASH_H(A || C || len) xor E(K, J0)`.
    fn tag_over(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<[u8; TAG_LEN], Error> {
        use ghash::universal_hash::{KeyInit as _, UniversalHash as _};
        // SP 800-38D §5.2.1.1 bounds (aes-gcm's `A_MAX` / `C_MAX`).
        if aad.len() as u64 > (1 << 61) - 1 || ct.len() as u64 > (1 << 36) {
            return Err(Error::Length);
        }
        let mut h = zeroize::Zeroizing::new([0u8; 16]);
        self.block.encrypt(&mut h);
        let mut j0 = zeroize::Zeroizing::new([0u8; 16]);
        j0[..NONCE_LEN].copy_from_slice(nonce);
        j0[15] = 1;
        self.block.encrypt(&mut j0);
        let mut ghash = ghash::GHash::new(GenericArray::from_slice(&h[..]));
        ghash.update_padded(aad);
        ghash.update_padded(ct);
        let mut lens = ghash::Block::default();
        lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        lens[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
        ghash.update(&[lens]);
        let s = ghash.finalize();
        let mut tag = [0u8; TAG_LEN];
        for (i, out) in tag.iter_mut().enumerate() {
            *out = s[i] ^ j0[i];
        }
        Ok(tag)
    }
}

/// Check a received GMAC in constant time.
pub fn gmac_verify(
    key: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    mic: &[u8; TAG_LEN],
) -> Result<(), Error> {
    let expected = gmac(key, nonce, aad)?;
    if bool::from(expected.ct_eq(mic)) {
        Ok(())
    } else {
        Err(Error::Authentication)
    }
}

#[path = "gcm_tests.rs"]
mod tests;
