// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2015, Google, Inc.
// Copyright 2015, 2019 Google LLC
// Copyright 2019 Google LLC
// Linux sources for portions of this file:
// - fs/crypto/hkdf.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/hkdf.c
//   Original authors: Google LLC
// - fs/crypto/fscrypt_private.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/fscrypt_private.h
//   Original authors: Michael Halcrow, Ildar Muslukhov, Uday Savagaonkar; Google, Inc.
// - fs/crypto/keysetup_v1.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/keysetup_v1.c
//   Original authors: Google LLC
// - fs/crypto/keysetup.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/keysetup.c
//   Original authors: Michael Halcrow, Ildar Muslukhov, Uday Savagaonkar; Google, Inc.
// Related Linux source (v7.3-rc4): lib/siphash.c, Documentation/filesystems/fscrypt.rst,
// RFC 5869, the SipHash paper (Aumasson, Bernstein).
// Modified for NARF, 2026-12-15. The HKDF use (zero salt, `"fscrypt\0"` info prefix, the
// `HKDF_CONTEXT_*` bytes), the v1 AES-128-ECB derivation and the SipHash
// key derivations follow those files; HKDF and SipHash are implemented
// here from RFC 5869 and the SipHash paper.
// Linux kernel credits: see LICENSES.md.

//! fscrypt key derivation.
//!
//! - v2 policies: HKDF-SHA512 (RFC 5869) with the master key as input
//!   keying material and no salt; every derived key's info string is
//!   `"fscrypt\0" ‖ context byte ‖ info` (fscrypt.rst "Key derivation
//!   function"; the context bytes are [`ctx`]). HMAC-SHA512 comes from the
//!   crypto API by name, so a SHA-512 CPU or engine implementation serves it.
//! - v1 policies: the master key encrypted with AES-128-ECB under the
//!   file's 16-byte nonce, truncated to the mode's key size.
//! - SipHash-2-4 (Aumasson & Bernstein, "SipHash: a fast short-input
//!   PRF"), keyed with derived keys, for IV_INO_LBLK_32 inode hashing and
//!   the casefolded-directory dirhash.

use alloc::vec::Vec;

use narf_crypto::api::{self, HashTfm};
use zeroize::Zeroizing;

use crate::FsError;

/// HKDF context bytes (`HKDF_CONTEXT_*`).
pub mod ctx {
    /// Key identifier of a raw master key; info empty.
    pub const KEY_IDENTIFIER: u8 = 1;
    /// Per-file encryption key; info is the file nonce.
    pub const PER_FILE_ENC_KEY: u8 = 2;
    /// DIRECT_KEY per-mode key; info is the mode number.
    pub const DIRECT_KEY: u8 = 3;
    /// IV_INO_LBLK_64 per-mode key; info is mode number ‖ fs UUID.
    pub const IV_INO_LBLK_64_KEY: u8 = 4;
    /// Dirhash SipHash key; info is the file nonce.
    pub const DIRHASH_KEY: u8 = 5;
    /// IV_INO_LBLK_32 per-mode key; info is mode number ‖ fs UUID.
    pub const IV_INO_LBLK_32_KEY: u8 = 6;
    /// IV_INO_LBLK_32 inode-number hash key; info empty.
    pub const INODE_HASH_KEY: u8 = 7;
    /// Key identifier of a hardware-wrapped master key, from its software
    /// secret; info empty.
    pub const KEY_IDENTIFIER_FOR_HW_WRAPPED_KEY: u8 = 8;
}

/// Map a crypto-API failure to the errno a filesystem caller sees.
pub(crate) fn crypto_err(e: api::CryptoError) -> FsError {
    match e {
        api::CryptoError::NotFound => FsError::OperationNotSupported,
        api::CryptoError::Hardware => FsError::Io(narf_block::BlockError::IOError),
        _ => FsError::InvalidData,
    }
}

/// An HKDF-SHA512 instance after Extract: an HMAC-SHA512 handle keyed with
/// the pseudorandom key, ready for any number of Expands.
pub struct Hkdf {
    prk: HashTfm,
}

impl core::fmt::Debug for Hkdf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hkdf").finish_non_exhaustive()
    }
}

const HASH_LEN: usize = 64;

impl Hkdf {
    /// HKDF-Extract(salt = 64 zero bytes, IKM = `master`).
    pub fn new(master: &[u8]) -> Result<Self, FsError> {
        let mut extract = api::alloc_hash("hmac(sha512)").map_err(crypto_err)?;
        extract.setkey(&[0u8; HASH_LEN]).map_err(crypto_err)?;
        let prk = Zeroizing::new(extract.digest_sync(master).map_err(crypto_err)?);
        let mut tfm = api::alloc_hash("hmac(sha512)").map_err(crypto_err)?;
        tfm.setkey(&prk).map_err(crypto_err)?;
        Ok(Self { prk: tfm })
    }

    /// HKDF-Expand with info `"fscrypt\0" ‖ context ‖ info`, filling `out`.
    pub fn expand(&self, context: u8, info: &[u8], out: &mut [u8]) -> Result<(), FsError> {
        let mut prev: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        let mut counter = 1u8;
        let mut done = 0usize;
        while done < out.len() {
            let mut msg = Zeroizing::new(Vec::with_capacity(prev.len() + 10 + info.len()));
            msg.extend_from_slice(&prev);
            msg.extend_from_slice(b"fscrypt\0");
            msg.push(context);
            msg.extend_from_slice(info);
            msg.push(counter);
            prev = Zeroizing::new(self.prk.digest_sync(&msg).map_err(crypto_err)?);
            let n = (out.len() - done).min(HASH_LEN);
            out[done..done + n].copy_from_slice(&prev[..n]);
            done += n;
            counter = counter.wrapping_add(1);
        }
        Ok(())
    }

    /// A derived SipHash key (`fscrypt_derive_siphash_key`): 16 bytes read
    /// as two little-endian words.
    pub fn siphash_key(&self, context: u8, info: &[u8]) -> Result<SipKey, FsError> {
        let mut raw = Zeroizing::new([0u8; 16]);
        self.expand(context, info, &mut raw[..])?;
        Ok(SipKey::from_bytes(&raw))
    }
}

/// The v2 key identifier of a raw master key (fscrypt.rst "Key
/// identifiers").
pub fn key_identifier(hkdf: &Hkdf) -> Result<[u8; 16], FsError> {
    let mut id = [0u8; 16];
    hkdf.expand(ctx::KEY_IDENTIFIER, &[], &mut id)?;
    Ok(id)
}

/// The key identifier of a hardware-wrapped key, from the HKDF its
/// software secret keys.
pub fn key_identifier_for_hw_wrapped(hkdf: &Hkdf) -> Result<[u8; 16], FsError> {
    let mut id = [0u8; 16];
    hkdf.expand(ctx::KEY_IDENTIFIER_FOR_HW_WRAPPED_KEY, &[], &mut id)?;
    Ok(id)
}

/// The v1 KDF: AES-128-ECB of the first `out.len()` bytes of `master`
/// under the 16-byte `nonce`.
pub fn v1_derive(master: &[u8], nonce: &[u8; 16], out: &mut [u8]) -> Result<(), FsError> {
    if out.len() % 16 != 0 || master.len() < out.len() {
        return Err(FsError::InvalidData);
    }
    let mut ecb = api::alloc_skcipher("ecb(aes)").map_err(crypto_err)?;
    ecb.setkey(nonce).map_err(crypto_err)?;
    let derived = Zeroizing::new(
        ecb.encrypt_sync(&[], &master[..out.len()])
            .map_err(crypto_err)?,
    );
    out.copy_from_slice(&derived);
    Ok(())
}

/// A SipHash-2-4 key (`siphash_key_t`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SipKey(pub [u64; 2]);

impl core::fmt::Debug for SipKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SipKey(..)")
    }
}

impl SipKey {
    pub fn from_bytes(raw: &[u8; 16]) -> Self {
        Self([
            u64::from_le_bytes(raw[..8].try_into().unwrap()),
            u64::from_le_bytes(raw[8..].try_into().unwrap()),
        ])
    }
}

impl zeroize::Zeroize for SipKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// SipHash-2-4 of `data` under `key`.
pub fn siphash24(key: &SipKey, data: &[u8]) -> u64 {
    let (k0, k1) = (key.0[0], key.0[1]);
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let m = u64::from_le_bytes(c.try_into().unwrap());
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    let mut last = (data.len() as u64 & 0xff) << 56;
    for (i, &b) in chunks.remainder().iter().enumerate() {
        last |= u64::from(b) << (8 * i);
    }
    v[3] ^= last;
    round(&mut v);
    round(&mut v);
    v[0] ^= last;
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}
