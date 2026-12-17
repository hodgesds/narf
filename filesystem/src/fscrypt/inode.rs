// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2015, Google, Inc.
// Copyright (C) 2015, Motorola Mobility
// Copyright 2015, 2019 Google LLC
// Linux sources for portions of this file:
// - fs/crypto/keysetup.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/keysetup.c
//   Original authors: Michael Halcrow, Ildar Muslukhov, Uday Savagaonkar; Google, Inc.
// - fs/crypto/keysetup_v1.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/keysetup_v1.c
//   Original authors: Google LLC
// - fs/crypto/crypto.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/crypto.c
//   Original authors: Michael Halcrow, Uday Savagaonkar, Ildar Muslukhov, Jaegeuk Kim; Google, Inc.; Motorola Mobility
// - fs/crypto/fscrypt_private.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/fscrypt_private.h
//   Original authors: Michael Halcrow, Ildar Muslukhov, Uday Savagaonkar; Google, Inc.
// - fs/crypto/fname.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/fname.c
//   Original authors: Uday Savagaonkar, Jaegeuk Kim; Google, Inc.; Motorola Mobility
// Related Linux source (v7.3-rc4): Documentation/filesystems/fscrypt.rst.
// Modified for NARF, 2026-12-15. The per-inode key selection (per-file, DIRECT_KEY,
// IV_INO_LBLK_64/32), the IV layout (`union fscrypt_iv`,
// `fscrypt_generate_iv`) and the filename padding and encryption follow
// those files.
// Linux kernel credits: see LICENSES.md.

//! Per-inode encryption state (`struct fscrypt_inode_info`): the key an
//! unlocked inode encrypts with, and the contents / filename transforms
//! built on it.
//!
//! [`InodeKey::setup`] chooses the key the way fscrypt.rst describes:
//! a per-file key from the nonce (v1: AES-128-ECB KDF; v2: HKDF context
//! 2), or a key shared per mode for DIRECT_KEY (context 3) and
//! IV_INO_LBLK_64 / _32 (contexts 4 / 6, with the filesystem UUID), and
//! [`InodeKey::iv`] builds the matching IVs: the data-unit index, plus the
//! nonce (DIRECT_KEY), the inode number (IV_INO_LBLK_64) or the SipHash of
//! the inode number (IV_INO_LBLK_32).

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_crypto::api::{self, SkcipherTfm};
use zeroize::Zeroizing;

use super::kdf::{self, crypto_err, SipKey};
use super::keyring::{Keyring, MasterKey};
use super::policy::{flags, mode_info, Context, FsParams, ModeInfo, Policy, NONCE_SIZE};
use crate::FsError;

/// Which transform an inode needs: file contents, or names (directories
/// and symlink targets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InodeKind {
    Regular,
    Directory,
    Symlink,
}

/// An unlocked inode's encryption state.
pub struct InodeKey {
    pub policy: Policy,
    pub nonce: [u8; NONCE_SIZE],
    /// The master key this was set up from (identity for key removal).
    pub master: Arc<MasterKey>,
    mode: &'static ModeInfo,
    tfm: Arc<SkcipherTfm>,
    ino: u64,
    hashed_ino: u32,
    /// log2 of the contents data-unit size.
    pub du_bits: u8,
    /// log2 of the filesystem block size.
    pub block_bits: u8,
    /// Casefolded directories' SipHash key over plaintext names.
    pub dirhash_key: Option<SipKey>,
}

/// `fscrypt_put_encryption_info`: the inode drops its active reference
/// on the master key, which may finish an incomplete removal.
impl Drop for InodeKey {
    fn drop(&mut self) {
        self.master.release_active();
    }
}

impl core::fmt::Debug for InodeKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InodeKey")
            .field("policy", &self.policy)
            .field("mode", &self.mode.friendly_name)
            .field("ino", &self.ino)
            .finish_non_exhaustive()
    }
}

fn keyed_tfm(mode: &ModeInfo, key: &[u8]) -> Result<SkcipherTfm, FsError> {
    let mut tfm = api::alloc_skcipher(mode.cipher).map_err(crypto_err)?;
    tfm.setkey(key).map_err(crypto_err)?;
    Ok(tfm)
}

/// The outcome of [`InodeKey::setup`].
#[derive(Debug)]
pub enum Setup {
    /// The key is present: the inode is unlocked.
    Unlocked(Arc<InodeKey>),
    /// No usable key (absent, removed, or too short): Linux `-ENOKEY`.
    Locked,
}

impl InodeKey {
    /// `fscrypt_setup_encryption_info` for inode `ino` with context `ctx`.
    /// An unsupported policy is `InvalidData` (Linux `-EINVAL`). `uuid` is
    /// the filesystem UUID the IV_INO_LBLK key derivations take.
    pub fn setup(
        keyring: &Keyring,
        ctx: &Context,
        ino: u64,
        kind: InodeKind,
        fs: &FsParams,
        uuid: &[u8; 16],
        need_dirhash_key: bool,
    ) -> Result<Setup, FsError> {
        let policy = ctx.policy;
        if !policy.supported(fs) {
            return Err(FsError::InvalidData);
        }
        let mode_num = match kind {
            InodeKind::Regular => policy.contents_mode(),
            InodeKind::Directory | InodeKind::Symlink => policy.filenames_mode(),
        };
        let mode = mode_info(mode_num).ok_or(FsError::InvalidData)?;
        let Some(mk) = keyring.find(&policy.key_spec()) else {
            return Ok(Setup::Locked);
        };
        let Some(secret) = mk.secret() else {
            return Ok(Setup::Locked);
        };
        // `fscrypt_valid_master_key_size`.
        let min = match policy {
            Policy::V1 { .. } => mode.key_size,
            Policy::V2 { .. } => mode.security_strength,
        };
        if secret.raw.len() < min {
            return Ok(Setup::Locked);
        }
        let du_bits = policy.data_unit_bits(fs.block_bits);
        let f = policy.flags();
        let mut hashed_ino = 0u32;
        let mut dirhash_key = None;
        let tfm = match policy {
            Policy::V1 { .. } => {
                let mut key = Zeroizing::new(vec![0u8; mode.key_size]);
                if f & flags::DIRECT_KEY != 0 {
                    key.copy_from_slice(&secret.raw[..mode.key_size]);
                } else {
                    kdf::v1_derive(&secret.raw, &ctx.nonce, &mut key)?;
                }
                Arc::new(keyed_tfm(mode, &key)?)
            }
            Policy::V2 { .. } => {
                let hkdf = secret.hkdf.as_ref().ok_or(FsError::InvalidData)?;
                let per_mode = |context: u8, with_uuid: bool| {
                    mk.mode_key(context, mode_num, du_bits, |s| {
                        let hkdf = s.hkdf.as_ref().ok_or(FsError::InvalidData)?;
                        let mut info = Vec::with_capacity(17);
                        info.push(mode_num);
                        if with_uuid {
                            info.extend_from_slice(uuid);
                        }
                        let mut key = Zeroizing::new(vec![0u8; mode.key_size]);
                        hkdf.expand(context, &info, &mut key)?;
                        keyed_tfm(mode, &key)
                    })
                };
                let shared = if f & flags::DIRECT_KEY != 0 {
                    Some(per_mode(kdf::ctx::DIRECT_KEY, false)?)
                } else if f & flags::IV_INO_LBLK_64 != 0 {
                    Some(per_mode(kdf::ctx::IV_INO_LBLK_64_KEY, true)?)
                } else if f & flags::IV_INO_LBLK_32 != 0 {
                    let tfm = per_mode(kdf::ctx::IV_INO_LBLK_32_KEY, true)?;
                    let Some(hash_key) = mk.ino_hash_key()? else {
                        return Ok(Setup::Locked);
                    };
                    hashed_ino = kdf::siphash24(&hash_key, &ino.to_le_bytes()) as u32;
                    Some(tfm)
                } else {
                    None
                };
                if need_dirhash_key {
                    dirhash_key = Some(hkdf.siphash_key(kdf::ctx::DIRHASH_KEY, &ctx.nonce)?);
                }
                match shared {
                    Some(Some(tfm)) => tfm,
                    Some(None) => return Ok(Setup::Locked),
                    None => {
                        let mut key = Zeroizing::new(vec![0u8; mode.key_size]);
                        hkdf.expand(kdf::ctx::PER_FILE_ENC_KEY, &ctx.nonce, &mut key)?;
                        Arc::new(keyed_tfm(mode, &key)?)
                    }
                }
            }
        };
        // `fscrypt_setup_encryption_info` links the inode into the key's
        // `mk_decrypted_inodes` under `mk_sem`, refusing a key whose removal
        // started meanwhile.
        if !mk.acquire_active() {
            return Ok(Setup::Locked);
        }
        Ok(Setup::Unlocked(Arc::new(InodeKey {
            policy,
            nonce: ctx.nonce,
            master: mk,
            mode,
            tfm,
            ino,
            hashed_ino,
            du_bits,
            block_bits: fs.block_bits,
            dirhash_key,
        })))
    }

    /// The mode this inode's transform runs.
    pub fn mode(&self) -> &'static ModeInfo {
        self.mode
    }

    /// `fscrypt_generate_iv` for data unit `index` (0 for names), sized for
    /// the mode.
    pub fn iv(&self, index: u64) -> Vec<u8> {
        let f = self.policy.flags();
        let mut iv = vec![0u8; self.mode.iv_size];
        let index = if f & flags::IV_INO_LBLK_64 != 0 {
            (index & 0xffff_ffff) | (self.ino << 32)
        } else if f & flags::IV_INO_LBLK_32 != 0 {
            u64::from(self.hashed_ino.wrapping_add(index as u32))
        } else {
            index
        };
        iv[..8].copy_from_slice(&index.to_le_bytes());
        if f & flags::DIRECT_KEY != 0 && f & (flags::IV_INO_LBLK_64 | flags::IV_INO_LBLK_32) == 0 {
            iv[8..8 + NONCE_SIZE].copy_from_slice(&self.nonce);
        }
        iv
    }

    /// Encrypt or decrypt one filesystem block, logical block `lblk` of the
    /// file, data unit by data unit (`fscrypt_crypt_data_unit`). The
    /// request goes to the crypto API asynchronously, so an offload engine
    /// runs while the caller awaits.
    pub async fn crypt_block(
        &self,
        encrypt: bool,
        lblk: u64,
        data: Vec<u8>,
    ) -> Result<Vec<u8>, FsError> {
        let du = 1usize << self.du_bits;
        if data.len() % du != 0 {
            return Err(FsError::InvalidData);
        }
        let per_block = self.block_bits.saturating_sub(self.du_bits);
        let first = lblk << per_block;
        if data.len() == du {
            let iv = self.iv(first);
            let fut = if encrypt {
                self.tfm.encrypt(&iv, data)
            } else {
                self.tfm.decrypt(&iv, data)
            };
            return fut.await.map_err(crypto_err);
        }
        let mut out = Vec::with_capacity(data.len());
        for (i, unit) in data.chunks(du).enumerate() {
            let iv = self.iv(first + i as u64);
            let fut = if encrypt {
                self.tfm.encrypt(&iv, unit.to_vec())
            } else {
                self.tfm.decrypt(&iv, unit.to_vec())
            };
            out.extend_from_slice(&fut.await.map_err(crypto_err)?);
        }
        Ok(out)
    }

    /// `fscrypt_fname_encrypted_size` with `max_len`: `None` if `len`
    /// exceeds it (`-ENAMETOOLONG`).
    pub fn encrypted_name_len(&self, len: usize, max_len: usize) -> Option<usize> {
        super::fname::encrypted_len(&self.policy, len, max_len)
    }

    /// `fscrypt_fname_encrypt`: `name` NUL-padded to `out_len` and
    /// encrypted with IV index 0.
    pub fn encrypt_name(&self, name: &[u8], out_len: usize) -> Result<Vec<u8>, FsError> {
        if out_len < name.len() || out_len < 16 {
            return Err(FsError::InvalidData);
        }
        let mut buf = Zeroizing::new(vec![0u8; out_len]);
        buf[..name.len()].copy_from_slice(name);
        self.tfm.encrypt_sync(&self.iv(0), &buf).map_err(crypto_err)
    }

    /// `fname_decrypt`: decrypt and strip the NUL padding. A ciphertext
    /// shorter than 16 bytes is corruption (`-EUCLEAN`).
    pub fn decrypt_name(&self, ct: &[u8]) -> Result<Vec<u8>, FsError> {
        if ct.len() < 16 {
            return Err(FsError::Corrupted);
        }
        let mut pt = self.tfm.decrypt_sync(&self.iv(0), ct).map_err(crypto_err)?;
        let end = pt.iter().position(|&b| b == 0).unwrap_or(pt.len());
        pt.truncate(end);
        Ok(pt)
    }

    /// `fscrypt_fname_siphash`: the dirhash of a plaintext name in a
    /// casefolded encrypted directory.
    pub fn siphash_name(&self, name: &[u8]) -> Option<u64> {
        self.dirhash_key.map(|k| kdf::siphash24(&k, name))
    }
}
