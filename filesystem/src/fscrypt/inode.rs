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
// - fs/crypto/block.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/block.c
//   Original authors: Google LLC
// Related Linux source (v7.3-rc4): Documentation/filesystems/fscrypt.rst.
// Modified for NARF, 2026-12-15. The per-inode key selection (per-file, DIRECT_KEY,
// IV_INO_LBLK_64/32), the IV layout (`union fscrypt_iv`,
// `fscrypt_generate_iv`) and the filename padding and encryption follow
// those files, and the inline-encryption key preparation, DUN layout and
// hardware-wrapped key rules follow fs/crypto/block.c and keysetup.c.
// Attribution updated 2026-12-16.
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
//!
//! On a `-o inlinecrypt` mount a regular file's contents key is a
//! blk-crypto key ([`PreparedKey::Inline`]) and the filesystem hands the
//! block layer the DUN of each block ([`InodeKey::inline_crypt`]) instead
//! of encrypting itself; the device's inline engine or the blk-crypto
//! fallback writes the same ciphertext. Linux 7.3 sends every block-based
//! filesystem's contents through blk-crypto, its fallback when not
//! mounted `inlinecrypt`; NARF encrypts those through the crypto API
//! here, which is byte-for-byte the fallback's output. A hardware-wrapped
//! master key unlocks only IV_INO_LBLK_64 / _32 policies (`EINVAL`
//! otherwise): regular files use the wrapped key itself as their inline
//! key (so `-o inlinecrypt` and device support are required), and names
//! use keys derived from its software secret.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_block::blk_crypto::{self, BioCryptContext, CryptoMode, KeyType, DUN_ARRAY_SIZE};
use narf_crypto::api::{self, SkcipherTfm};
use zeroize::Zeroizing;

use super::kdf::{self, crypto_err, SipKey};
use super::keyring::{InlineCryptDev, InlineKey, Keyring, MasterKey, PreparedKey};
use super::policy::{
    flags, fls64, mode, mode_info, Context, FsParams, ModeInfo, Policy, NONCE_SIZE,
};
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
    key: PreparedKey,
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

/// `fscrypt_mode::blk_crypto_mode`: the inline encryption mode of a
/// contents mode.
fn blk_crypto_mode(mode_num: u8) -> Option<CryptoMode> {
    match mode_num {
        mode::AES_256_XTS => Some(CryptoMode::Aes256Xts),
        mode::AES_128_CBC => Some(CryptoMode::Aes128CbcEssiv),
        mode::SM4_XTS => Some(CryptoMode::Sm4Xts),
        mode::ADIANTUM => Some(CryptoMode::Adiantum),
        _ => None,
    }
}

/// `fscrypt_get_dun_bytes`: how many bytes of the IV vary.
fn dun_bytes(policy: &Policy, fs: &FsParams, du_bits: u8) -> u32 {
    let f = policy.flags();
    if f & flags::DIRECT_KEY != 0 {
        // `offsetofend(union fscrypt_iv, nonce)`.
        (8 + NONCE_SIZE) as u32
    } else if f & flags::IV_INO_LBLK_64 != 0 {
        8
    } else if f & flags::IV_INO_LBLK_32 != 0 {
        4
    } else {
        // `fscrypt_max_file_dun_bits`.
        let dun_bits = fls64(fs.max_file_bytes.saturating_sub(1)).saturating_sub(du_bits.into());
        dun_bits.div_ceil(8).max(1)
    }
}

/// How an inode's key is prepared: the crypto API, or blk-crypto with
/// this configuration.
struct Prep<'a> {
    mode: &'static ModeInfo,
    inline: Option<(&'a InlineCryptDev, CryptoMode, u32, u32)>,
}

impl Prep<'_> {
    /// `fscrypt_prepare_key` from a raw key of the mode's size.
    fn raw(&self, key: &[u8]) -> Result<PreparedKey, FsError> {
        match self.inline {
            Some((dev, blk_mode, dun_bytes, du)) => Ok(PreparedKey::Inline(Arc::new(
                InlineKey::new(key, KeyType::Raw, blk_mode, dun_bytes, du, dev)?,
            ))),
            None => Ok(PreparedKey::Tfm(Arc::new(keyed_tfm(self.mode, key)?))),
        }
    }

    /// `fscrypt_prepare_inline_crypt_key` with `is_hw_wrapped`: only on a
    /// `-o inlinecrypt` mount (`EINVAL`), and the device must take
    /// wrapped keys of the configuration (`EOPNOTSUPP`).
    fn hw_wrapped(&self, wrapped: &[u8]) -> Result<PreparedKey, FsError> {
        let (dev, blk_mode, dun_bytes, du) = self.inline.ok_or(FsError::InvalidData)?;
        Ok(PreparedKey::Inline(Arc::new(InlineKey::new(
            wrapped,
            KeyType::HwWrapped,
            blk_mode,
            dun_bytes,
            du,
            dev,
        )?)))
    }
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
        // `fscrypt_using_inline_encryption`: regular files' contents on a
        // `-o inlinecrypt` mount.
        let inline_dev = match kind {
            InodeKind::Regular => keyring.inline_crypt(),
            InodeKind::Directory | InodeKind::Symlink => None,
        };
        let prep = Prep {
            mode,
            inline: match &inline_dev {
                Some(dev) => Some((
                    dev,
                    blk_crypto_mode(mode_num).ok_or(FsError::InvalidData)?,
                    dun_bytes(&policy, fs, du_bits),
                    1u32 << du_bits,
                )),
                None => None,
            },
        };
        let inline = prep.inline.is_some();
        // `fscrypt_setup_v2_file_key`: a wrapped key serves IV_INO_LBLK
        // policies only (a v1 key is never wrapped).
        if secret.hw_wrapped
            && (matches!(policy, Policy::V1 { .. })
                || f & (flags::IV_INO_LBLK_64 | flags::IV_INO_LBLK_32) == 0)
        {
            return Err(FsError::InvalidData);
        }
        let key = match policy {
            Policy::V1 { .. } => {
                let mut key = Zeroizing::new(vec![0u8; mode.key_size]);
                if f & flags::DIRECT_KEY != 0 {
                    key.copy_from_slice(&secret.raw[..mode.key_size]);
                } else {
                    kdf::v1_derive(&secret.raw, &ctx.nonce, &mut key)?;
                }
                prep.raw(&key)?
            }
            Policy::V2 { .. } => {
                let hkdf = secret.hkdf.as_ref().ok_or(FsError::InvalidData)?;
                let per_mode = |context: u8, with_uuid: bool| {
                    mk.mode_key(context, mode_num, du_bits, inline, |s| {
                        // `setup_per_mode_enc_key`: a wrapped key is a
                        // regular file's inline key as it is.
                        if s.hw_wrapped && kind == InodeKind::Regular {
                            return prep.hw_wrapped(&s.raw);
                        }
                        let hkdf = s.hkdf.as_ref().ok_or(FsError::InvalidData)?;
                        let mut info = Vec::with_capacity(17);
                        info.push(mode_num);
                        if with_uuid {
                            info.extend_from_slice(uuid);
                        }
                        let mut key = Zeroizing::new(vec![0u8; mode.key_size]);
                        hkdf.expand(context, &info, &mut key)?;
                        prep.raw(&key)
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
                    Some(Some(key)) => key,
                    Some(None) => return Ok(Setup::Locked),
                    None => {
                        let mut key = Zeroizing::new(vec![0u8; mode.key_size]);
                        hkdf.expand(kdf::ctx::PER_FILE_ENC_KEY, &ctx.nonce, &mut key)?;
                        prep.raw(&key)?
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
            key,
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

    /// The crypto-API transform; `EOPNOTSUPP` for a contents key prepared
    /// for inline encryption (its blocks go through
    /// [`Self::inline_crypt`]).
    fn tfm(&self) -> Result<&SkcipherTfm, FsError> {
        match &self.key {
            PreparedKey::Tfm(tfm) => Ok(tfm),
            PreparedKey::Inline(_) => Err(FsError::OperationNotSupported),
        }
    }

    /// Whether the contents go through blk-crypto.
    pub fn is_inline(&self) -> bool {
        matches!(self.key, PreparedKey::Inline(_))
    }

    /// The blk-crypto context for filesystem block `lblk` of the file
    /// (`fscrypt_set_bio_crypt_ctx`: the key and `fscrypt_generate_dun` of
    /// the block's first data unit), for an inline-encrypted file.
    pub fn inline_crypt(&self, lblk: u64) -> Option<BioCryptContext> {
        let PreparedKey::Inline(inline) = &self.key else {
            return None;
        };
        let iv = self.iv(lblk << self.block_bits.saturating_sub(self.du_bits));
        let mut dun = [0u64; DUN_ARRAY_SIZE];
        for (word, bytes) in dun.iter_mut().zip(iv.chunks_exact(8)) {
            *word = u64::from_le_bytes(bytes.try_into().unwrap_or([0; 8]));
        }
        Some(blk_crypto::BioCryptContext {
            key: inline.key.clone(),
            dun,
        })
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
        let tfm = self.tfm()?;
        let per_block = self.block_bits.saturating_sub(self.du_bits);
        let first = lblk << per_block;
        if data.len() == du {
            let iv = self.iv(first);
            let fut = if encrypt {
                tfm.encrypt(&iv, data)
            } else {
                tfm.decrypt(&iv, data)
            };
            return fut.await.map_err(crypto_err);
        }
        let mut out = Vec::with_capacity(data.len());
        for (i, unit) in data.chunks(du).enumerate() {
            let iv = self.iv(first + i as u64);
            let fut = if encrypt {
                tfm.encrypt(&iv, unit.to_vec())
            } else {
                tfm.decrypt(&iv, unit.to_vec())
            };
            out.extend_from_slice(&fut.await.map_err(crypto_err)?);
        }
        Ok(out)
    }

    /// `fscrypt_crypt_data_unit` on `data` alone as data unit `index`, for
    /// a filesystem that stores less than a whole unit (UBIFS data nodes:
    /// `fscrypt_encrypt_block_inplace` / `_decrypt_`). `data` must be a
    /// non-empty multiple of 16 bytes, at most one data unit (`EINVAL`).
    pub fn crypt_data_unit_sync(
        &self,
        encrypt: bool,
        index: u64,
        data: &[u8],
    ) -> Result<Vec<u8>, FsError> {
        if data.is_empty() || data.len() % 16 != 0 || data.len() > 1usize << self.du_bits {
            return Err(FsError::InvalidData);
        }
        let tfm = self.tfm()?;
        let iv = self.iv(index);
        if encrypt {
            tfm.encrypt_sync(&iv, data)
        } else {
            tfm.decrypt_sync(&iv, data)
        }
        .map_err(crypto_err)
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
        self.tfm()?
            .encrypt_sync(&self.iv(0), &buf)
            .map_err(crypto_err)
    }

    /// `fname_decrypt`: decrypt and strip the NUL padding. A ciphertext
    /// shorter than 16 bytes is corruption (`-EUCLEAN`).
    pub fn decrypt_name(&self, ct: &[u8]) -> Result<Vec<u8>, FsError> {
        if ct.len() < 16 {
            return Err(FsError::Corrupted);
        }
        let mut pt = self
            .tfm()?
            .decrypt_sync(&self.iv(0), ct)
            .map_err(crypto_err)?;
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
