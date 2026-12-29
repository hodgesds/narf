// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2019 Google LLC
// Linux sources for portions of this file:
// - block/blk-crypto.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/block/blk-crypto.c
//   Original authors: Google LLC
// - include/linux/blk-crypto.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/linux/blk-crypto.h
//   Original authors: Google LLC
// Related Linux source (v7.3-rc4): block/blk-crypto-internal.h,
// block/blk-crypto-fallback.c, block/blk-crypto-profile.c,
// include/uapi/linux/blk-crypto.h, Documentation/block/inline-encryption.rst.
// Modified for NARF. Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! blk-crypto: inline encryption (`Documentation/block/inline-encryption.rst`).
//!
//! An upper layer (fscrypt) attaches a [`BioCryptContext`] — a
//! [`BlkCryptoKey`] and the request's first data unit number (DUN) — to a
//! request and submits it through [`submit`]. When the device's
//! [`CryptoProfile`] supports the key's [`CryptoConfig`] natively and the
//! key allows hardware use ([`CFG_ALLOW_HW`]), the request goes to the
//! device with a programmed keyslot ([`BlockDevice::submit_inline`]): the
//! payload is plaintext and the hardware en/decrypts on its way to and from
//! the medium. Otherwise blk-crypto-fallback does the same in software
//! through the crypto API — encrypting a write into a bounce buffer, never
//! the caller's pages, and decrypting a read in place — so the medium holds
//! the same ciphertext either way. The fallback takes raw keys only;
//! hardware-wrapped keys ([`KeyType::HwWrapped`]) need a device that
//! supports them ([`start_using_key`] is `EOPNOTSUPP` otherwise).
//!
//! The IV of each data unit is its DUN as little-endian 64-bit words
//! (`union blk_crypto_iv`), so a key and DUN give the ciphertext fscrypt's
//! software path gives for the same IV.
//!
//! - [`profile`]: the device side — capabilities, keyslot management,
//!   wrapped-key operations, the `queue/crypto/` sysfs view.
//! - [`ioctl`]: `BLKCRYPTOIMPORTKEY` / `GENERATEKEY` / `PREPAREKEY`.
//! - [`model`]: a register-level model of an inline encryption engine,
//!   for tests (no NARF driver drives inline encryption hardware yet).
//!
//! LINUX-GAP: requests are not merged, so contiguous-DUN merging
//! (`bio_crypt_ctx_mergeable`) has no user; stacked devices (dm,
//! partitions aside) do not intersect their children's capabilities; the
//! fallback keys a transform per key instead of keeping its own 100
//! keyslots.

mod fallback;
pub mod ioctl;
pub mod model;
pub mod profile;
mod tests;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::encrypted::KeyBytes;
use crate::{BlockCompletion, BlockDevice, BlockError, BlockOp, BlockRequest};

pub use profile::{CryptoCaps, CryptoLlOps, CryptoProfile, Keyslot};

/// `BLK_CRYPTO_MAX_RAW_KEY_SIZE`.
pub const MAX_RAW_KEY_SIZE: usize = 64;
/// `BLK_CRYPTO_MAX_HW_WRAPPED_KEY_SIZE`.
pub const MAX_HW_WRAPPED_KEY_SIZE: usize = 128;
/// `BLK_CRYPTO_SW_SECRET_SIZE`.
pub const SW_SECRET_SIZE: usize = 32;
/// `BLK_CRYPTO_MAX_IV_SIZE`.
pub const MAX_IV_SIZE: usize = 32;
/// `BLK_CRYPTO_DUN_ARRAY_SIZE`.
pub const DUN_ARRAY_SIZE: usize = MAX_IV_SIZE / 8;
/// `BLK_ENCRYPTION_MODE_MAX`.
pub const ENCRYPTION_MODE_MAX: usize = 5;
/// `BLK_CRYPTO_CFG_ALLOW_HW`: the key may be used by inline encryption
/// hardware (else only by the fallback).
pub const CFG_ALLOW_HW: u32 = 0x1;

/// `enum blk_crypto_mode_num`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoMode {
    Aes256Xts = 1,
    Aes128CbcEssiv = 2,
    Adiantum = 3,
    Sm4Xts = 4,
}

/// `struct blk_crypto_mode`.
#[derive(Debug)]
pub struct ModeInfo {
    /// The name `queue/crypto/modes/` shows.
    pub name: &'static str,
    /// The crypto API algorithm the fallback uses.
    pub cipher_str: &'static str,
    pub keysize: usize,
    pub security_strength: usize,
    pub ivsize: usize,
}

/// `blk_crypto_modes[]`, indexed by mode number (0 is
/// `BLK_ENCRYPTION_MODE_INVALID`).
static MODES: [ModeInfo; ENCRYPTION_MODE_MAX - 1] = [
    ModeInfo {
        name: "AES-256-XTS",
        cipher_str: "xts(aes)",
        keysize: 64,
        security_strength: 32,
        ivsize: 16,
    },
    ModeInfo {
        name: "AES-128-CBC-ESSIV",
        cipher_str: "essiv(cbc(aes),sha256)",
        keysize: 16,
        security_strength: 16,
        ivsize: 16,
    },
    ModeInfo {
        name: "Adiantum",
        cipher_str: "adiantum(xchacha12,aes)",
        keysize: 32,
        security_strength: 32,
        ivsize: 32,
    },
    ModeInfo {
        name: "SM4-XTS",
        cipher_str: "xts(sm4)",
        keysize: 32,
        security_strength: 16,
        ivsize: 16,
    },
];

impl CryptoMode {
    /// Every mode, in number order.
    pub const ALL: [CryptoMode; ENCRYPTION_MODE_MAX - 1] = [
        CryptoMode::Aes256Xts,
        CryptoMode::Aes128CbcEssiv,
        CryptoMode::Adiantum,
        CryptoMode::Sm4Xts,
    ];

    /// The mode numbered `num`; `None` for `BLK_ENCRYPTION_MODE_INVALID`
    /// and anything past the table.
    pub fn from_num(num: u8) -> Option<Self> {
        Self::ALL.iter().copied().find(|m| *m as u8 == num)
    }

    pub fn info(self) -> &'static ModeInfo {
        &MODES[self as usize - 1]
    }
}

/// `enum blk_crypto_key_type`; also the `key_types_supported` bits.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    /// `BLK_CRYPTO_KEY_TYPE_RAW`: the key bytes are the cipher key.
    Raw = 0x1,
    /// `BLK_CRYPTO_KEY_TYPE_HW_WRAPPED`: an ephemerally-wrapped key only
    /// the hardware can unwrap.
    HwWrapped = 0x2,
}

/// Why a blk-crypto operation failed; [`Self::errno`] is Linux's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkCryptoError {
    /// `EINVAL`.
    InvalidArgument,
    /// `EOPNOTSUPP`: no profile, or the device lacks the operation or key
    /// type.
    NotSupported,
    /// `ENOPKG`: the fallback's crypto API algorithm is not registered.
    NoPackage,
    /// `EBUSY`: a key still in use by I/O was evicted.
    Busy,
    /// `EOVERFLOW`: an ioctl's output buffer is too small.
    Overflow,
    /// `EFAULT`: user memory could not be accessed.
    Fault,
    /// `EBADMSG`: a wrapped key the hardware cannot unwrap.
    BadMessage,
    /// `EIO`: the device or a keyslot programming failed.
    Io,
}

impl BlkCryptoError {
    /// The positive Linux errno.
    pub fn errno(self) -> i32 {
        match self {
            BlkCryptoError::InvalidArgument => 22,
            BlkCryptoError::NotSupported => 95,
            BlkCryptoError::NoPackage => 65,
            BlkCryptoError::Busy => 16,
            BlkCryptoError::Overflow => 75,
            BlkCryptoError::Fault => 14,
            BlkCryptoError::BadMessage => 74,
            BlkCryptoError::Io => 5,
        }
    }
}

/// `struct blk_crypto_config`: what a device must support to use a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoConfig {
    pub mode: CryptoMode,
    /// Bytes per data unit, a power of two.
    pub data_unit_size: u32,
    /// Bytes of DUN the key's users need (1..=the mode's IV size).
    pub dun_bytes: u32,
    pub key_type: KeyType,
    /// [`CFG_ALLOW_HW`] or 0.
    pub flags: u32,
}

static NEXT_KEY_ID: AtomicU64 = AtomicU64::new(1);

/// `struct blk_crypto_key`. The key bytes are zeroed on drop and never
/// printed. A key is identified by [`Self::id`] (Linux compares key
/// pointers), so keyslots match the exact key object they were programmed
/// with. Evict it ([`evict_key`]) from every device it was used on before
/// dropping it.
pub struct BlkCryptoKey {
    cfg: CryptoConfig,
    data_unit_size_bits: u8,
    /// In KEYS: the key object itself is shared by every domain that submits
    /// with it.
    bytes: KeyBytes,
    id: u64,
    /// The fallback's transform, keyed with this key on first use.
    fallback_tfm: IrqSafeSpinLock<Option<Arc<fallback::KeyedTfm>>>,
}

impl core::fmt::Debug for BlkCryptoKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlkCryptoKey")
            .field("cfg", &self.cfg)
            .field("size", &self.bytes.len())
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl BlkCryptoKey {
    /// `blk_crypto_init_key`: a raw key must be the mode's key size; a
    /// hardware-wrapped one between the mode's security strength and
    /// [`MAX_HW_WRAPPED_KEY_SIZE`], and allowed hardware use. `dun_bytes`
    /// must be 1..=the mode's IV size, `data_unit_size` a power of two.
    pub fn new(
        bytes: &[u8],
        key_type: KeyType,
        mode: CryptoMode,
        dun_bytes: u32,
        data_unit_size: u32,
        flags: u32,
    ) -> Result<Self, BlkCryptoError> {
        if flags & !CFG_ALLOW_HW != 0 {
            return Err(BlkCryptoError::InvalidArgument);
        }
        let info = mode.info();
        match key_type {
            KeyType::Raw => {
                if bytes.len() != info.keysize {
                    return Err(BlkCryptoError::InvalidArgument);
                }
            }
            KeyType::HwWrapped => {
                if bytes.len() < info.security_strength
                    || bytes.len() > MAX_HW_WRAPPED_KEY_SIZE
                    || flags & CFG_ALLOW_HW == 0
                {
                    return Err(BlkCryptoError::InvalidArgument);
                }
            }
        }
        if dun_bytes == 0 || dun_bytes as usize > info.ivsize {
            return Err(BlkCryptoError::InvalidArgument);
        }
        if !data_unit_size.is_power_of_two() {
            return Err(BlkCryptoError::InvalidArgument);
        }
        Ok(Self {
            cfg: CryptoConfig {
                mode,
                data_unit_size,
                dun_bytes,
                key_type,
                flags,
            },
            data_unit_size_bits: data_unit_size.trailing_zeros() as u8,
            bytes: KeyBytes::copy_of(bytes),
            id: NEXT_KEY_ID.fetch_add(1, Ordering::Relaxed),
            fallback_tfm: IrqSafeSpinLock::new(None),
        })
    }

    pub fn config(&self) -> &CryptoConfig {
        &self.cfg
    }

    /// Run `f` on the key bytes: the cipher key, or the wrapped blob. For a
    /// driver programming a keyslot; never log them. `f` runs in KEYS, where
    /// the bytes are: it reaches shared memory and registers, not the heap of
    /// another domain, and must not sleep.
    pub fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        self.bytes.with(f)
    }

    /// This key object's identity.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// log2 of the data unit size.
    pub fn data_unit_size_bits(&self) -> u8 {
        self.data_unit_size_bits
    }
}

/// `struct bio_crypt_ctx`: the key and the DUN of the request's first data
/// unit (least significant word first).
#[derive(Clone, Debug)]
pub struct BioCryptContext {
    pub key: Arc<BlkCryptoKey>,
    pub dun: [u64; DUN_ARRAY_SIZE],
}

/// What an inline encryption device gets with a request (Linux
/// `rq->crypt_keyslot` and `rq->crypt_ctx`): the keyslot holding the key
/// (`None` for a profile without keyslots, which then takes the key
/// itself), the key, and the first data unit's DUN.
#[derive(Clone, Debug)]
pub struct InlineCrypt {
    pub slot: Option<u32>,
    pub key: Arc<BlkCryptoKey>,
    pub dun: [u64; DUN_ARRAY_SIZE],
}

/// `bio_crypt_dun_increment`: add `inc` to a multi-word DUN.
pub fn dun_increment(dun: &mut [u64; DUN_ARRAY_SIZE], mut inc: u64) {
    for word in dun.iter_mut() {
        if inc == 0 {
            break;
        }
        let (sum, carry) = word.overflowing_add(inc);
        *word = sum;
        inc = u64::from(carry);
    }
}

/// `bio_crypt_dun_is_contiguous`: whether `dun` advanced by `bytes` of
/// `data_unit_size_bits` data units is `next`, without wrapping through 0.
pub fn dun_is_contiguous(
    dun: &[u64; DUN_ARRAY_SIZE],
    bytes: u64,
    data_unit_size_bits: u8,
    next: &[u64; DUN_ARRAY_SIZE],
) -> bool {
    let mut carry = bytes >> data_unit_size_bits;
    for (word, want) in dun.iter().zip(next) {
        let (sum, wrapped) = word.overflowing_add(carry);
        if sum != *want {
            return false;
        }
        carry = u64::from(wrapped);
    }
    carry == 0
}

/// `blk_crypto_dun_to_iv`: the IV of the data unit at `dun`, `ivsize`
/// bytes of its little-endian words.
pub fn dun_to_iv(dun: &[u64; DUN_ARRAY_SIZE], ivsize: usize) -> [u8; MAX_IV_SIZE] {
    let mut iv = [0u8; MAX_IV_SIZE];
    for (chunk, word) in iv.chunks_exact_mut(8).zip(dun) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    iv[ivsize.min(MAX_IV_SIZE)..].fill(0);
    iv
}

/// `blk_crypto_config_supported_natively`.
pub fn config_supported_natively(profile: Option<&CryptoProfile>, cfg: &CryptoConfig) -> bool {
    let Some(profile) = profile else {
        return false;
    };
    let caps = profile.caps();
    cfg.flags & CFG_ALLOW_HW != 0
        && caps.modes_supported[cfg.mode as usize] & cfg.data_unit_size != 0
        && caps.max_dun_bytes_supported >= cfg.dun_bytes
        && caps.key_types_supported & cfg.key_type as u32 != 0
}

/// `blk_crypto_config_supported`: natively, or by the fallback (raw keys
/// whose mode's algorithm is registered).
pub fn config_supported(profile: Option<&CryptoProfile>, cfg: &CryptoConfig) -> bool {
    config_supported_natively(profile, cfg)
        || (cfg.key_type == KeyType::Raw && fallback::mode_available(cfg.mode))
}

/// `blk_crypto_start_using_key`: check before the first I/O that `key`
/// can be used on the device — natively, or by the fallback, which takes
/// raw keys only (`EOPNOTSUPP` for a wrapped one) and needs the mode's
/// algorithm (`ENOPKG`).
pub fn start_using_key(
    profile: Option<&CryptoProfile>,
    key: &BlkCryptoKey,
) -> Result<(), BlkCryptoError> {
    if config_supported_natively(profile, &key.cfg) {
        return Ok(());
    }
    if key.cfg.key_type != KeyType::Raw {
        return Err(BlkCryptoError::NotSupported);
    }
    if fallback::mode_available(key.cfg.mode) {
        Ok(())
    } else {
        Err(BlkCryptoError::NoPackage)
    }
}

/// `blk_crypto_evict_key`: drop `key` from the device's keyslots (or the
/// fallback's). The key must no longer be in use by I/O; it is unlinked
/// even on error, and the caller may drop it right away.
pub fn evict_key(
    profile: Option<&CryptoProfile>,
    key: &BlkCryptoKey,
) -> Result<(), BlkCryptoError> {
    match profile {
        Some(profile) if config_supported_natively(Some(profile), &key.cfg) => {
            profile.evict_key(key)
        }
        _ => {
            fallback::evict_key(key);
            Ok(())
        }
    }
}

/// `blk_crypto_derive_sw_secret`: the software secret the hardware derives
/// from an ephemerally-wrapped key (fscrypt's KDF key for a wrapped master
/// key). `EOPNOTSUPP` without a profile supporting wrapped keys.
pub fn derive_sw_secret(
    profile: Option<&CryptoProfile>,
    eph_key: &[u8],
    sw_secret: &mut [u8; SW_SECRET_SIZE],
) -> Result<(), BlkCryptoError> {
    profile
        .ok_or(BlkCryptoError::NotSupported)?
        .derive_sw_secret(eph_key, sw_secret)
}

fn failed(user_tag: u64, error: BlockError) -> BlockCompletion {
    BlockCompletion {
        tag: 0,
        user_tag,
        result: Err(error),
    }
}

/// Submit `req` to `dev`, en/decrypted under `crypt` when given
/// (`blk_crypto_submit_bio`): natively with a keyslot when the device
/// supports the key's configuration, else through the fallback. A request
/// with no data, or whose length is not a whole number of data units, is
/// refused (`bio_crypt_check_alignment`).
pub async fn submit<D: BlockDevice>(
    dev: &D,
    req: BlockRequest,
    crypt: Option<&BioCryptContext>,
) -> BlockCompletion {
    let Some(crypt) = crypt else {
        return dev.submit(req).await;
    };
    let user_tag = req.user_tag;
    if !matches!(req.op, BlockOp::Read | BlockOp::Write { .. }) {
        return failed(user_tag, BlockError::IOError);
    }
    let bytes = u64::from(req.blocks) * u64::from(dev.logical_block_size());
    if bytes == 0 || bytes % u64::from(crypt.key.cfg.data_unit_size) != 0 {
        return failed(user_tag, BlockError::IOError);
    }
    let profile = dev.crypto_profile();
    match profile {
        Some(profile) if config_supported_natively(Some(&profile), &crypt.key.cfg) => {
            // `blk_crypto_rq_get_keyslot`, held until the request completes.
            let slot = match profile.get_keyslot(&crypt.key).await {
                Ok(slot) => slot,
                Err(_) => return failed(user_tag, BlockError::IOError),
            };
            let inline = InlineCrypt {
                slot: slot.index(),
                key: crypt.key.clone(),
                dun: crypt.dun,
            };
            let completion = dev.submit_inline(req, inline).await;
            drop(slot);
            completion
        }
        _ => fallback::submit(dev, req, crypt, bytes as usize).await,
    }
}
