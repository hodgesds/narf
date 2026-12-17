// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2015, Google, Inc.
// Copyright (C) 2015, Motorola Mobility
// Copyright 2019 Google LLC
// Linux sources for portions of this file:
// - fs/crypto/policy.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/policy.c
//   Original authors: Michael Halcrow, Jaegeuk Kim, Eric Biggers; Google, Inc.; Motorola Mobility
// - fs/crypto/keyring.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/keyring.c
//   Original authors: Google LLC
// Related Linux source (v7.3-rc4): fs/crypto/, include/linux/fscrypt.h,
// include/uapi/linux/fscrypt.h, Documentation/filesystems/fscrypt.rst.
// Modified for NARF, 2026-12-15. The `test_dummy_encryption` policy choice and its dummy
// key (`fscrypt_parse_test_dummy_encryption`,
// `fscrypt_get_test_dummy_key_identifier`) follow those files.
// Linux kernel credits: see LICENSES.md.

//! fscrypt: Linux-compatible filesystem-level encryption.
//!
//! Written from `Documentation/filesystems/fscrypt.rst`, RFC 5869 (HKDF),
//! IEEE 1619 (XTS) and the uapi header, so that a directory tree Linux
//! encrypted (ext4's `encrypt` feature, `fscryptctl`, Android) reads and
//! writes the same here, and the other way round. The on-disk contexts, the
//! key derivations, the IVs, the filename padding, the no-key name encoding
//! and the ioctl structures are Linux's byte for byte.
//!
//! - [`policy`]: policies v1 / v2, contexts, the mode table, validity.
//! - [`kdf`]: HKDF-SHA512 (v2), the AES-128-ECB KDF (v1), SipHash-2-4.
//! - [`keyring`]: the per-superblock master keys, with user claims.
//! - [`inode`]: an unlocked inode's key, IVs, contents and name crypto.
//! - [`fname`]: name sizes, no-key names, encrypted symlink bodies.
//! - [`ioctl`]: the nine `FS_IOC_*ENCRYPTION*` ioctls over [`ioctl::FscryptInode`].
//!
//! The ciphers come from the crypto API by name (`xts(aes)`,
//! `cts(cbc(aes))`, `hctr2(aes)`, `essiv(cbc(aes),sha256)`,
//! `adiantum(xchacha12,aes)`), so a CPU or offload implementation serves
//! them; a mode whose algorithm is not registered cannot be unlocked
//! (`EOPNOTSUPP`), as on a Linux kernel built without it.
//!
//! A filesystem mounted `-o inlinecrypt` ([`Keyring::set_inline_crypt`])
//! has regular files' contents en/decrypted by the block layer
//! (`narf_block::blk_crypto`): the device's inline engine, or the
//! blk-crypto fallback. Hardware-wrapped master keys
//! (`FSCRYPT_ADD_KEY_FLAG_HW_WRAPPED`) need that and a device whose
//! profile takes wrapped keys; see [`inode`] for how they are used.
//!
//! LINUX-GAP: no `key_id` from the process keyrings (`ENOKEY`), no
//! legacy per-session `"fscrypt:<descriptor>"` keyring keys for v1
//! policies: v1 keys are added with `FS_IOC_ADD_ENCRYPTION_KEY`, as
//! fscrypt.rst recommends. Without `-o inlinecrypt` a block filesystem's
//! contents are encrypted through the crypto API here, where Linux 7.3
//! uses blk-crypto-fallback; the ciphertext is the same.

pub mod fname;
pub mod inode;
pub mod ioctl;
pub mod kdf;
pub mod keyring;
pub mod policy;

#[cfg(any(test, feature = "kernel-test"))]
mod tests;

pub use inode::{InodeKey, InodeKind, Setup};
pub use keyring::{InlineCryptDev, KeySpec, Keyring, MasterKey};
pub use policy::{Context, FsParams, Policy};

/// `FS_ENCRYPT_FL` / `EXT4_ENCRYPT_FL` in `FS_IOC_GETFLAGS` / `statx`.
pub const FS_ENCRYPT_FL: u32 = 0x0000_0800;
/// `STATX_ATTR_ENCRYPTED`.
pub const STATX_ATTR_ENCRYPTED: u64 = 0x0000_0800;

/// The key `test_dummy_encryption` uses (`fscrypt_get_test_dummy_secret`):
/// fixed per boot, generated on first use.
pub fn test_dummy_key() -> &'static [u8; keyring::MAX_KEY_SIZE] {
    static KEY: narf_lib::sync::OnceLock<[u8; keyring::MAX_KEY_SIZE]> =
        narf_lib::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let mut k = [0u8; keyring::MAX_KEY_SIZE];
        if narf_crypto::try_fill_random_bytes(&mut k).is_err() {
            // No entropy yet: a fixed pattern still exercises every path;
            // the dummy policy protects nothing by design.
            for (i, b) in k.iter_mut().enumerate() {
                *b = 0x42 ^ i as u8;
            }
        }
        k
    })
}

/// `test_dummy_encryption` (fscrypt.rst "Tests"): the policy inherited by
/// new files in unencrypted directories of a filesystem mounted with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DummyPolicy {
    /// `test_dummy_encryption=v1`: AES-256-XTS / AES-256-CTS, descriptor
    /// `0x42` × 8.
    V1,
    /// `test_dummy_encryption` or `=v2`: AES-256-XTS / AES-256-CTS keyed
    /// by the test key's identifier.
    V2,
}

/// The v1 dummy descriptor (`FSCRYPT_TEST_DUMMY_KEY_DESCRIPTOR`).
pub const DUMMY_V1_DESCRIPTOR: [u8; 8] = [0x42; 8];

impl DummyPolicy {
    /// `fscrypt_parse_test_dummy_encryption`: no value, an empty one and
    /// `"v2"` are v2, `"v1"` v1; anything else is `None` (`-EINVAL`).
    pub fn parse(arg: Option<&str>) -> Option<Self> {
        match arg {
            None | Some("") | Some("v2") => Some(Self::V2),
            Some("v1") => Some(Self::V1),
            _ => None,
        }
    }

    /// The mount option's value as `show_options` prints it.
    pub fn name(&self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
        }
    }

    /// The policy, adding the dummy key to `keyring` so files under it
    /// unlock (`fscrypt_add_test_dummy_key`).
    pub fn policy(&self, keyring: &Keyring) -> Result<Policy, crate::FsError> {
        let key = test_dummy_key();
        match self {
            Self::V1 => {
                keyring.add(KeySpec::Descriptor(DUMMY_V1_DESCRIPTOR), key, 0)?;
                Ok(Policy::V1 {
                    contents: policy::mode::AES_256_XTS,
                    filenames: policy::mode::AES_256_CTS,
                    flags: 0,
                    descriptor: DUMMY_V1_DESCRIPTOR,
                })
            }
            Self::V2 => {
                let spec = keyring.add(KeySpec::Identifier([0; 16]), key, 0)?;
                let KeySpec::Identifier(identifier) = spec else {
                    return Err(crate::FsError::InvalidData);
                };
                Ok(Policy::V2 {
                    contents: policy::mode::AES_256_XTS,
                    filenames: policy::mode::AES_256_CTS,
                    flags: 0,
                    log2_data_unit_size: 0,
                    reserved: [0; 3],
                    identifier,
                })
            }
        }
    }
}
