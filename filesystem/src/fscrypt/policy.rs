// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2015, Google, Inc.
// Copyright (C) 2015, Motorola Mobility
// Linux sources for portions of this file:
// - include/uapi/linux/fscrypt.h (GPL-2.0 WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/fscrypt.h
//   Original authors: the Linux fscrypt developers (the header names none)
// - fs/crypto/fscrypt_private.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/fscrypt_private.h
//   Original authors: Michael Halcrow, Ildar Muslukhov, Uday Savagaonkar; Google, Inc.
// - fs/crypto/policy.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/policy.c
//   Original authors: Michael Halcrow, Jaegeuk Kim, Eric Biggers; Google, Inc.; Motorola Mobility
// - fs/crypto/keysetup.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/keysetup.c
//   Original authors: Michael Halcrow, Ildar Muslukhov, Uday Savagaonkar; Google, Inc.
// Related Linux source (v7.3-rc4): Documentation/filesystems/fscrypt.rst.
// Modified for NARF, 2026-12-15. The uapi policy structs and the on-disk context structs
// (`fscrypt_policy_v1/v2`, `fscrypt_context_v1/v2`), the mode table
// (`fscrypt_modes[]`) and the policy validity rules
// (`fscrypt_supported_v1_policy`, `fscrypt_supported_v2_policy`) follow
// those files; the Rust types and code are NARF's.
// Linux kernel credits: see LICENSES.md.

//! Encryption policies and on-disk encryption contexts.
//!
//! A *policy* is what userspace sets and reads back through the ioctls
//! (`struct fscrypt_policy_v1` / `_v2`); a *context* is the policy plus
//! the inode's 16-byte nonce, the form a filesystem stores in a hidden
//! xattr (`struct fscrypt_context_v1` / `_v2`). Both layouts are the
//! uapi / on-disk ones from `Documentation/filesystems/fscrypt.rst`
//! ("Setting an encryption policy", "Encryption context"), byte for byte.
//!
//! [`Policy::supported`] is the acceptance rule of fscrypt.rst: the mode
//! pairs v1 and v2 allow, the flags each version allows (DIRECT_KEY,
//! IV_INO_LBLK_64 and IV_INO_LBLK_32 mutually exclusive), the
//! `log2_data_unit_size` range, and the filesystem properties the
//! IV_INO_LBLK flags need.

use alloc::vec::Vec;

use crate::FsError;

/// `FSCRYPT_POLICY_V1` (the v1 policy's version code is 0).
pub const POLICY_V1: u8 = 0;
/// `FSCRYPT_POLICY_V2`.
pub const POLICY_V2: u8 = 2;
/// `FSCRYPT_CONTEXT_V1`.
pub const CONTEXT_V1: u8 = 1;
/// `FSCRYPT_CONTEXT_V2`.
pub const CONTEXT_V2: u8 = 2;
/// `FSCRYPT_KEY_DESCRIPTOR_SIZE`.
pub const KEY_DESCRIPTOR_SIZE: usize = 8;
/// `FSCRYPT_KEY_IDENTIFIER_SIZE`.
pub const KEY_IDENTIFIER_SIZE: usize = 16;
/// `FSCRYPT_FILE_NONCE_SIZE`.
pub const NONCE_SIZE: usize = 16;
/// `sizeof(struct fscrypt_policy_v1)`.
pub const POLICY_V1_SIZE: usize = 12;
/// `sizeof(struct fscrypt_policy_v2)`.
pub const POLICY_V2_SIZE: usize = 24;
/// `sizeof(struct fscrypt_context_v1)`.
pub const CONTEXT_V1_SIZE: usize = 28;
/// `sizeof(struct fscrypt_context_v2)`; also the largest context.
pub const CONTEXT_V2_SIZE: usize = 40;

/// `FSCRYPT_MODE_*`.
pub mod mode {
    pub const AES_256_XTS: u8 = 1;
    pub const AES_256_CTS: u8 = 4;
    pub const AES_128_CBC: u8 = 5;
    pub const AES_128_CTS: u8 = 6;
    pub const SM4_XTS: u8 = 7;
    pub const SM4_CTS: u8 = 8;
    pub const ADIANTUM: u8 = 9;
    pub const AES_256_HCTR2: u8 = 10;
}

/// `FSCRYPT_POLICY_FLAG*`.
pub mod flags {
    pub const PAD_4: u8 = 0x00;
    pub const PAD_8: u8 = 0x01;
    pub const PAD_16: u8 = 0x02;
    pub const PAD_32: u8 = 0x03;
    pub const PAD_MASK: u8 = 0x03;
    pub const DIRECT_KEY: u8 = 0x04;
    pub const IV_INO_LBLK_64: u8 = 0x08;
    pub const IV_INO_LBLK_32: u8 = 0x10;
    /// Every flag a v1 policy may carry.
    pub const V1_VALID: u8 = PAD_MASK | DIRECT_KEY;
    /// Every flag a v2 policy may carry.
    pub const V2_VALID: u8 = PAD_MASK | DIRECT_KEY | IV_INO_LBLK_64 | IV_INO_LBLK_32;
}

/// One encryption mode: its crypto-API algorithm name and sizes
/// (fscrypt.rst "Supported modes"; the names are the crypto API's, so
/// whatever implementation the registry ranks highest — AES-NI, ARMv8
/// CE, an offload engine — does the work).
#[derive(Debug)]
pub struct ModeInfo {
    pub num: u8,
    pub friendly_name: &'static str,
    /// Crypto API algorithm name (`alloc_skcipher`).
    pub cipher: &'static str,
    /// Raw key bytes the mode takes.
    pub key_size: usize,
    /// Smallest master key a v2 policy with this mode accepts.
    pub security_strength: usize,
    /// IV bytes the mode takes (16, or 32 for the wide-block modes).
    pub iv_size: usize,
}

const MODES: [ModeInfo; 8] = [
    ModeInfo {
        num: mode::AES_256_XTS,
        friendly_name: "AES-256-XTS",
        cipher: "xts(aes)",
        key_size: 64,
        security_strength: 32,
        iv_size: 16,
    },
    ModeInfo {
        num: mode::AES_256_CTS,
        friendly_name: "AES-256-CBC-CTS",
        cipher: "cts(cbc(aes))",
        key_size: 32,
        security_strength: 32,
        iv_size: 16,
    },
    ModeInfo {
        num: mode::AES_128_CBC,
        friendly_name: "AES-128-CBC-ESSIV",
        cipher: "essiv(cbc(aes),sha256)",
        key_size: 16,
        security_strength: 16,
        iv_size: 16,
    },
    ModeInfo {
        num: mode::AES_128_CTS,
        friendly_name: "AES-128-CBC-CTS",
        cipher: "cts(cbc(aes))",
        key_size: 16,
        security_strength: 16,
        iv_size: 16,
    },
    ModeInfo {
        num: mode::SM4_XTS,
        friendly_name: "SM4-XTS",
        cipher: "xts(sm4)",
        key_size: 32,
        security_strength: 16,
        iv_size: 16,
    },
    ModeInfo {
        num: mode::SM4_CTS,
        friendly_name: "SM4-CBC-CTS",
        cipher: "cts(cbc(sm4))",
        key_size: 16,
        security_strength: 16,
        iv_size: 16,
    },
    ModeInfo {
        num: mode::ADIANTUM,
        friendly_name: "Adiantum",
        cipher: "adiantum(xchacha12,aes)",
        key_size: 32,
        security_strength: 32,
        iv_size: 32,
    },
    ModeInfo {
        num: mode::AES_256_HCTR2,
        friendly_name: "AES-256-HCTR2",
        cipher: "hctr2(aes)",
        key_size: 32,
        security_strength: 32,
        iv_size: 32,
    },
];

/// The mode numbered `num`, if fscrypt defines one.
pub fn mode_info(num: u8) -> Option<&'static ModeInfo> {
    MODES.iter().find(|m| m.num == num)
}

/// The filesystem properties a policy's validity depends on
/// (`struct fscrypt_operations`' flags plus the inode's block size).
#[derive(Clone, Copy, Debug)]
pub struct FsParams {
    /// `i_blkbits`.
    pub block_bits: u8,
    /// `s_maxbytes`.
    pub max_file_bytes: u64,
    /// `has_stable_inodes` (ext4: the `stable_inodes` compat feature).
    pub stable_inodes: bool,
    /// `has_32bit_inodes`.
    pub inodes_32bit: bool,
    /// `supports_subblock_data_units`.
    pub subblock_data_units: bool,
    /// log2 of the page size (IV_INO_LBLK_32 needs block size == page size).
    pub page_bits: u8,
    /// The inode is casefolded (v1 policies refuse it).
    pub casefolded: bool,
}

/// `fls64(x)`: one plus the index of the highest set bit, 0 for 0.
pub(crate) fn fls64(x: u64) -> u32 {
    64 - x.leading_zeros()
}

/// An encryption policy (`union fscrypt_policy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    V1 {
        contents: u8,
        filenames: u8,
        flags: u8,
        descriptor: [u8; KEY_DESCRIPTOR_SIZE],
    },
    V2 {
        contents: u8,
        filenames: u8,
        flags: u8,
        log2_data_unit_size: u8,
        reserved: [u8; 3],
        identifier: [u8; KEY_IDENTIFIER_SIZE],
    },
}

impl Policy {
    /// `fscrypt_policy_size`: the uapi struct size for `version`, or
    /// `None` for an unknown version (`-EINVAL`).
    pub fn uapi_size(version: u8) -> Option<usize> {
        match version {
            POLICY_V1 => Some(POLICY_V1_SIZE),
            POLICY_V2 => Some(POLICY_V2_SIZE),
            _ => None,
        }
    }

    /// Decode a uapi policy struct; `bytes` must be exactly
    /// [`Self::uapi_size`] of its version byte.
    pub fn from_uapi(bytes: &[u8]) -> Result<Self, FsError> {
        let version = *bytes.first().ok_or(FsError::InvalidData)?;
        if Self::uapi_size(version) != Some(bytes.len()) {
            return Err(FsError::InvalidData);
        }
        Ok(match version {
            POLICY_V1 => Policy::V1 {
                contents: bytes[1],
                filenames: bytes[2],
                flags: bytes[3],
                descriptor: bytes[4..12].try_into().unwrap(),
            },
            _ => Policy::V2 {
                contents: bytes[1],
                filenames: bytes[2],
                flags: bytes[3],
                log2_data_unit_size: bytes[4],
                reserved: bytes[5..8].try_into().unwrap(),
                identifier: bytes[8..24].try_into().unwrap(),
            },
        })
    }

    /// The uapi struct bytes.
    pub fn to_uapi(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(POLICY_V2_SIZE);
        match *self {
            Policy::V1 {
                contents,
                filenames,
                flags,
                descriptor,
            } => {
                out.extend_from_slice(&[POLICY_V1, contents, filenames, flags]);
                out.extend_from_slice(&descriptor);
            }
            Policy::V2 {
                contents,
                filenames,
                flags,
                log2_data_unit_size,
                reserved,
                identifier,
            } => {
                out.extend_from_slice(&[POLICY_V2, contents, filenames, flags]);
                out.push(log2_data_unit_size);
                out.extend_from_slice(&reserved);
                out.extend_from_slice(&identifier);
            }
        }
        out
    }

    pub fn version(&self) -> u8 {
        match self {
            Policy::V1 { .. } => POLICY_V1,
            Policy::V2 { .. } => POLICY_V2,
        }
    }

    pub fn contents_mode(&self) -> u8 {
        match *self {
            Policy::V1 { contents, .. } | Policy::V2 { contents, .. } => contents,
        }
    }

    pub fn filenames_mode(&self) -> u8 {
        match *self {
            Policy::V1 { filenames, .. } | Policy::V2 { filenames, .. } => filenames,
        }
    }

    pub fn flags(&self) -> u8 {
        match *self {
            Policy::V1 { flags, .. } | Policy::V2 { flags, .. } => flags,
        }
    }

    /// Filename padding: 4, 8, 16 or 32 bytes.
    pub fn padding(&self) -> usize {
        4 << (self.flags() & flags::PAD_MASK)
    }

    /// The key this policy needs.
    pub fn key_spec(&self) -> super::keyring::KeySpec {
        match *self {
            Policy::V1 { descriptor, .. } => super::keyring::KeySpec::Descriptor(descriptor),
            Policy::V2 { identifier, .. } => super::keyring::KeySpec::Identifier(identifier),
        }
    }

    /// `fscrypt_policy_v2_du_bits`: log2 of the contents data-unit size.
    pub fn data_unit_bits(&self, block_bits: u8) -> u8 {
        match *self {
            Policy::V2 {
                log2_data_unit_size,
                ..
            } if log2_data_unit_size != 0 => log2_data_unit_size,
            _ => block_bits,
        }
    }

    /// `fscrypt_supported_policy`: whether this policy may be set on (or
    /// used by) an inode of a filesystem with `fs`.
    pub fn supported(&self, fs: &FsParams) -> bool {
        let (contents, filenames, f) = (self.contents_mode(), self.filenames_mode(), self.flags());
        let v1_pair = matches!(
            (contents, filenames),
            (mode::AES_256_XTS, mode::AES_256_CTS)
                | (mode::AES_128_CBC, mode::AES_128_CTS)
                | (mode::ADIANTUM, mode::ADIANTUM)
        );
        // A DIRECT_KEY policy puts the nonce in the IV: both modes must be
        // the same one and take an IV of at least 8 + 16 bytes.
        let direct_ok = || {
            contents == filenames
                && mode_info(contents).is_some_and(|m| m.iv_size >= 8 + NONCE_SIZE)
        };
        match *self {
            Policy::V1 { .. } => {
                v1_pair
                    && f & !flags::V1_VALID == 0
                    && (f & flags::DIRECT_KEY == 0 || direct_ok())
                    && !fs.casefolded
            }
            Policy::V2 {
                log2_data_unit_size,
                reserved,
                ..
            } => {
                let pair = v1_pair
                    || matches!(
                        (contents, filenames),
                        (mode::AES_256_XTS, mode::AES_256_HCTR2) | (mode::SM4_XTS, mode::SM4_CTS)
                    );
                if !pair || f & !flags::V2_VALID != 0 {
                    return false;
                }
                let exclusive = [
                    flags::DIRECT_KEY,
                    flags::IV_INO_LBLK_64,
                    flags::IV_INO_LBLK_32,
                ]
                .iter()
                .filter(|&&b| f & b != 0)
                .count();
                if exclusive > 1 {
                    return false;
                }
                if log2_data_unit_size != 0 {
                    if !fs.subblock_data_units
                        || log2_data_unit_size > fs.block_bits
                        || log2_data_unit_size < 9
                    {
                        return false;
                    }
                    if log2_data_unit_size != fs.block_bits && f & flags::IV_INO_LBLK_32 != 0 {
                        return false;
                    }
                }
                if f & flags::DIRECT_KEY != 0 && !direct_ok() {
                    return false;
                }
                if f & (flags::IV_INO_LBLK_64 | flags::IV_INO_LBLK_32) != 0 {
                    let du_bits = u32::from(self.data_unit_bits(fs.block_bits));
                    let dun_bits =
                        fls64(fs.max_file_bytes.saturating_sub(1)).saturating_sub(du_bits);
                    if contents != mode::AES_256_XTS
                        || !fs.stable_inodes
                        || !fs.inodes_32bit
                        || dun_bits > 32
                        || (f & flags::IV_INO_LBLK_32 != 0 && fs.block_bits != fs.page_bits)
                    {
                        return false;
                    }
                }
                reserved == [0; 3]
            }
        }
    }

    /// `fscrypt_new_context`: this policy's context with `nonce`.
    pub fn context(&self, nonce: [u8; NONCE_SIZE]) -> Context {
        Context {
            policy: *self,
            nonce,
        }
    }
}

/// An inode's encryption context (`union fscrypt_context`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context {
    pub policy: Policy,
    pub nonce: [u8; NONCE_SIZE],
}

impl Context {
    /// `fscrypt_context_is_valid` + `fscrypt_policy_from_context`: the size
    /// must be exactly the version's, and the version known. Anything else
    /// is `InvalidData` (Linux `-EINVAL`, which the ioctls report as
    /// "a different policy": `EEXIST` from SET, `EINVAL` from GET).
    pub fn parse(bytes: &[u8]) -> Result<Self, FsError> {
        match (bytes.first(), bytes.len()) {
            (Some(&CONTEXT_V1), CONTEXT_V1_SIZE) => Ok(Context {
                policy: Policy::V1 {
                    contents: bytes[1],
                    filenames: bytes[2],
                    flags: bytes[3],
                    descriptor: bytes[4..12].try_into().unwrap(),
                },
                nonce: bytes[12..28].try_into().unwrap(),
            }),
            (Some(&CONTEXT_V2), CONTEXT_V2_SIZE) => Ok(Context {
                policy: Policy::V2 {
                    contents: bytes[1],
                    filenames: bytes[2],
                    flags: bytes[3],
                    log2_data_unit_size: bytes[4],
                    reserved: bytes[5..8].try_into().unwrap(),
                    identifier: bytes[8..24].try_into().unwrap(),
                },
                nonce: bytes[24..40].try_into().unwrap(),
            }),
            _ => Err(FsError::InvalidData),
        }
    }

    /// The on-disk bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.policy.to_uapi();
        // The context's version code differs from the policy's for v1.
        out[0] = match self.policy {
            Policy::V1 { .. } => CONTEXT_V1,
            Policy::V2 { .. } => CONTEXT_V2,
        };
        out.extend_from_slice(&self.nonce);
        out
    }
}
