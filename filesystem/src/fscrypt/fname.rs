// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2015, Google, Inc.
// Copyright (C) 2015, Motorola Mobility
// Linux sources for portions of this file:
// - fs/crypto/fname.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/fname.c
//   Original authors: Uday Savagaonkar, Jaegeuk Kim; Google, Inc.; Motorola Mobility
// - fs/crypto/fscrypt_private.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/fscrypt_private.h
//   Original authors: Michael Halcrow, Ildar Muslukhov, Uday Savagaonkar; Google, Inc.
// - fs/crypto/hooks.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/hooks.c
//   Original authors: the Linux fscrypt developers (the file names none)
// Related Linux source (v7.3-rc4): lib/base64.c, Documentation/filesystems/fscrypt.rst.
// Modified for NARF, 2026-12-15. The encrypted-name length rule, the no-key name layout
// (`struct fscrypt_nokey_name`) and its base64url encoding, and the
// encrypted symlink layout (`struct fscrypt_symlink_data`) follow those
// files.
// Linux kernel credits: see LICENSES.md.

//! Filename encryption sizes and the no-key name encoding.
//!
//! Names are NUL-padded to at least 16 bytes and then to the policy's
//! 4/8/16/32-byte boundary, capped at the filesystem's maximum
//! (fscrypt.rst "Filenames encryption").
//!
//! Without the key, a directory lists each entry under a *no-key name*
//! (fscrypt.rst "Filename hashing and encoding"): the base64url encoding
//! (RFC 4648 §5, no padding) of
//!
//! ```text
//! struct { le32 dirhash[2]; u8 bytes[149]; u8 sha256[32]; }
//! ```
//!
//! holding the filesystem's dirhash (zero when it has none), the ciphertext
//! when it is at most 149 bytes, or its first 149 bytes and the SHA-256 of
//! the rest. The encoding never exceeds NAME_MAX and never contains `/` or
//! NUL, and a lookup decodes it back to the ciphertext or to that hash.

use alloc::string::String;
use alloc::vec::Vec;

use super::policy::Policy;

/// Bytes of ciphertext a no-key name carries in full.
pub const NOKEY_BYTES: usize = 149;
/// `FSCRYPT_NOKEY_NAME_MAX`: 8 + 149 + 32.
pub const NOKEY_NAME_MAX: usize = 8 + NOKEY_BYTES + 32;
/// Its base64 length (252).
pub const NOKEY_NAME_MAX_ENCODED: usize = (NOKEY_NAME_MAX * 4).div_ceil(3);
/// `FSCRYPT_FNAME_MIN_MSG_LEN`.
pub const MIN_MSG_LEN: usize = 16;

/// `__fscrypt_fname_encrypted_size`: the on-disk length of a `len`-byte
/// name, or `None` if `len` exceeds `max_len`.
pub fn encrypted_len(policy: &Policy, len: usize, max_len: usize) -> Option<usize> {
    if len > max_len {
        return None;
    }
    let pad = policy.padding();
    let l = len.max(MIN_MSG_LEN).div_ceil(pad) * pad;
    Some(l.min(max_len))
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url, unpadded.
pub fn base64url_encode(src: &[u8]) -> String {
    let mut out = String::with_capacity((src.len() * 4).div_ceil(3));
    for chunk in src.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(B64URL[(n >> (18 - 6 * i)) as usize & 63]));
        }
    }
    out
}

/// Strict unpadded base64url decode (Linux `base64_decode` with
/// `BASE64_URLSAFE`, no padding): any other character, a length of 1 mod 4,
/// or nonzero trailing bits is `None`.
pub fn base64url_decode(src: &[u8]) -> Option<Vec<u8>> {
    if src.len() % 4 == 1 {
        return None;
    }
    let val = |c: u8| B64URL.iter().position(|&x| x == c).map(|p| p as u32);
    let mut out = Vec::with_capacity(src.len() * 3 / 4);
    for chunk in src.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        let bytes = chunk.len() - 1;
        let rest = n & ((1 << (24 - 8 * bytes as u32)) - 1);
        if rest != 0 {
            return None;
        }
        for i in 0..bytes {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(out)
}

/// SHA-256 through the crypto API. The generic implementation is always
/// registered, so the lookup only fails on an allocation failure, which
/// yields a digest no name matches.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    narf_crypto::api::alloc_hash("sha256")
        .and_then(|h| h.digest_sync(data))
        .ok()
        .and_then(|d| d.try_into().ok())
        .unwrap_or([0xff; 32])
}

/// `fscrypt_fname_disk_to_usr` without the key: the no-key name of the
/// on-disk ciphertext `ct` with dirhash `(hash, minor)`.
pub fn nokey_name(hash: u32, minor: u32, ct: &[u8]) -> String {
    let mut raw = Vec::with_capacity(NOKEY_NAME_MAX);
    raw.extend_from_slice(&hash.to_le_bytes());
    raw.extend_from_slice(&minor.to_le_bytes());
    if ct.len() <= NOKEY_BYTES {
        raw.extend_from_slice(ct);
    } else {
        raw.extend_from_slice(&ct[..NOKEY_BYTES]);
        raw.extend_from_slice(&sha256(&ct[NOKEY_BYTES..]));
    }
    base64url_encode(&raw)
}

/// A decoded no-key name (`struct fscrypt_name` with `is_nokey_name`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NokeyName {
    pub hash: u32,
    pub minor: u32,
    /// The full ciphertext, when the name carries it.
    pub disk_name: Option<Vec<u8>>,
    /// Otherwise its first 149 bytes and the SHA-256 of the rest.
    pub prefix: Vec<u8>,
    pub sha256: [u8; 32],
}

/// `fscrypt_setup_filename`'s no-key branch: `None` for a name that cannot
/// be a no-key name (the lookup is then `-ENOENT`).
pub fn decode_nokey_name(name: &[u8]) -> Option<NokeyName> {
    if name.len() > NOKEY_NAME_MAX_ENCODED {
        return None;
    }
    let raw = base64url_decode(name)?;
    if raw.len() < 8 + 1 || (raw.len() > 8 + NOKEY_BYTES && raw.len() != NOKEY_NAME_MAX) {
        return None;
    }
    let hash = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let minor = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    if raw.len() == NOKEY_NAME_MAX {
        Some(NokeyName {
            hash,
            minor,
            disk_name: None,
            prefix: raw[8..8 + NOKEY_BYTES].to_vec(),
            sha256: raw[8 + NOKEY_BYTES..].try_into().unwrap(),
        })
    } else {
        Some(NokeyName {
            hash,
            minor,
            disk_name: Some(raw[8..].to_vec()),
            prefix: Vec::new(),
            sha256: [0; 32],
        })
    }
}

impl NokeyName {
    /// `fscrypt_match_name` for a no-key name against on-disk name `de`.
    pub fn matches(&self, de: &[u8]) -> bool {
        match &self.disk_name {
            Some(d) => d.as_slice() == de,
            None => {
                de.len() > NOKEY_BYTES
                    && de[..NOKEY_BYTES] == self.prefix[..]
                    && sha256(&de[NOKEY_BYTES..]) == self.sha256
            }
        }
    }
}

/// `struct fscrypt_symlink_data` on disk: `le16 len ‖ ciphertext`, plus
/// the trailing NUL the filesystem stores after it.
pub fn symlink_disk(ct: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ct.len() + 3);
    out.extend_from_slice(&(ct.len() as u16).to_le_bytes());
    out.extend_from_slice(ct);
    out
}

/// The ciphertext of an encrypted symlink whose stored target is `disk`
/// (at most `max_size` bytes, the filesystem's limit): `None` for a
/// malformed one (`-EUCLEAN`).
pub fn symlink_ciphertext(disk: &[u8], max_size: usize) -> Option<&[u8]> {
    if disk.len() < 2 {
        return None;
    }
    let len = usize::from(u16::from_le_bytes([disk[0], disk[1]]));
    if len == 0 || len + 2 > disk.len() || len + 2 - 1 > max_size {
        return None;
    }
    Some(&disk[2..2 + len])
}
