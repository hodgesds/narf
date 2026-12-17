// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! # Cleanroom HKDF-SHA-256 Implementation
//!
//! Implementation of HMAC-based Key Derivation Function according to RFC 5869.
//! Reference: <https://datatracker.ietf.org/doc/html/rfc5869>

use zeroize::Zeroizing;

use crate::sha256::Sha256;

/// HMAC-SHA-256 implementation.
/// Reference: <https://datatracker.ietf.org/doc/html/rfc2104>
///
/// The padded key, both pads and the inner digest are wiped on return:
/// callers (TLS, SecureRing) pass traffic secrets as `key`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let mut hasher = Sha256::new();
        hasher.update(key);
        let hash = Zeroizing::new(hasher.finalize());
        k[..32].copy_from_slice(&hash[..]);
    } else {
        k[..key.len()].copy_from_slice(key);
    }

    let mut pad = Zeroizing::new([0u8; 64]);
    for (p, b) in pad.iter_mut().zip(k.iter()) {
        *p = b ^ 0x36;
    }
    let mut inner_hasher = Sha256::new();
    inner_hasher.update(&pad[..]);
    inner_hasher.update(data);
    let inner_hash = Zeroizing::new(inner_hasher.finalize());

    for (p, b) in pad.iter_mut().zip(k.iter()) {
        *p = b ^ 0x5c;
    }
    let mut outer_hasher = Sha256::new();
    outer_hasher.update(&pad[..]);
    outer_hasher.update(&inner_hash[..]);
    outer_hasher.finalize()
}

/// HKDF-Extract(salt, IKM) -> PRK
/// Reference: <https://datatracker.ietf.org/doc/html/rfc5869#section-2.2>
pub fn hkdf_extract(salt: Option<&[u8]>, ikm: &[u8]) -> [u8; 32] {
    let salt = salt.unwrap_or(&[0u8; 32]);
    hmac_sha256(salt, ikm)
}

/// HKDF-Expand(PRK, info, L) -> OKM
/// Reference: <https://datatracker.ietf.org/doc/html/rfc5869#section-2.3>
pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], l: usize) -> alloc::vec::Vec<u8> {
    let n = l.div_ceil(32);
    let mut okm = alloc::vec::Vec::with_capacity(n * 32);
    let mut t = alloc::vec::Vec::new();

    for i in 1..=(n as u8) {
        let mut data = alloc::vec::Vec::with_capacity(t.len() + info.len() + 1);
        data.extend_from_slice(&t);
        data.extend_from_slice(info);
        data.push(i);

        let hash = hmac_sha256(prk, &data);
        t = hash.to_vec();
        okm.extend_from_slice(&t);
    }

    okm.truncate(l);
    okm
}
