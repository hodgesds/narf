// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no authenticated
// IPC ring; HKDF is crypto/hkdf.c, which this does not use).
// Linux kernel credits: see LICENSES.md.

//! SecureRing key schedule: transcript hash, HKDF-SHA-256 and the
//! labelled expansion every derived secret goes through.
//!
//! The shape is TLS 1.3's (RFC 8446 §7.1) with SecureRing's own label
//! prefix, so no SecureRing secret can equal a TLS one even under the
//! same input keying material:
//!
//! ```text
//! Expand-Label(S, L, C, n) = HKDF-Expand(S, HkdfLabel, n)
//! HkdfLabel = BE16(n) ‖ u8(len("nsr1 " ‖ L)) ‖ "nsr1 " ‖ L ‖ u8(len C) ‖ C
//! ```
//!
//! HKDF is RFC 5869 over the in-tree HMAC-SHA-256
//! ([`crate::hkdf::hmac_sha256`]); every buffer that holds keying
//! material here is `Zeroizing`.
//!
//! - RFC 5869 — HKDF. <https://datatracker.ietf.org/doc/html/rfc5869>
//! - RFC 8446 §7.1 — HKDF-Expand-Label.
//!   <https://datatracker.ietf.org/doc/html/rfc8446#section-7.1>

use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::hkdf::hmac_sha256;
use crate::sha256::Sha256;

/// A 32-byte secret, wiped on drop.
pub type Secret = Zeroizing<[u8; 32]>;

/// Prefix of every SecureRing HKDF label.
pub const LABEL_PREFIX: &[u8] = b"nsr1 ";

/// HKDF-Extract salt of the handshake secret.
pub const HANDSHAKE_SALT: &[u8] = b"NARF SecureRing v1";

/// SHA-256 of `data` (the transcript hash).
pub fn hash(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// HMAC-SHA-256 (RFC 2104).
pub fn hmac(key: &[u8], data: &[u8]) -> Secret {
    Zeroizing::new(hmac_sha256(key, data))
}

/// HKDF-Extract(salt, IKM) (RFC 5869 §2.2).
pub fn extract(salt: &[u8], ikm: &[u8]) -> Secret {
    hmac(salt, ikm)
}

/// HKDF-Expand(PRK, info, L) into `out` (RFC 5869 §2.3). `out` must be
/// at most 255 × 32 bytes; callers here ask for at most 32.
pub fn expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    let mut t: Secret = Zeroizing::new([0u8; 32]);
    let mut t_len = 0;
    let mut buf = Zeroizing::new(Vec::with_capacity(32 + info.len() + 1));
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        buf.clear();
        buf.extend_from_slice(&t[..t_len]);
        buf.extend_from_slice(info);
        buf.push((i + 1) as u8);
        *t = hmac_sha256(prk, &buf);
        t_len = 32;
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
}

/// Expand-Label(secret, label, context, out.len()).
pub fn expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let full = LABEL_PREFIX.len() + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full + 1 + context.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full as u8);
    info.extend_from_slice(LABEL_PREFIX);
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    expand(secret, &info, out);
}

/// Expand-Label to a fresh 32-byte secret.
pub fn derive(secret: &[u8; 32], label: &[u8], context: &[u8]) -> Secret {
    let mut out: Secret = Zeroizing::new([0u8; 32]);
    expand_label(secret, label, context, &mut out[..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 5869 Appendix A.1 (HKDF-SHA-256, basic test case).
    #[test]
    fn hkdf_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt = unhex("000102030405060708090a0b0c");
        let info = unhex("f0f1f2f3f4f5f6f7f8f9");
        let prk = extract(&salt, &ikm);
        assert_eq!(
            prk[..],
            unhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")[..]
        );
        let mut okm = [0u8; 42];
        expand(&prk, &info, &mut okm);
        assert_eq!(
            okm[..],
            unhex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
                 34007208d5b887185865"
            )[..]
        );
    }

    /// Pins the HkdfLabel encoding (RFC 8446 §7.1 layout, "nsr1 "
    /// prefix) against a hand-built `info`.
    #[test]
    fn label_layout() {
        let secret = [7u8; 32];
        let mut a = [0u8; 12];
        expand_label(&secret, b"iv", b"", &mut a);
        let mut info = Vec::new();
        info.extend_from_slice(&12u16.to_be_bytes());
        info.push(7);
        info.extend_from_slice(b"nsr1 iv");
        info.push(0);
        let mut b = [0u8; 12];
        expand(&secret, &info, &mut b);
        assert_eq!(a, b);
        assert_ne!(
            derive(&secret, b"i ap", b"x")[..],
            derive(&secret, b"r ap", b"x")[..]
        );
    }
}
