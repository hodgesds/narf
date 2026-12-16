// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/rsa.c, crypto/rsa_helper.c.
// Linux kernel credits: see LICENSES.md.

//! The generic asymmetric algorithms: `rsa` (Linux `rsa-generic`,
//! `crypto/rsa.c`).
//!
//! `rsa` is raw RSA as an akcipher: keys are DER `RSAPublicKey` /
//! `RSAPrivateKey` ([`crate::rsa`]); `encrypt` is `m^e mod n` and
//! `decrypt` `c^d mod n` (CRT, constant-time, blinded with fresh
//! kernel entropy when it is available), both refusing inputs outside
//! `1 < x < n − 1` with [`CryptoError::BadLength`] and both returning
//! exactly `k` bytes (the modulus length). Offload engines register
//! the same name above the generic priority.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::{ready, AkcipherImpl, AlgInfo, CryptoError, CryptoFuture, Imp, Kind};
use crate::rsa::{RsaError, RsaPrivateKey, RsaPublicKey};

impl From<RsaError> for CryptoError {
    fn from(e: RsaError) -> Self {
        match e {
            RsaError::BadKey => CryptoError::BadKey,
            RsaError::OutOfRange | RsaError::BadLength => CryptoError::BadLength,
            RsaError::Decoding => CryptoError::Auth,
            RsaError::Fault => CryptoError::Hardware,
        }
    }
}

/// Fresh blinding randomness for a private operation with an `n` of
/// `k` bytes, or `None` when no entropy source answers (the
/// exponentiation is constant-time either way; blinding is depth).
fn blinding(k: usize) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let mut r = zeroize::Zeroizing::new(alloc::vec![0u8; k + 16]);
    crate::try_fill_random_bytes(&mut r).ok().map(|_| r)
}

/// RSA private operation on DER key `sk` (shared with the templates).
pub(crate) fn rsa_private(sk: &[u8], x: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let key = RsaPrivateKey::from_der(sk)?;
    let blind = blinding(key.public().size());
    Ok(key
        .private_op(x, blind.as_ref().map(|b| b.as_slice()))?
        .to_vec())
}

/// `rsa-generic`.
struct RsaGeneric;

impl AkcipherImpl for RsaGeneric {
    fn encrypt(&self, pk: &[u8], data: Vec<u8>) -> CryptoFuture {
        ready(
            RsaPublicKey::from_der(pk)
                .and_then(|k| k.public_op(&data))
                .map_err(CryptoError::from),
        )
    }

    fn decrypt(&self, sk: &[u8], data: Vec<u8>) -> CryptoFuture {
        ready(rsa_private(sk, &data))
    }
}

fn info(name: &str, driver: &str, kind: Kind, out: usize) -> AlgInfo {
    AlgInfo {
        name: String::from(name),
        driver: String::from(driver),
        priority: super::PRIORITY_GENERIC,
        kind,
        block_size: 0,
        out_size: out,
        iv_size: 0,
        key_sizes: Vec::new(),
        offload: false,
    }
}

/// The generic asymmetric set, registered with [`super::generic`]'s.
pub(super) fn algorithms() -> Vec<(AlgInfo, Imp)> {
    alloc::vec![(
        info("rsa", "rsa-generic", Kind::Akcipher, 0),
        Imp::Akcipher(Arc::new(RsaGeneric)),
    )]
}

#[path = "asym_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "asym_bulk.rs"]
mod bulk;
