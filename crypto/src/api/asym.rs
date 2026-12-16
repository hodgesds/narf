// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/rsa.c, crypto/rsa_helper.c,
// crypto/ecdsa.c, crypto/ecdh.c, crypto/ecc.c.
// Linux kernel credits: see LICENSES.md.

//! The generic asymmetric algorithms: `rsa` (Linux `rsa-generic`,
//! `crypto/rsa.c`), `ecdsa-nist-p384` / `ecdsa-nist-p521` and
//! `ecdh-nist-p384` (`crypto/ecdsa.c`, `crypto/ecdh.c`).
//!
//! `rsa` is raw RSA as an akcipher: keys are DER `RSAPublicKey` /
//! `RSAPrivateKey` ([`crate::rsa`]); `encrypt` is `m^e mod n` and
//! `decrypt` `c^d mod n` (CRT, constant-time, blinded with fresh
//! kernel entropy when it is available), both refusing inputs outside
//! `1 < x < n − 1` with [`CryptoError::BadLength`] and both returning
//! exactly `k` bytes (the modulus length). Offload engines register
//! the same name above the generic priority.
//!
//! The NIST-curve algorithms use [`crate::ecc`] and NARF's P-256
//! encodings: the private key is the big-endian scalar (48 / 66
//! bytes), the ECDSA public key `04 ‖ X ‖ Y`, the signature `r ‖ s`
//! (P1363; the `x962(...)` template carries DER), the ECDH public value
//! `X ‖ Y` and the shared secret `X`. The digest may have any length
//! (its leftmost bits are used, FIPS 186-5 `bits2int`). Signing is
//! RFC 6979 deterministic and, as for P-256, needs the crate's
//! `ecdsa-sign` feature; without it `sign` is
//! [`CryptoError::NotFound`]. Linux 7.3 registers no `ecdh-nist-p521`,
//! so neither does this.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::{ready, AkcipherImpl, AlgInfo, CryptoError, CryptoFuture, Imp, Kind, KppImpl, SigImpl};
use crate::ecc::{ecdsa, Curve, P384, P521};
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

/// ECDSA over a generic curve (`ecdsa-nist-p384`, `ecdsa-nist-p521`).
struct EcdsaNist<const N: usize>(&'static Curve<N>);

impl<const N: usize> SigImpl for EcdsaNist<N> {
    fn public_key(&self, sk: &[u8]) -> CryptoFuture {
        ready(
            ecdsa::public_xy(self.0, sk)
                .map(|xy| [&[0x04u8][..], &xy].concat())
                .ok_or(CryptoError::BadKey),
        )
    }

    fn sign(&self, sk: &[u8], msg: Vec<u8>, ctx: &[u8], _rnd: &[u8]) -> CryptoFuture {
        if !ctx.is_empty() {
            return ready(Err(CryptoError::BadLength));
        }
        #[cfg(feature = "ecdsa-sign")]
        {
            ready(ecdsa::sign(self.0, sk, &msg).ok_or(CryptoError::BadKey))
        }
        #[cfg(not(feature = "ecdsa-sign"))]
        {
            let _ = (sk, msg);
            ready(Err(CryptoError::NotFound))
        }
    }

    fn verify(&self, pk: &[u8], msg: Vec<u8>, ctx: &[u8], sig: Vec<u8>) -> CryptoFuture {
        if !ctx.is_empty() {
            return ready(Err(CryptoError::BadLength));
        }
        ready(if ecdsa::verify(self.0, pk, &msg, &sig) {
            Ok(Vec::new())
        } else {
            Err(CryptoError::Auth)
        })
    }

    fn rnd_len(&self) -> usize {
        0
    }

    fn can_sign(&self) -> bool {
        cfg!(feature = "ecdsa-sign")
    }
}

/// ECDH over a generic curve (`ecdh-nist-p384`): an invalid secret or
/// peer value is [`CryptoError::BadKey`].
struct EcdhNist<const N: usize>(&'static Curve<N>);

impl<const N: usize> KppImpl for EcdhNist<N> {
    fn public_key(&self, secret: &[u8]) -> CryptoFuture {
        ready(ecdsa::public_xy(self.0, secret).ok_or(CryptoError::BadKey))
    }

    fn shared_secret(&self, secret: &[u8], peer: Vec<u8>) -> CryptoFuture {
        ready(
            ecdsa::ecdh(self.0, secret, &peer)
                .map(|z| z.to_vec())
                .ok_or(CryptoError::BadKey),
        )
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
    alloc::vec![
        (
            info("rsa", "rsa-generic", Kind::Akcipher, 0),
            Imp::Akcipher(Arc::new(RsaGeneric)),
        ),
        (
            info("ecdsa-nist-p384", "ecdsa-nist-p384-generic", Kind::Sig, 96),
            Imp::Sig(Arc::new(EcdsaNist(&P384))),
        ),
        (
            info("ecdsa-nist-p521", "ecdsa-nist-p521-generic", Kind::Sig, 132),
            Imp::Sig(Arc::new(EcdsaNist(&P521))),
        ),
        (
            info("ecdh-nist-p384", "ecdh-nist-p384-generic", Kind::Kpp, 48),
            Imp::Kpp(Arc::new(EcdhNist(&P384))),
        ),
    ]
}

#[path = "asym_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "asym_bulk.rs"]
mod bulk;
