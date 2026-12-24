// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/mldsa.c (the "mldsa44" /
// "mldsa65" / "mldsa87" sig algorithms, verify-only in Linux),
// crypto/asymmetric_keys/public_key.c (which selects them by name).
// Linux kernel credits: see LICENSES.md.

//! ML-DSA in the crypto API (`Kind::Sig`).
//!
//! - `mldsa44`, `mldsa65`, `mldsa87` — Linux's names. Pure ML-DSA
//!   (FIPS 204 Algorithms 2 and 3): the message is signed as given,
//!   with the request's context string. Linux registers these
//!   verify-only (`crypto_mldsa_sign` returns `-EOPNOTSUPP`); here they
//!   also sign.
//! - `hashmldsa44(sha256)` … `hashmldsa87(shake256)` — HashML-DSA
//!   (Algorithms 4 and 5) with SHA-256, SHA-512, SHAKE128 or SHAKE256
//!   as the pre-hash. Linux has no HashML-DSA algorithm; the names
//!   follow its `template(base,hash)` style. As with Linux's
//!   `ecdsa-*` and `pkcs1(rsa,…)`, the request's message is the
//!   digest `PH(M)` (32 bytes, or 64 for SHA-512 and SHAKE256).
//!
//! Private keys are the 32-byte seed `ξ` or the expanded `skEncode`
//! form; public keys and signatures are the FIPS 204 encodings.
//! `rnd` is 32 bytes for a hedged signature and empty for the
//! deterministic variant ([`super::DETERMINISTIC`]).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::api::testmgr::SigVector;
use crate::api::{ready, AlgInfo, CryptoError, CryptoFuture, Imp, Kind, SigImpl};

use super::kat::{Kat, KATS};
use super::{Error, ParamSet, PreHash};

/// The pre-hashes registered as `hashmldsa*(…)` names.
pub const REGISTERED_PREHASH: [PreHash; 4] = [
    PreHash::Sha256,
    PreHash::Sha512,
    PreHash::Shake128,
    PreHash::Shake256,
];

/// One registration: pure ML-DSA (`ph == None`) or HashML-DSA.
struct MlDsa {
    ps: ParamSet,
    ph: Option<PreHash>,
}

fn rnd_of(rnd: &[u8]) -> Result<[u8; 32], CryptoError> {
    match rnd.len() {
        0 => Ok(super::DETERMINISTIC),
        32 => {
            let mut r = [0u8; 32];
            r.copy_from_slice(rnd);
            Ok(r)
        }
        _ => Err(CryptoError::BadLength),
    }
}

impl SigImpl for MlDsa {
    fn public_key(&self, sk: &[u8]) -> CryptoFuture {
        ready(super::public_key(self.ps, sk).map_err(|_| CryptoError::BadKey))
    }

    fn sign(&self, sk: &[u8], msg: Vec<u8>, ctx: &[u8], rnd: &[u8]) -> CryptoFuture {
        let r = rnd_of(rnd).and_then(|mut rnd| {
            let out = match self.ph {
                None => super::sign(self.ps, sk, &msg, ctx, &rnd),
                Some(ph) => super::hash_sign_digest(self.ps, sk, &msg, ctx, ph, &rnd),
            };
            zeroize::Zeroize::zeroize(&mut rnd);
            out.map_err(|e| match e {
                Error::BadPrivateKey => CryptoError::BadKey,
                _ => CryptoError::BadLength,
            })
        });
        ready(r)
    }

    fn verify(&self, pk: &[u8], msg: Vec<u8>, ctx: &[u8], sig: Vec<u8>) -> CryptoFuture {
        let r = match self.ph {
            None => super::verify(self.ps, pk, &msg, ctx, &sig),
            Some(ph) => super::hash_verify_digest(self.ps, pk, &msg, ctx, ph, &sig),
        };
        ready(match r {
            Ok(()) => Ok(Vec::new()),
            Err(Error::ContextTooLong) => Err(CryptoError::BadLength),
            Err(_) => Err(CryptoError::Auth),
        })
    }

    fn rnd_len(&self) -> usize {
        super::RND_LEN
    }
}

/// The registration name for `ps` with pre-hash `ph`.
pub fn alg_name(ps: ParamSet, ph: Option<PreHash>) -> String {
    match ph {
        None => String::from(ps.linux_name()),
        Some(ph) => alloc::format!("hash{}({})", ps.linux_name(), ph.name()),
    }
}

/// The ML-DSA set as `(info, implementation)` pairs, at
/// [`crate::api::PRIORITY_GENERIC`].
pub fn algorithms() -> Vec<(AlgInfo, Imp)> {
    let mut v = Vec::new();
    for ps in ParamSet::ALL {
        let phs = core::iter::once(None).chain(REGISTERED_PREHASH.iter().copied().map(Some));
        for ph in phs {
            let name = alg_name(ps, ph);
            let info = AlgInfo {
                driver: alloc::format!("{name}-generic"),
                name,
                priority: crate::api::PRIORITY_GENERIC,
                kind: Kind::Sig,
                block_size: 0,
                out_size: ps.signature_len(),
                iv_size: 0,
                key_sizes: Vec::new(),
                offload: false,
            };
            v.push((info, Imp::Sig(Arc::new(MlDsa { ps, ph }))));
        }
    }
    v
}

const fn sv(k: Kat) -> SigVector {
    SigVector {
        sk: k.sk,
        pk: k.pk,
        msg: k.msg,
        ctx: k.ctx,
        rnd: k.rnd,
        sig: k.sig,
    }
}

/// [`KATS`] as testmgr vectors, in the same order.
static VECTORS: [SigVector; 18] = [
    sv(KATS[0]),
    sv(KATS[1]),
    sv(KATS[2]),
    sv(KATS[3]),
    sv(KATS[4]),
    sv(KATS[5]),
    sv(KATS[6]),
    sv(KATS[7]),
    sv(KATS[8]),
    sv(KATS[9]),
    sv(KATS[10]),
    sv(KATS[11]),
    sv(KATS[12]),
    sv(KATS[13]),
    sv(KATS[14]),
    sv(KATS[15]),
    sv(KATS[16]),
    sv(KATS[17]),
];

/// Known-answer vectors for the names [`algorithms`] registers: the
/// run of [`KATS`] entries under that name.
pub(crate) fn sig_kat(name: &str) -> Option<&'static [SigVector]> {
    let first = KATS.iter().position(|k| k.name == name)?;
    let len = KATS[first..].iter().take_while(|k| k.name == name).count();
    Some(&VECTORS[first..first + len])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every registered name has vectors, each KAT is reachable under
    /// its own name, and the self-tests pass (the same check
    /// `api::register` runs in the kernel).
    #[test]
    fn registrations_self_test() {
        for k in KATS.iter() {
            let v = sig_kat(k.name).unwrap();
            assert!(
                v.iter().any(|s| s.sig == k.sig && s.msg == k.msg),
                "{}",
                k.name
            );
        }
        assert_eq!(sig_kat("mldsa65").map(<[_]>::len), Some(2));
        assert!(sig_kat("hashmldsa65(sha3-256)").is_none());
        let algs = algorithms();
        assert_eq!(algs.len(), 15);
        for (info, imp) in algs.iter() {
            assert!(sig_kat(&info.name).is_some(), "{}", info.name);
            assert!(crate::api::testmgr::run(info, imp), "{}", info.name);
        }
    }
}
