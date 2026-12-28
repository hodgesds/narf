// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/rsa-pkcs1pad.c,
// crypto/rsassa-pkcs1.c, crypto/ecdsa-x962.c, crypto/ecdsa-p1363.c,
// crypto/algapi.c (crypto_grab_spawn).
// Linux kernel credits: see LICENSES.md.

//! The asymmetric templates, instantiated on lookup over the best
//! tested inner algorithm (Linux `crypto_lookup_template`):
//!
//! - `pkcs1pad(rsa)` (akcipher): RSAES-PKCS1-v1_5 (RFC 8017 §7.2).
//!   `encrypt` takes at most `k − 11` bytes and returns `k`, padding
//!   with fresh non-zero random bytes; `decrypt` takes exactly `k`
//!   bytes and refuses a block that is not `00 02 PS(≥ 8 non-zero) 00`
//!   with [`CryptoError::Auth`]. Keys are the inner `rsa`'s DER.
//! - `pkcs1(rsa,<hash>)` (sig): RSASSA-PKCS1-v1_5 (RFC 8017 §8.2) over
//!   a digest the caller computed, for the hashes Linux names (`none`,
//!   `md5`, `sha1`, `rmd160`, `sha224`, `sha256`, `sha384`, `sha512`,
//!   `sha3-256`, `sha3-384`, `sha3-512`). The digest must have the
//!   hash's length (`none`: any that fits), the signature `k` bytes;
//!   either wrong is [`CryptoError::BadLength`], a signature that does
//!   not verify [`CryptoError::Auth`].
//! - `x962(ecdsa-nist-p256|p384|p521)` (sig): the signature is the DER
//!   `Ecdsa-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`, X9.62 /
//!   RFC 3279), decoded strictly (minimal lengths and integers, no
//!   trailing bytes, each value at most the curve's byte length); a
//!   signature that does not decode does not verify
//!   ([`CryptoError::Auth`]). Signing emits minimal DER.
//! - `p1363(ecdsa-nist-p256|p384|p521)` (sig): `r ‖ s`, exactly twice
//!   the curve's byte length (IEEE P1363), else
//!   [`CryptoError::BadLength`].
//!
//! An instance's driver names its inner's (`pkcs1pad(rsa-generic)`)
//! and it takes the inner's priority, so an offload `rsa` registered
//! later gets its own instance the next time the template name is
//! looked up, and the instance over an inner that has since been
//! unregistered is removed (Linux `crypto_remove_spawns`).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use zeroize::{Zeroize, Zeroizing};

use super::{
    ready, AkcipherImpl, AlgInfo, CryptoError, CryptoFuture, Entry, Imp, IrqSafeSpinLock, Kind,
    SigImpl, ALGS,
};
use narf_lib::tcb_arena::{TcbArc, TcbString, TcbVec};

use crate::rsa;

/// `(instance driver, inner entry)` of every instance this module
/// registered, to retire instances whose inner is gone.
static INSTANCES: IrqSafeSpinLock<TcbVec<(TcbString, TcbArc<Entry>)>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// Modulus length of DER `RSAPublicKey` `pk`.
fn public_len(pk: &[u8]) -> Result<usize, CryptoError> {
    Ok(rsa::modulus_len(rsa::parse_public_der(pk)?.n)?)
}

/// Modulus length of DER `RSAPrivateKey` `sk`.
fn private_len(sk: &[u8]) -> Result<usize, CryptoError> {
    Ok(rsa::modulus_len(rsa::parse_private_der(sk)?.n)?)
}

/// An inner result as exactly `k` bytes: an engine may drop leading
/// zeros (Linux pads them back); anything longer than `k` with a
/// non-zero excess is an engine fault.
fn fit(mut v: Vec<u8>, k: usize) -> Result<Vec<u8>, CryptoError> {
    if v.len() > k {
        let extra = v.len() - k;
        if v[..extra].iter().any(|&b| b != 0) {
            v.zeroize();
            return Err(CryptoError::Hardware);
        }
        v.drain(..extra);
    } else if v.len() < k {
        let pad = k - v.len();
        v.splice(0..0, core::iter::repeat_n(0u8, pad));
    }
    Ok(v)
}

/// Fill `out` with random non-zero bytes (the RSAES-PKCS1-v1_5 PS).
fn nonzero_random(out: &mut [u8]) -> Result<(), CryptoError> {
    let mut filled = 0;
    while filled < out.len() {
        let mut pool = Zeroizing::new(vec![0u8; 2 * (out.len() - filled) + 16]);
        crate::try_fill_random_bytes(&mut pool).map_err(|_| CryptoError::Entropy)?;
        for &b in pool.iter().filter(|&&b| b != 0) {
            if filled == out.len() {
                break;
            }
            out[filled] = b;
            filled += 1;
        }
    }
    Ok(())
}

/// `pkcs1pad(<rsa>)`.
struct Pkcs1Pad {
    inner: Arc<dyn AkcipherImpl>,
}

impl AkcipherImpl for Pkcs1Pad {
    fn encrypt(&self, pk: &[u8], data: Vec<u8>) -> CryptoFuture {
        let k = match public_len(pk) {
            Ok(k) => k,
            Err(e) => return ready(Err(e)),
        };
        if data.len() + 11 > k {
            return ready(Err(CryptoError::BadLength));
        }
        let mut ps = Zeroizing::new(vec![0u8; k - data.len() - 3]);
        if let Err(e) = nonzero_random(&mut ps) {
            return ready(Err(e));
        }
        let em = match rsa::eme_pkcs1_encode(&data, k, &ps) {
            Ok(em) => em,
            Err(e) => return ready(Err(e.into())),
        };
        let fut = self.inner.encrypt(pk, em.to_vec());
        Box::pin(async move { fit(fut.await?, k) })
    }

    fn decrypt(&self, sk: &[u8], data: Vec<u8>) -> CryptoFuture {
        let k = match private_len(sk) {
            Ok(k) => k,
            Err(e) => return ready(Err(e)),
        };
        if data.len() != k {
            return ready(Err(CryptoError::BadLength));
        }
        let fut = self.inner.decrypt(sk, data);
        Box::pin(async move {
            let em = Zeroizing::new(fit(fut.await?, k)?);
            Ok(rsa::eme_pkcs1_decode(&em)?.to_vec())
        })
    }
}

/// `pkcs1(<rsa>,<hash>)`.
struct Pkcs1Sig {
    inner: Arc<dyn AkcipherImpl>,
    prefix: &'static [u8],
}

impl SigImpl for Pkcs1Sig {
    fn public_key(&self, sk: &[u8]) -> CryptoFuture {
        ready(
            rsa::RsaPrivateKey::from_der(sk)
                .map(|k| k.public_der())
                .map_err(CryptoError::from),
        )
    }

    fn sign(&self, sk: &[u8], msg: Vec<u8>, ctx: &[u8], rnd: &[u8]) -> CryptoFuture {
        if !ctx.is_empty() || !rnd.is_empty() {
            return ready(Err(CryptoError::BadLength));
        }
        let k = match private_len(sk) {
            Ok(k) => k,
            Err(e) => return ready(Err(e)),
        };
        let em = match rsa::emsa_pkcs1_encode(self.prefix, &msg, k) {
            Ok(em) => em,
            Err(e) => return ready(Err(e.into())),
        };
        let fut = self.inner.decrypt(sk, em);
        Box::pin(async move { fit(fut.await?, k) })
    }

    fn verify(&self, pk: &[u8], msg: Vec<u8>, ctx: &[u8], sig: Vec<u8>) -> CryptoFuture {
        if !ctx.is_empty() {
            return ready(Err(CryptoError::BadLength));
        }
        let k = match public_len(pk) {
            Ok(k) => k,
            Err(e) => return ready(Err(e)),
        };
        if sig.len() != k {
            return ready(Err(CryptoError::BadLength));
        }
        let want = match rsa::emsa_pkcs1_encode(self.prefix, &msg, k) {
            Ok(w) => w,
            Err(e) => return ready(Err(e.into())),
        };
        let fut = self.inner.encrypt(pk, sig);
        Box::pin(async move {
            let em = match fut.await {
                Ok(v) => fit(v, k)?,
                // A signature value not below n does not verify.
                Err(CryptoError::BadLength) => return Err(CryptoError::Auth),
                Err(e) => return Err(e),
            };
            let diff = em.iter().zip(&want).fold(0u8, |a, (x, y)| a | (x ^ y));
            if diff == 0 {
                Ok(Vec::new())
            } else {
                Err(CryptoError::Auth)
            }
        })
    }

    fn rnd_len(&self) -> usize {
        0
    }
}

/// The `r ‖ s` (each `len` bytes) of a strict DER `Ecdsa-Sig-Value`.
pub(super) fn x962_decode(sig: &[u8], len: usize) -> Option<Vec<u8>> {
    let v = rsa::der_uint_seq(sig, 2)?;
    let mut out = vec![0u8; 2 * len];
    for (i, x) in v.iter().enumerate() {
        if x.len() > len {
            return None;
        }
        out[(i + 1) * len - x.len()..(i + 1) * len].copy_from_slice(x);
    }
    Some(out)
}

/// Minimal DER `Ecdsa-Sig-Value` of `r ‖ s`.
pub(super) fn x962_encode(rs: &[u8]) -> Vec<u8> {
    let (r, s) = rs.split_at(rs.len() / 2);
    let mut body = Vec::with_capacity(rs.len() + 6);
    rsa::der_uint(&mut body, r);
    rsa::der_uint(&mut body, s);
    rsa::der_seq(&body)
}

/// Byte length of the curve under an ECDSA name the encoding
/// templates accept.
fn ecdsa_len(inner: &str) -> Option<usize> {
    Some(match inner {
        "ecdsa-nist-p256" => 32,
        "ecdsa-nist-p384" => 48,
        "ecdsa-nist-p521" => 66,
        _ => return None,
    })
}

/// `x962(<ecdsa>)` (`der`) or `p1363(<ecdsa>)` over an inner taking
/// `r ‖ s`.
struct EcdsaEncoding {
    inner: Arc<dyn SigImpl>,
    len: usize,
    der: bool,
}

impl SigImpl for EcdsaEncoding {
    fn public_key(&self, sk: &[u8]) -> CryptoFuture {
        self.inner.public_key(sk)
    }

    fn sign(&self, sk: &[u8], msg: Vec<u8>, ctx: &[u8], rnd: &[u8]) -> CryptoFuture {
        let fut = self.inner.sign(sk, msg, ctx, rnd);
        let (len, der) = (self.len, self.der);
        Box::pin(async move {
            let rs = fut.await?;
            if rs.len() != 2 * len {
                return Err(CryptoError::Hardware);
            }
            Ok(if der { x962_encode(&rs) } else { rs })
        })
    }

    fn verify(&self, pk: &[u8], msg: Vec<u8>, ctx: &[u8], sig: Vec<u8>) -> CryptoFuture {
        let rs = if self.der {
            match x962_decode(&sig, self.len) {
                Some(rs) => rs,
                None if ctx.is_empty() => return ready(Err(CryptoError::Auth)),
                None => return ready(Err(CryptoError::BadLength)),
            }
        } else if sig.len() == 2 * self.len {
            sig
        } else {
            return ready(Err(CryptoError::BadLength));
        };
        self.inner.verify(pk, msg, ctx, rs)
    }

    fn rnd_len(&self) -> usize {
        self.inner.rnd_len()
    }

    fn can_sign(&self) -> bool {
        self.inner.can_sign()
    }
}

/// Instantiate the template `name` asks for over the current best
/// `inner_name` of `inner_kind`, unless that instance exists; drop
/// instances whose inner entry has left the registry first.
/// `suffix` follows the inner driver in the instance driver
/// (`pkcs1(rsa-generic,sha256)`).
fn spawn(
    name: &str,
    kind: Kind,
    tmpl: &str,
    inner_name: &str,
    inner_kind: Kind,
    suffix: &str,
    make: impl FnOnce(&Imp) -> Option<Imp>,
) {
    retire_orphans();
    let Some(base) = super::best(inner_name, inner_kind) else {
        return;
    };
    let driver = format!("{tmpl}({}{suffix})", base.info.driver);
    if ALGS.lock().iter().any(|e| e.info.driver == driver) {
        return;
    }
    let Some(imp) = make(&base.imp) else {
        return;
    };
    let info = AlgInfo {
        name: String::from(name),
        driver: driver.clone(),
        priority: base.info.priority,
        kind,
        block_size: 0,
        out_size: base.info.out_size,
        iv_size: 0,
        key_sizes: Vec::new(),
        offload: base.info.offload,
    };
    // `Duplicate`: a racing lookup registered it first. A failed
    // self-test still leaves a (never selected) entry to retire later.
    if super::register_spawned(info, imp) != Err(CryptoError::Duplicate) {
        INSTANCES
            .lock()
            .push((TcbString::copy_from_str(&driver), base));
    }
}

/// Unregister instances whose inner entry is no longer registered.
fn retire_orphans() {
    let tracked: TcbVec<(TcbString, TcbArc<Entry>)> = INSTANCES.lock().clone();
    if tracked.is_empty() {
        return;
    }
    let (live, gone): (Vec<_>, Vec<_>) = {
        let algs = ALGS.lock();
        tracked.into_iter().partition(|(driver, inner)| {
            algs.iter().any(|e| TcbArc::ptr_eq(e, inner))
                && algs
                    .iter()
                    .any(|e| e.info.driver.as_str() == driver.as_str())
        })
    };
    if gone.is_empty() {
        return;
    }
    for (driver, _) in &gone {
        super::unregister(driver);
    }
    let mut inst = INSTANCES.lock();
    inst.retain(|(d, _)| live.iter().any(|(l, _)| l.as_str() == d.as_str()));
}

/// Instantiate the template behind `name` for a lookup of `kind`, if
/// `name` is one (called by [`super::lookup`] before it selects).
pub(super) fn instantiate(name: &str, kind: Kind) {
    let Some((tmpl, args)) = name.strip_suffix(')').and_then(|s| s.split_once('(')) else {
        return;
    };
    match (kind, tmpl) {
        (Kind::Akcipher, "pkcs1pad") => spawn(
            name,
            kind,
            tmpl,
            args,
            Kind::Akcipher,
            "",
            |inner| match inner {
                Imp::Akcipher(a) => Some(Imp::Akcipher(Arc::new(Pkcs1Pad { inner: a.clone() }))),
                _ => None,
            },
        ),
        (Kind::Sig, "pkcs1") => {
            let Some((inner, hash)) = args.split_once(',') else {
                return;
            };
            let Some(prefix) = rsa::digest_info_prefix(hash) else {
                return;
            };
            spawn(
                name,
                kind,
                tmpl,
                inner,
                Kind::Akcipher,
                &format!(",{hash}"),
                |i| match i {
                    Imp::Akcipher(a) => Some(Imp::Sig(Arc::new(Pkcs1Sig {
                        inner: a.clone(),
                        prefix,
                    }))),
                    _ => None,
                },
            )
        }
        (Kind::Sig, "x962" | "p1363") => {
            let Some(len) = ecdsa_len(args) else {
                return;
            };
            let der = tmpl == "x962";
            spawn(name, kind, tmpl, args, Kind::Sig, "", |i| match i {
                Imp::Sig(s) => Some(Imp::Sig(Arc::new(EcdsaEncoding {
                    inner: s.clone(),
                    len,
                    der,
                }))),
                _ => None,
            })
        }
        _ => {}
    }
}
