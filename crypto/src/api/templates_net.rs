// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2007-2015 Herbert Xu <herbert@gondor.apana.org.au>
// Copyright (C) 2010 secunet Security Networks AG
// Copyright (C) 2010 Steffen Klassert <steffen.klassert@secunet.com>
// Linux sources for portions of this file:
// - crypto/authenc.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/authenc.c
//   Original authors: Herbert Xu
// - crypto/authencesn.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/authencesn.c
//   Original authors: Steffen Klassert, secunet Security Networks AG, Herbert Xu
// - crypto/seqiv.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/seqiv.c
//   Original authors: Herbert Xu
// - crypto/echainiv.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/echainiv.c
//   Original authors: Herbert Xu
// Modified for NARF, 2026-12-15. Adapted from those files: the
// `crypto_authenc_extractkeys` key-blob checks (the blob format itself is
// the interface of include/crypto/authenc.h), authencesn's MAC input
// order, seqiv's IV (sequence number XOR salt) and echainiv's IV
// ((salt | 1) * sequence number per 64-bit word) with its zeroed,
// encrypted IV slot. NARF's own: the Rust templates over the registry's
// request futures, the NARF AAD convention, the instantiation, self-test
// and fuzz hooks.
// Related Linux source (v7.3-rc4): crypto/geniv.c, crypto/ctr.c
// (rfc3686), crypto/chacha20poly1305.c (rfc7539esp), crypto/testmgr.c,
// include/crypto/authenc.h. rfc3686 and rfc7539esp follow RFC 3686 §4
// and RFC 7634 §2.
// Linux kernel credits: see LICENSES.md.

//! Templates network consumers instantiate: the transforms IPsec ESP
//! (RFC 4303) and AF_ALG users name. Like `hmac(...)`, each is built
//! on a registry miss over the best tested inner implementations
//! ([`instantiate`], Linux `crypto_lookup_template`), self-tested and
//! registered, so a CPU or offload implementation of an inner
//! algorithm is what the instance runs on.
//!
//! - `authenc(<keyed hash>,<skcipher>)` (Linux `crypto/authenc.c`):
//!   encrypt-then-MAC. The MAC covers `AAD ‖ ciphertext` and is
//!   truncated to the tag length (any 1..=digest size; IPsec uses 12
//!   for HMAC-SHA-1 and half the digest for SHA-2). The key is the
//!   `crypto_authenc_extractkeys` blob ([`authenc_key_blob`],
//!   [`authenc_extract_keys`]).
//! - `authencesn(...)` (`crypto/authencesn.c`): the same with ESP's
//!   extended sequence numbers. The AAD is `SPI ‖ seq_hi ‖ seq_lo ‖ …`
//!   (at least 8 bytes) and the MAC covers `SPI ‖ seq_lo ‖ … ‖
//!   ciphertext ‖ seq_hi` (RFC 4303 §3.3.2.1), the high half moved
//!   behind the payload as the ICV computation places it.
//! - `rfc3686(<ctr skcipher>)` (`crypto/ctr.c`): AES-CTR for ESP. The
//!   key carries a 4-byte nonce after the AES key; the 8-byte IV forms
//!   the counter block `nonce ‖ IV ‖ 0x00000001`.
//! - `rfc7539esp(chacha20,poly1305)` (`crypto/chacha20poly1305.c`,
//!   RFC 7634): over `rfc7539(chacha20,poly1305)`, the key carrying a
//!   4-byte salt, nonce `salt ‖ IV`.
//! - `seqiv(<aead>)` and `echainiv(<aead>)` (`crypto/seqiv.c`,
//!   `crypto/echainiv.c`): IV generators. Encryption takes the request
//!   IV as the sequence number (its last 8 bytes, big-endian, as ESP
//!   fills it) and returns `IV ‖ ciphertext ‖ tag`: seqiv's IV is
//!   `seq ⊕ salt`, unique per key whenever the sequence number is;
//!   echainiv encrypts a zero block at the IV slot under the IV
//!   `(salt | 1) · seq` so the slot's ciphertext — unpredictable without
//!   the key — becomes the CBC IV. Decryption takes `IV ‖ ciphertext ‖
//!   tag` and ignores the request IV, as Linux's overwrites it from the
//!   packet. seqiv needs an 8-byte inner IV (`rfc4106(gcm(aes))`,
//!   `rfc4309(ccm(aes))`, `rfc4543(gcm(aes))`, `rfc7539esp(...)`,
//!   `authenc(...,rfc3686(ctr(aes)))`); echainiv only makes a decryptable
//!   packet over CBC, so it takes `authenc`/`authencesn` over `cbc(...)`.
//!
//! The associated data a NARF request carries for the ESP AEADs is the
//! ESP header alone; Linux appends the IV to it and the combined modes
//! strip it again. The IV generators restore the Linux layout where it
//! matters: under `authenc`/`authencesn` the IV is authenticated, so the
//! generator appends it to the inner request's AAD; the combined modes
//! (`rfc4106`, `rfc4309`, `rfc4543`, `rfc7539esp`) take it as the nonce
//! only (RFC 4106 §5, RFC 4309 §5, RFC 7634 §2.1).
//!
//! The IV generators' salt is drawn per instance when it is built
//! (Linux draws it per transform in `aead_init_geniv`); IV uniqueness
//! under a key rests on the sequence number either way. Registration
//! checks an instance with a fixed-salt twin against vectors, and any
//! `seqiv`/`echainiv` implementation against its tested inner AEAD:
//! every packet it makes must open with the inner alone, as an ESP
//! receiver opens it.
//!
//! An instance runs on the inner implementations that were best when
//! it was built; one registered later is not picked up by it (as with
//! `hmac(...)`). Requests await their inner requests, so an offload
//! inner keeps the instance asynchronous (`AlgInfo::offload` is set).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{
    ready, run_sync, AeadImpl, AlgInfo, CryptoError, CryptoFuture, Dir, HashImpl, Imp, Kind,
    SkcipherImpl,
};

#[path = "templates_net_vectors.rs"]
mod vectors;
use vectors::{AeadVec, SkVec};

#[cfg(feature = "kernel")]
#[path = "templates_net_tests.rs"]
mod tests;

/// The salt the IV generators' known-answer vectors were computed
/// with (fixed-salt twins only; instances draw theirs).
pub const GENIV_TEST_SALT: [u8; 16] = [
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
];

// ── authenc key blob (include/crypto/authenc.h) ────────────────────

/// `CRYPTO_AUTHENC_KEYA_PARAM`, the rtattr type of the blob header.
const AUTHENC_KEYA_PARAM: u16 = 1;
/// `RTA_LENGTH(sizeof(struct crypto_authenc_key_param))`.
const AUTHENC_RTA_LEN: usize = 8;

/// The two keys an `authenc` key blob carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthencKeys<'a> {
    /// The MAC key.
    pub auth: &'a [u8],
    /// The cipher key (for `rfc3686`, the AES key ‖ nonce).
    pub enc: &'a [u8],
}

/// Split an `authenc` key blob (`crypto_authenc_extractkeys`): an
/// rtattr header in host byte order (`rta_len` 8, `rta_type`
/// `CRYPTO_AUTHENC_KEYA_PARAM`) whose payload is exactly the
/// big-endian 32-bit cipher key length, then the MAC key, then the
/// cipher key. Anything else is [`CryptoError::BadKey`].
pub fn authenc_extract_keys(key: &[u8]) -> Result<AuthencKeys<'_>, CryptoError> {
    if key.len() < 4 {
        return Err(CryptoError::BadKey);
    }
    let rta_len = usize::from(u16::from_ne_bytes([key[0], key[1]]));
    let rta_type = u16::from_ne_bytes([key[2], key[3]]);
    // RTA_OK, then a payload that is exactly the parameter.
    if rta_len < 4 || rta_len > key.len() || rta_type != AUTHENC_KEYA_PARAM {
        return Err(CryptoError::BadKey);
    }
    if rta_len != AUTHENC_RTA_LEN {
        return Err(CryptoError::BadKey);
    }
    let enc_len = u32::from_be_bytes([key[4], key[5], key[6], key[7]]) as usize;
    let rest = &key[rta_len..];
    let auth_len = rest.len().checked_sub(enc_len).ok_or(CryptoError::BadKey)?;
    let (auth, enc) = rest.split_at(auth_len);
    Ok(AuthencKeys { auth, enc })
}

/// Build the `authenc` key blob for `auth` and `enc` (what `setkey`
/// takes; the format `ip xfrm` and libkcapi build).
pub fn authenc_key_blob(auth: &[u8], enc: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut blob = Zeroizing::new(Vec::with_capacity(AUTHENC_RTA_LEN + auth.len() + enc.len()));
    blob.extend_from_slice(&(AUTHENC_RTA_LEN as u16).to_ne_bytes());
    blob.extend_from_slice(&AUTHENC_KEYA_PARAM.to_ne_bytes());
    blob.extend_from_slice(&(enc.len() as u32).to_be_bytes());
    blob.extend_from_slice(auth);
    blob.extend_from_slice(enc);
    blob
}

// ── Names ──────────────────────────────────────────────────────────

/// The templates this module instantiates.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Tmpl {
    Authenc,
    AuthencEsn,
    Rfc3686,
    Rfc7539Esp,
    Seqiv,
    Echainiv,
}

impl Tmpl {
    fn kind(self) -> Kind {
        match self {
            Tmpl::Rfc3686 => Kind::Skcipher,
            _ => Kind::Aead,
        }
    }
}

/// Split `outer(a,b,…)` into `outer` and its top-level arguments.
pub(super) fn split_template(name: &str) -> Option<(&str, Vec<&str>)> {
    let open = name.find('(')?;
    let inner = name[open + 1..].strip_suffix(')')?;
    let mut args = Vec::new();
    let (mut depth, mut start) = (0usize, 0usize);
    for (i, c) in inner.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.checked_sub(1)?,
            ',' if depth == 0 => {
                args.push(&inner[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return None;
    }
    args.push(&inner[start..]);
    if args.iter().any(|a| a.is_empty()) {
        return None;
    }
    Some((&name[..open], args))
}

/// The template `name` instantiates and its arguments.
fn classify(name: &str) -> Option<(Tmpl, Vec<&str>)> {
    let (outer, args) = split_template(name)?;
    let t = match (outer, args.len()) {
        ("authenc", 2) => Tmpl::Authenc,
        ("authencesn", 2) => Tmpl::AuthencEsn,
        ("rfc3686", 1) => Tmpl::Rfc3686,
        ("rfc7539esp", 2) => Tmpl::Rfc7539Esp,
        ("seqiv", 1) => Tmpl::Seqiv,
        ("echainiv", 1) => Tmpl::Echainiv,
        _ => return None,
    };
    Some((t, args))
}

/// Whether an AEAD named `inner` authenticates the IV as associated
/// data (the `authenc` family) rather than only nonce-ing with it.
fn iv_in_aad(inner: &str) -> bool {
    inner.starts_with("authenc(") || inner.starts_with("authencesn(")
}

/// Whether an IV generator `t` can run over the AEAD named `inner`
/// with IV size `iv`: seqiv needs an 8-byte IV (`seqiv_aead_create`);
/// echainiv a multiple of 8 (`echainiv_aead_create`) and, to make a
/// packet the receiver can open, CBC under `authenc`/`authencesn`.
fn geniv_fits(t: Tmpl, inner: &str, iv: usize) -> bool {
    match t {
        Tmpl::Seqiv => iv == 8,
        Tmpl::Echainiv => {
            iv >= 8
                && iv % 8 == 0
                && classify(inner).is_some_and(|(it, args)| {
                    matches!(it, Tmpl::Authenc | Tmpl::AuthencEsn) && args[1].starts_with("cbc(")
                })
        }
        _ => false,
    }
}

/// Whether `name` is one of this module's templates and has vectors
/// (an IV generator's are its inner AEAD's, see [`self_test`]).
pub(super) fn has_vectors(name: &str) -> bool {
    let Some((t, args)) = classify(name) else {
        return false;
    };
    match t {
        Tmpl::Rfc3686 => vectors::sk(name).is_some(),
        Tmpl::Authenc | Tmpl::AuthencEsn | Tmpl::Rfc7539Esp => vectors::aead(name).is_some(),
        Tmpl::Seqiv | Tmpl::Echainiv => {
            (t == Tmpl::Seqiv || iv_in_aad(args[0])) && super::testmgr::has_vectors(args[0])
        }
    }
}

// ── Instantiation ──────────────────────────────────────────────────

/// Instantiate `name` if it is one of this module's templates of
/// `kind` (`None` otherwise): build it over the best tested inner
/// implementations and register it, which self-tests it. `Ok` when an
/// instance is now registered under the name (by this call or a racing
/// one); the caller looks the best one up.
pub(super) fn instantiate(name: &str, kind: Kind) -> Option<Result<(), CryptoError>> {
    let (t, args) = classify(name)?;
    if t.kind() != kind {
        return None;
    }
    if !has_vectors(name) {
        return Some(Err(CryptoError::NotFound));
    }
    Some(
        build(name, t, &args).and_then(|(info, imp)| match super::register_spawned(info, imp) {
            Ok(()) | Err(CryptoError::Duplicate) => Ok(()),
            Err(e) => Err(e),
        }),
    )
}

fn template_info(
    name: &str,
    driver: String,
    inner: &AlgInfo,
    kind: Kind,
    iv_size: usize,
    key_sizes: Vec<usize>,
) -> AlgInfo {
    AlgInfo {
        name: String::from(name),
        driver,
        priority: inner.priority,
        kind,
        block_size: inner.block_size,
        out_size: inner.out_size,
        iv_size,
        key_sizes,
        offload: inner.offload,
    }
}

fn aead_of(e: &super::Entry) -> Result<Arc<dyn AeadImpl>, CryptoError> {
    match &e.imp {
        Imp::Aead(a) => Ok(a.clone()),
        _ => Err(CryptoError::NotFound),
    }
}

fn skcipher_of(e: &super::Entry) -> Result<Arc<dyn SkcipherImpl>, CryptoError> {
    match &e.imp {
        Imp::Skcipher(s) => Ok(s.clone()),
        _ => Err(CryptoError::NotFound),
    }
}

fn build(name: &str, t: Tmpl, args: &[&str]) -> Result<(AlgInfo, Imp), CryptoError> {
    match t {
        Tmpl::Authenc | Tmpl::AuthencEsn => {
            let a = super::lookup(args[0], Kind::Hash)?;
            if !super::hash_keyed(&a.info) {
                return Err(CryptoError::NotFound);
            }
            let Imp::Hash(auth) = &a.imp else {
                return Err(CryptoError::NotFound);
            };
            let e = super::lookup(args[1], Kind::Skcipher)?;
            if e.info.key_sizes.is_empty() {
                return Err(CryptoError::NotFound);
            }
            let outer = if t == Tmpl::Authenc {
                "authenc"
            } else {
                "authencesn"
            };
            let mut info = template_info(
                name,
                format!("{}({},{})", outer, a.info.driver, e.info.driver),
                &e.info,
                Kind::Aead,
                e.info.iv_size,
                Vec::new(),
            );
            info.priority = a.info.priority.max(e.info.priority);
            info.out_size = a.info.out_size;
            info.offload = a.info.offload || e.info.offload;
            let imp = Authenc {
                auth: auth.clone(),
                enc: skcipher_of(&e)?,
                enc_keys: e.info.key_sizes.clone(),
                enc_iv: e.info.iv_size,
                digest: a.info.out_size,
                esn: t == Tmpl::AuthencEsn,
            };
            Ok((info, Imp::Aead(Arc::new(imp))))
        }
        Tmpl::Rfc3686 => {
            let e = super::lookup(args[0], Kind::Skcipher)?;
            // A counter mode: a stream cipher with a 16-byte counter block.
            if e.info.iv_size != 16 || e.info.block_size != 1 || e.info.key_sizes.is_empty() {
                return Err(CryptoError::NotFound);
            }
            let keys = e.info.key_sizes.iter().map(|k| k + 4).collect();
            let info = template_info(
                name,
                format!("rfc3686({})", e.info.driver),
                &e.info,
                Kind::Skcipher,
                8,
                keys,
            );
            Ok((
                info,
                Imp::Skcipher(Arc::new(Rfc3686 {
                    inner: skcipher_of(&e)?,
                })),
            ))
        }
        Tmpl::Rfc7539Esp => {
            let e = super::lookup(&format!("rfc7539({},{})", args[0], args[1]), Kind::Aead)?;
            if e.info.iv_size != 12 || e.info.key_sizes.is_empty() {
                return Err(CryptoError::NotFound);
            }
            let keys = e.info.key_sizes.iter().map(|k| k + 4).collect();
            let info = template_info(
                name,
                format!("rfc7539esp({})", e.info.driver),
                &e.info,
                Kind::Aead,
                8,
                keys,
            );
            Ok((
                info,
                Imp::Aead(Arc::new(Rfc7539Esp {
                    inner: aead_of(&e)?,
                })),
            ))
        }
        Tmpl::Seqiv | Tmpl::Echainiv => {
            let (info, geniv) = build_geniv(name, t, args[0], None)?;
            Ok((info, Imp::Aead(geniv)))
        }
    }
}

/// Build an IV generator over the best `inner`, with `salt` or (`None`)
/// a fresh one. A fresh instance is first checked as a fixed-salt twin
/// against the name's vectors, where there are any.
fn build_geniv(
    name: &str,
    t: Tmpl,
    inner: &str,
    salt: Option<[u8; 16]>,
) -> Result<(AlgInfo, Arc<Geniv>), CryptoError> {
    let e = super::lookup(inner, Kind::Aead)?;
    if !geniv_fits(t, inner, e.info.iv_size) {
        return Err(CryptoError::NotFound);
    }
    let outer = if t == Tmpl::Seqiv {
        "seqiv"
    } else {
        "echainiv"
    };
    let info = template_info(
        name,
        format!("{}({})", outer, e.info.driver),
        &e.info,
        Kind::Aead,
        e.info.iv_size,
        e.info.key_sizes.clone(),
    );
    let make = |salt: [u8; 16]| -> Result<Arc<Geniv>, CryptoError> {
        Ok(Arc::new(Geniv {
            echain: t == Tmpl::Echainiv,
            inner: aead_of(&e)?,
            iv_in_aad: iv_in_aad(inner),
            ivsize: e.info.iv_size,
            salt: Zeroizing::new(salt),
        }))
    };
    if let Some(salt) = salt {
        return Ok((info, make(salt)?));
    }
    if let Some(vecs) = vectors::geniv(name) {
        let twin = make(GENIV_TEST_SALT)?;
        if !aead_vectors_ok(&info, twin.as_ref(), vecs) {
            return Err(CryptoError::SelfTest);
        }
    }
    let mut fresh = [0u8; 16];
    crate::try_fill_random_bytes(&mut fresh).map_err(|_| CryptoError::Entropy)?;
    let geniv = make(fresh);
    zeroize::Zeroize::zeroize(&mut fresh);
    Ok((info, geniv?))
}

// ── authenc / authencesn ───────────────────────────────────────────

/// `authenc` / `authencesn` over a keyed hash and a skcipher.
struct Authenc {
    auth: Arc<dyn HashImpl>,
    enc: Arc<dyn SkcipherImpl>,
    enc_keys: Vec<usize>,
    enc_iv: usize,
    digest: usize,
    esn: bool,
}

/// The bytes the MAC covers: `AAD ‖ ciphertext`, or for ESN
/// `AAD[0..4] ‖ AAD[8..] ‖ ciphertext ‖ AAD[4..8]`.
fn mac_input(aad: &[u8], ct: &[u8], esn: bool) -> Vec<u8> {
    let mut m = Vec::with_capacity(aad.len() + ct.len());
    if esn {
        m.extend_from_slice(&aad[..4]);
        m.extend_from_slice(&aad[8..]);
        m.extend_from_slice(ct);
        m.extend_from_slice(&aad[4..8]);
    } else {
        m.extend_from_slice(aad);
        m.extend_from_slice(ct);
    }
    m
}

impl AeadImpl for Authenc {
    fn tag_ok(&self, tag_len: usize) -> bool {
        (1..=self.digest).contains(&tag_len)
    }

    fn crypt(
        &self,
        key: &[u8],
        iv: &[u8],
        aad: Vec<u8>,
        data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        let keys = match authenc_extract_keys(key) {
            Ok(k) if self.enc_keys.contains(&k.enc.len()) => k,
            _ => return ready(Err(CryptoError::BadKey)),
        };
        if iv.len() != self.enc_iv {
            return ready(Err(CryptoError::BadIv));
        }
        if !self.tag_ok(tag_len) || (self.esn && aad.len() < 8) {
            return ready(Err(CryptoError::BadLength));
        }
        let (auth, enc, esn) = (self.auth.clone(), self.enc.clone(), self.esn);
        let ak = Zeroizing::new(keys.auth.to_vec());
        let ek = Zeroizing::new(keys.enc.to_vec());
        let iv = iv.to_vec();
        Box::pin(async move {
            match dir {
                Dir::Encrypt => {
                    let mut ct = enc.crypt(&ek, &iv, data, Dir::Encrypt).await?;
                    let mac = auth.digest(&ak, mac_input(&aad, &ct, esn)).await?;
                    let tag = mac.get(..tag_len).ok_or(CryptoError::Hardware)?;
                    ct.extend_from_slice(tag);
                    Ok(ct)
                }
                Dir::Decrypt => {
                    let split = data
                        .len()
                        .checked_sub(tag_len)
                        .ok_or(CryptoError::BadLength)?;
                    let (ct, tag) = data.split_at(split);
                    let mac = auth.digest(&ak, mac_input(&aad, ct, esn)).await?;
                    let want = mac.get(..tag_len).ok_or(CryptoError::Hardware)?;
                    if !bool::from(want.ct_eq(tag)) {
                        return Err(CryptoError::Auth);
                    }
                    let mut ct = data;
                    ct.truncate(split);
                    enc.crypt(&ek, &iv, ct, Dir::Decrypt).await
                }
            }
        })
    }
}

// ── rfc3686 / rfc7539esp ───────────────────────────────────────────

/// `rfc3686(ctr(aes))`.
struct Rfc3686 {
    inner: Arc<dyn SkcipherImpl>,
}

impl SkcipherImpl for Rfc3686 {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let Some(split) = key.len().checked_sub(4) else {
            return ready(Err(CryptoError::BadKey));
        };
        if iv.len() != 8 {
            return ready(Err(CryptoError::BadIv));
        }
        let mut block = [0u8; 16];
        block[..4].copy_from_slice(&key[split..]);
        block[4..12].copy_from_slice(iv);
        block[15] = 1;
        self.inner.crypt(&key[..split], &block, data, dir)
    }
}

/// `rfc7539esp(chacha20,poly1305)`.
struct Rfc7539Esp {
    inner: Arc<dyn AeadImpl>,
}

impl AeadImpl for Rfc7539Esp {
    fn tag_ok(&self, tag_len: usize) -> bool {
        self.inner.tag_ok(tag_len)
    }

    fn crypt(
        &self,
        key: &[u8],
        iv: &[u8],
        aad: Vec<u8>,
        data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        let Some(split) = key.len().checked_sub(4) else {
            return ready(Err(CryptoError::BadKey));
        };
        if iv.len() != 8 {
            return ready(Err(CryptoError::BadIv));
        }
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&key[split..]);
        nonce[4..].copy_from_slice(iv);
        self.inner
            .crypt(&key[..split], &nonce, aad, data, tag_len, dir)
    }
}

// ── seqiv / echainiv ───────────────────────────────────────────────

/// An IV generator over an inner AEAD.
struct Geniv {
    /// echainiv (else seqiv).
    echain: bool,
    inner: Arc<dyn AeadImpl>,
    /// The inner AEAD authenticates the IV as AAD (`authenc`).
    iv_in_aad: bool,
    ivsize: usize,
    salt: Zeroizing<[u8; 16]>,
}

impl Geniv {
    /// The IV for request IV `seq` (`ivsize` bytes): seqiv
    /// `seq ⊕ salt`; echainiv, per 8-byte word from the end,
    /// `(salt_word | 1) · be64(seq[last 8])` (little-endian words, as
    /// Linux stores them on the little-endian machines NARF runs on).
    fn iv(&self, seq: &[u8]) -> Vec<u8> {
        if !self.echain {
            return seq
                .iter()
                .zip(self.salt.iter())
                .map(|(s, k)| s ^ k)
                .collect();
        }
        let mut be = [0u8; 8];
        be.copy_from_slice(&seq[self.ivsize - 8..]);
        let seqno = u64::from_be_bytes(be);
        let mut info = vec![0u8; self.ivsize];
        for (word, salt) in info.chunks_exact_mut(8).zip(self.salt.chunks_exact(8)) {
            let mut s = [0u8; 8];
            s.copy_from_slice(salt);
            let a = (u64::from_le_bytes(s) | 1).wrapping_mul(seqno);
            word.copy_from_slice(&a.to_le_bytes());
        }
        info
    }
}

impl AeadImpl for Geniv {
    fn tag_ok(&self, tag_len: usize) -> bool {
        self.inner.tag_ok(tag_len)
    }

    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        mut aad: Vec<u8>,
        mut data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        match dir {
            Dir::Encrypt => {
                if nonce.len() != self.ivsize {
                    return ready(Err(CryptoError::BadIv));
                }
                let iv = self.iv(nonce);
                if self.echain {
                    // The zeroed IV slot is encrypted with the payload;
                    // its ciphertext block leads the output and is the
                    // IV the receiver uses.
                    let mut buf = Vec::with_capacity(self.ivsize + data.len() + tag_len);
                    buf.resize(self.ivsize, 0);
                    buf.append(&mut data);
                    return self.inner.crypt(key, &iv, aad, buf, tag_len, Dir::Encrypt);
                }
                if self.iv_in_aad {
                    aad.extend_from_slice(&iv);
                }
                let fut = self.inner.crypt(key, &iv, aad, data, tag_len, Dir::Encrypt);
                Box::pin(async move {
                    let mut body = fut.await?;
                    let mut out = iv;
                    out.append(&mut body);
                    Ok(out)
                })
            }
            Dir::Decrypt => {
                if data.len() < self.ivsize {
                    return ready(Err(CryptoError::BadLength));
                }
                let rest = data.split_off(self.ivsize);
                let iv = data;
                if self.iv_in_aad {
                    aad.extend_from_slice(&iv);
                }
                self.inner.crypt(key, &iv, aad, rest, tag_len, Dir::Decrypt)
            }
        }
    }
}

// ── Self-tests ─────────────────────────────────────────────────────

fn unhex(s: &str) -> Vec<u8> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => 0xff,
    };
    let b: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    b.chunks(2)
        .map(|p| (digit(p[0]) << 4) | digit(p.get(1).copied().unwrap_or(0)))
        .collect()
}

fn flip(mut b: Vec<u8>) -> Vec<u8> {
    let i = b.len() / 2;
    if let Some(x) = b.get_mut(i) {
        *x ^= 0x01;
    }
    b
}

/// Run AEAD vectors (full tags of `info.out_size`): seal, open, and
/// refuse a corrupted message. A vector whose key the implementation
/// refuses as [`CryptoError::BadKey`] is skipped (an engine may take
/// only some cipher key sizes); at least one must apply.
fn aead_vectors_ok(info: &AlgInfo, a: &dyn AeadImpl, vecs: &[AeadVec]) -> bool {
    let tag = info.out_size;
    if !a.tag_ok(tag) {
        return false;
    }
    let mut ran = 0usize;
    for v in vecs {
        let (key, iv, aad, pt, ct) = (
            Zeroizing::new(unhex(v.key)),
            unhex(v.iv),
            unhex(v.aad),
            unhex(v.pt),
            unhex(v.ct),
        );
        if !info.key_sizes.is_empty() && !info.key_sizes.contains(&key.len()) {
            continue;
        }
        match run_sync(a.crypt(&key, &iv, aad.clone(), pt.clone(), tag, Dir::Encrypt)) {
            Err(CryptoError::BadKey) if info.key_sizes.is_empty() => continue,
            Ok(got) if got == ct => {}
            _ => return false,
        }
        if run_sync(a.crypt(&key, &iv, aad.clone(), ct.clone(), tag, Dir::Decrypt)).as_deref()
            != Ok(pt.as_slice())
            || run_sync(a.crypt(&key, &iv, aad, flip(ct), tag, Dir::Decrypt))
                != Err(CryptoError::Auth)
        {
            return false;
        }
        ran += 1;
    }
    ran > 0
}

fn sk_vectors_ok(info: &AlgInfo, s: &dyn SkcipherImpl, vecs: &[SkVec]) -> bool {
    let mut ran = 0usize;
    for v in vecs {
        let (key, iv, pt, ct) = (
            Zeroizing::new(unhex(v.key)),
            unhex(v.iv),
            unhex(v.pt),
            unhex(v.ct),
        );
        if !info.key_sizes.contains(&key.len()) {
            continue;
        }
        if run_sync(s.crypt(&key, &iv, pt.clone(), Dir::Encrypt)).as_deref() != Ok(ct.as_slice())
            || run_sync(s.crypt(&key, &iv, ct, Dir::Decrypt)).as_deref() != Ok(pt.as_slice())
        {
            return false;
        }
        ran += 1;
    }
    ran > 0
}

/// A key the AEAD described by `info` takes: its first declared
/// length, or for the `authenc` family a blob over the cipher's first.
fn test_key(info: &AlgInfo) -> Option<Zeroizing<Vec<u8>>> {
    if let Some(&n) = info.key_sizes.first() {
        return Some(Zeroizing::new((0..n).map(|i| (i as u8) ^ 0x5a).collect()));
    }
    let (t, args) = classify(&info.name)?;
    if !matches!(t, Tmpl::Authenc | Tmpl::AuthencEsn) {
        return None;
    }
    let e = super::best(args[1], Kind::Skcipher)?;
    let n = *e.info.key_sizes.first()?;
    Some(authenc_key_blob(&[0x3c; 20], &vec![0xa7; n]))
}

/// The request IV carrying sequence number `seq` (ESP's layout).
fn seq_iv(ivsize: usize, seq: u64) -> Vec<u8> {
    let mut nonce = vec![0u8; ivsize];
    nonce[ivsize - 8..].copy_from_slice(&seq.to_be_bytes());
    nonce
}

/// An IV generator against its tested inner AEAD: each packet must
/// open with the inner alone given the IV it carries (and, under
/// `authenc`, that IV appended to the AAD), open with the generator,
/// and fail to open once corrupted; seqiv's IVs must differ from the
/// sequence numbers by one constant salt, echainiv's must all differ.
fn geniv_check(t: Tmpl, inner_name: &str, info: &AlgInfo, imp: &dyn AeadImpl) -> bool {
    let Some(inner) = super::best(inner_name, Kind::Aead) else {
        return false;
    };
    let Imp::Aead(inner_imp) = &inner.imp else {
        return false;
    };
    let (Some(key), tag, ivsize) = (test_key(&inner.info), info.out_size, info.iv_size) else {
        return false;
    };
    if ivsize < 8 || !imp.tag_ok(tag) {
        return false;
    }
    let with_iv = iv_in_aad(inner_name);
    // SPI ‖ seq_hi ‖ seq_lo: also a valid ESN header.
    let aad = [0x43u8, 0x21, 0xa5, 0xf8, 0, 0, 0, 1, 0, 0, 0, 2];
    let pt: Vec<u8> = (0x40u8..0x60).collect();
    let mut ivs: Vec<(u64, Vec<u8>)> = Vec::new();
    for seq in [1u64, 2, 0x8000_0000_0000_0001] {
        let nonce = seq_iv(ivsize, seq);
        let Ok(out) =
            run_sync(imp.crypt(&key, &nonce, aad.to_vec(), pt.clone(), tag, Dir::Encrypt))
        else {
            return false;
        };
        if out.len() != ivsize + pt.len() + tag {
            return false;
        }
        let (iv, rest) = out.split_at(ivsize);
        let mut inner_aad = aad.to_vec();
        if with_iv {
            inner_aad.extend_from_slice(iv);
        }
        let by_inner =
            run_sync(inner_imp.crypt(&key, iv, inner_aad, rest.to_vec(), tag, Dir::Decrypt));
        if by_inner.as_deref() != Ok(pt.as_slice())
            || run_sync(imp.crypt(&key, &nonce, aad.to_vec(), out.clone(), tag, Dir::Decrypt))
                .as_deref()
                != Ok(pt.as_slice())
            || run_sync(imp.crypt(
                &key,
                &nonce,
                aad.to_vec(),
                flip(out.clone()),
                tag,
                Dir::Decrypt,
            )) != Err(CryptoError::Auth)
        {
            return false;
        }
        ivs.push((seq, iv.to_vec()));
    }
    let salt_of = |(seq, iv): &(u64, Vec<u8>)| -> Vec<u8> {
        let s = seq_iv(ivsize, *seq);
        iv.iter().zip(s.iter()).map(|(a, b)| a ^ b).collect()
    };
    match t {
        Tmpl::Seqiv => ivs.iter().all(|x| salt_of(x) == salt_of(&ivs[0])),
        _ => (0..ivs.len()).all(|i| (i + 1..ivs.len()).all(|j| ivs[i].1 != ivs[j].1)),
    }
}

/// Self-test hook ([`super::testmgr::run`]): `Some(passed)` for this
/// module's template names, `None` for any other.
pub(super) fn self_test(info: &AlgInfo, imp: &Imp) -> Option<bool> {
    let (t, args) = classify(&info.name)?;
    Some(match (t, imp) {
        (Tmpl::Rfc3686, Imp::Skcipher(s)) => {
            vectors::sk(&info.name).is_some_and(|v| sk_vectors_ok(info, s.as_ref(), v))
        }
        (Tmpl::Authenc | Tmpl::AuthencEsn | Tmpl::Rfc7539Esp, Imp::Aead(a)) => {
            vectors::aead(&info.name).is_some_and(|v| aead_vectors_ok(info, a.as_ref(), v))
        }
        (Tmpl::Seqiv | Tmpl::Echainiv, Imp::Aead(a)) => geniv_check(t, args[0], info, a.as_ref()),
        _ => false,
    })
}

// ── Differential fuzz ──────────────────────────────────────────────

/// SplitMix64, seeded per driver.
struct Prng(u64);

impl Prng {
    fn new(driver: &str) -> Self {
        Prng(driver.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        }))
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Fuzz hook ([`super::testmgr::fuzz`]) for the names whose keys or
/// outputs the generic fuzz cannot draw or compare: `authenc` blobs,
/// and IV generators (whose salts differ, so each implementation must
/// open the other's packets). `None` for every other name.
pub(super) fn fuzz(info: &AlgInfo, imp: &Imp, reference: &Imp, iters: usize) -> Option<bool> {
    let (t, args) = classify(&info.name)?;
    let (Imp::Aead(a), Imp::Aead(b)) = (imp, reference) else {
        return match t {
            Tmpl::Rfc3686 | Tmpl::Rfc7539Esp => None,
            _ => Some(false),
        };
    };
    let mut rng = Prng::new(&info.driver);
    let tag = info.out_size;
    let step = info.block_size.max(1);
    match t {
        Tmpl::Rfc3686 | Tmpl::Rfc7539Esp => None,
        Tmpl::Authenc | Tmpl::AuthencEsn => {
            let Some(enc) = super::best(args[1], Kind::Skcipher) else {
                return Some(false);
            };
            let sizes = enc.info.key_sizes.clone();
            let mut ok = !sizes.is_empty();
            for _ in 0..iters {
                let auth = rng.below(2 * tag + 80);
                let ak = rng.bytes(auth);
                let ek_len = sizes[rng.below(sizes.len())];
                let ek = rng.bytes(ek_len);
                let key = authenc_key_blob(&ak, &ek);
                let iv = rng.bytes(info.iv_size);
                let (aad_len, data_len) = (8 + rng.below(40), rng.below(1100) / step * step);
                let aad = rng.bytes(aad_len);
                let data = rng.bytes(data_len);
                let x = run_sync(a.crypt(&key, &iv, aad.clone(), data.clone(), tag, Dir::Encrypt));
                if x == Err(CryptoError::BadKey) {
                    continue;
                }
                let y = run_sync(b.crypt(&key, &iv, aad.clone(), data.clone(), tag, Dir::Encrypt));
                ok &= match (x, y) {
                    (Ok(x), Ok(y)) if x == y => {
                        run_sync(a.crypt(&key, &iv, aad.clone(), x.clone(), tag, Dir::Decrypt))
                            .is_ok_and(|p| p == data)
                            && run_sync(a.crypt(&key, &iv, aad, flip(x), tag, Dir::Decrypt))
                                == Err(CryptoError::Auth)
                    }
                    _ => false,
                };
                if !ok {
                    break;
                }
            }
            Some(ok)
        }
        Tmpl::Seqiv | Tmpl::Echainiv => {
            let Some(inner) = super::best(args[0], Kind::Aead) else {
                return Some(false);
            };
            let Some(key) = test_key(&inner.info) else {
                return Some(false);
            };
            let step = inner.info.block_size.max(1);
            for _ in 0..iters {
                let nonce = rng.bytes(info.iv_size);
                let (aad_len, data_len) = (8 + rng.below(24), rng.below(600) / step * step);
                let aad = rng.bytes(aad_len);
                let data = rng.bytes(data_len);
                for (enc, dec) in [(a, b), (b, a)] {
                    let Ok(x) = run_sync(enc.crypt(
                        &key,
                        &nonce,
                        aad.clone(),
                        data.clone(),
                        tag,
                        Dir::Encrypt,
                    )) else {
                        return Some(false);
                    };
                    let opened = run_sync(dec.crypt(
                        &key,
                        &nonce,
                        aad.clone(),
                        x.clone(),
                        tag,
                        Dir::Decrypt,
                    ));
                    if opened.as_deref() != Ok(data.as_slice())
                        || run_sync(dec.crypt(
                            &key,
                            &nonce,
                            aad.clone(),
                            flip(x),
                            tag,
                            Dir::Decrypt,
                        )) != Err(CryptoError::Auth)
                    {
                        return Some(false);
                    }
                }
            }
            Some(true)
        }
    }
}
