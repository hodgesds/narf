// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF references: modules/src/kabi_accel.rs, modules/src/kabi_gpu.rs,
// crypto/src/api/mod.rs, crypto/src/hwrng.rs.
// Related Linux source (v7.3-rc4): crypto/algapi.c (crypto_register_alg,
// crypto_unregister_alg), crypto/kpp.c (crypto_register_kpp),
// crypto/akcipher.c (crypto_register_akcipher), crypto/ecdh.c
// (ecdh_compute_value input checks), drivers/char/hw_random/core.c
// (hwrng_register, hwrng_unregister).
// Linux kernel credits: see LICENSES.md.

//! Crypto API algorithms and hwrng sources provided by loadable
//! modules — the module side of Linux's `crypto_register_*` /
//! `hwrng_register` for drivers built as `m`.
//!
//! The boundary is plain data plus one C-ABI callback per
//! registration, so nothing of `narf_crypto`'s Rust types crosses it:
//!
//! - an algorithm is described by an [`AlgDesc`] (version 1),
//!   [`AlgDescV2`] (version 2) or [`AlgDescV3`] (version 3) and served by
//!   `extern "C" fn(cookie, op, req, req_len, reply, reply_cap,
//!   out_len) -> i32` ([`AlgCallback`]); the kernel wraps it in a
//!   `HashImpl` / `SkcipherImpl` / `AeadImpl` (and, from version 2,
//!   a `KppImpl` / `AkcipherImpl`, from version 3 a `SigImpl` /
//!   `KemImpl`) and registers that with the crypto API at the
//!   priority the module asked for, behind the same
//!   known-answer self-test and differential fuzz as a built-in
//!   driver;
//! - an entropy source is a name, a quality and
//!   `extern "C" fn(cookie, buf, len, wait) -> i64` ([`RngCallback`]),
//!   wrapped as a `narf_crypto::hwrng::HwRng`.
//!
//! Requests are synchronous across the boundary: the callback fills
//! the reply before it returns, and the request future the API hands
//! out is already complete. A module that drives interrupt-completed
//! hardware waits inside the callback.
//!
//! Version 2 adds, without changing version 1:
//!
//! - the key-agreement ([`KIND_KPP`]: [`OP_PUBLIC_KEY`],
//!   [`OP_SHARED_SECRET`]) and raw public-key encryption
//!   ([`KIND_AKCIPHER`]: [`OP_ENCRYPT`] under the public key,
//!   [`OP_DECRYPT`] under the private key) kinds, keys in the
//!   encodings the generic implementations take (DER RSA keys, raw
//!   ECDH scalars and `X ‖ Y` points);
//! - for the NIST ECDH curves the kernel checks the secret is a valid
//!   scalar and the peer value a point on the curve before the module
//!   sees either (an engine that multiplies whatever it is given, as
//!   the CCP's does, is then safe to bind), failing them with
//!   `BadKey` as the generic implementation does;
//! - a fallback ([`FLAG_NEED_FALLBACK`], Linux
//!   `CRYPTO_ALG_NEED_FALLBACK`): a callback that answers
//!   [`ENOTSUPP`] hands that request to the best tested CPU
//!   implementation of the same algorithm name, which the module
//!   cannot link itself (the CCP's `xts(aes)` runs only whole engine
//!   units).
//!
//! Version 3 adds the remaining request/reply kinds, signature
//! ([`KIND_SIG`]: [`OP_PUBLIC_KEY`], [`OP_SIGN`], [`OP_VERIFY`]) and
//! key encapsulation ([`KIND_KEM`]: [`OP_KEYGEN`], [`OP_ENCAPS`],
//! [`OP_DECAPS`]), described by [`AlgDescV3`] with the object sizes
//! the kernel bounds every request and reply by. A verify-only
//! engine declares [`FLAG_VERIFY_ONLY`]. The synchronous
//! single-block cipher and stateful DRBG kinds stay kernel-only:
//! neither fits the one-callback shape.
//!
//! The kernel never calls a module from inside one of the module's
//! own export calls. Registering an algorithm therefore only queues
//! it; the self-test and registration run from a kernel task after
//! the export returns, and [`alg_state`] reports the outcome. An
//! entropy read that would land inside the owner's own export call
//! returns no data instead.
//!
//! Every callback runs through `call_in_module_context`: in the
//! module's isolation domain, pinned against unload, and refused once
//! the module is going away. Unregistering (or the module unloading)
//! removes the algorithm from the API and marks the adapter dead, so a
//! transform still held by a user fails with `NotFound` instead of
//! calling into freed module text.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use narf_crypto::api::{
    self as capi, AeadImpl, AkcipherImpl, AlgInfo, CryptoError, CryptoFuture, Dir, HashImpl, Imp,
    KemImpl, KemSizes, Kind, KppImpl, SigImpl, SkcipherImpl,
};
use narf_crypto::hwrng::{self, HwRng, HwRngError};
use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock};
use zeroize::Zeroize;

#[path = "kabi_crypto_abi.rs"]
pub mod abi;
pub use abi::*;

const ENODEV: i32 = -19;
const EEXIST: i32 = -17;
const EPERM: i32 = -1;
const ENOENT: i32 = -2;
const EAGAIN: i32 = -11;
const ELIBBAD: i32 = -80;

struct Alg {
    owner: u64,
    handle: u64,
    driver: narf_lib::tcb_arena::TcbString,
    kind: Kind,
    /// [`STATE_PENDING`], [`STATE_LIVE`], or a negative errno.
    state: narf_lib::tcb_arena::TcbArc<AtomicI32>,
    live: narf_lib::tcb_arena::TcbArc<AtomicBool>,
    /// Built at registration, consumed by [`flush_pending`].
    pending: Option<(AlgInfo, Imp)>,
}

struct Rng {
    owner: u64,
    name: narf_lib::tcb_arena::TcbString,
    live: narf_lib::tcb_arena::TcbArc<AtomicBool>,
}

static ALGS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Alg>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static RNGS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Rng>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
static FLUSH_QUEUED: AtomicBool = AtomicBool::new(false);

/// `callback` lies in `owner`'s module image. Kernel-owned
/// registrations (tests) are trusted.
pub(crate) fn callback_ok(owner: u64, callback: usize) -> bool {
    if callback == 0 {
        return false;
    }
    if owner == crate::symbols::KERNEL_MODULE_ID.0 {
        return true;
    }
    crate::registry::lookup_by_id(crate::symbols::ModuleId(owner)).is_some_and(|module| {
        module.image.lock().as_ref().is_some_and(|image| {
            (callback as u64)
                .checked_sub(image.base)
                .is_some_and(|offset| offset < image.len() as u64)
        })
    })
}

fn name_of(raw: &[u8]) -> Option<String> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let s = core::str::from_utf8(&raw[..end]).ok()?;
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic())).then(|| String::from(s))
}

fn map_rc(rc: i32) -> CryptoError {
    match rc {
        EINVAL => CryptoError::BadLength,
        EBADMSG => CryptoError::Auth,
        EKEYREJECTED => CryptoError::BadKey,
        EDOM => CryptoError::BadIv,
        ENODEV => CryptoError::NotFound,
        _ => CryptoError::Hardware,
    }
}

/// Kernel-side failures of a module call that are not the module's
/// answer: the module is going away, or the call would land inside
/// its own export call.
const CALL_REFUSED: i32 = -5;

/// A key-agreement name whose inputs the kernel validates before the
/// module sees them (Linux `ecdh_compute_value` / `ecc_is_pubkey_valid_full`
/// and the curve25519 all-zero checks), so a module engine that
/// multiplies whatever it is given cannot be fed an invalid-curve or
/// out-of-range input through the API.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum KppCurve {
    P256,
    P384,
    X25519,
}

impl KppCurve {
    fn of(name: &str) -> Option<Self> {
        match name {
            "ecdh-nist-p256" => Some(Self::P256),
            "ecdh-nist-p384" => Some(Self::P384),
            "curve25519" => Some(Self::X25519),
            _ => None,
        }
    }

    /// Secret and shared-secret bytes.
    fn len(self) -> usize {
        match self {
            Self::P256 | Self::X25519 => 32,
            Self::P384 => 48,
        }
    }

    /// Public-value bytes.
    fn public_len(self) -> usize {
        match self {
            Self::P256 => 64,
            Self::P384 => 96,
            Self::X25519 => 32,
        }
    }

    /// `1 <= d < n` for the NIST curves; 32 bytes, not all zero, for
    /// X25519.
    fn secret_ok(self, secret: &[u8]) -> bool {
        match self {
            Self::P256 => <[u8; 32]>::try_from(secret).is_ok_and(|mut b| {
                let ok = narf_crypto::p256::scalar::Scalar::from_bytes_be(&b)
                    .is_some_and(|d| !d.is_zero());
                b.zeroize();
                ok
            }),
            Self::P384 => {
                narf_crypto::ecc::ecdsa::private_scalar(&narf_crypto::ecc::P384, secret).is_some()
            }
            Self::X25519 => secret.len() == 32 && !all_zero(secret),
        }
    }

    /// The peer's `X ‖ Y` is on the curve (each coordinate below `p`);
    /// a 32-byte u-coordinate for X25519.
    fn peer_ok(self, peer: &[u8]) -> bool {
        match self {
            Self::P256 => narf_crypto::p256::point::AffinePoint::from_encoded(peer).is_some(),
            Self::P384 => narf_crypto::ecc::P384.decode_xy(peer).is_some(),
            Self::X25519 => peer.len() == 32,
        }
    }
}

/// OR of every byte is zero (no early exit).
fn all_zero(b: &[u8]) -> bool {
    b.iter().fold(0u8, |a, &x| a | x) == 0
}

/// The kernel side of one module algorithm.
struct ModAlg {
    owner: u64,
    callback: usize,
    cookie: u64,
    live: narf_lib::tcb_arena::TcbArc<AtomicBool>,
    /// Algorithm name, for the fallback lookup.
    name: narf_lib::tcb_arena::TcbString,
    kind: Kind,
    /// [`FLAG_NEED_FALLBACK`].
    flags: u32,
    /// Digest, shared-secret or largest akcipher output size.
    out_size: usize,
    tag_mask: u32,
    /// Set for [`KIND_KPP`].
    curve: Option<KppCurve>,
    /// [`AlgDescV3::sizes`] for [`KIND_SIG`] / [`KIND_KEM`].
    sizes: [usize; 6],
}

impl ModAlg {
    /// One callback round trip: the reply, or the module's (or the
    /// gate's) negative errno. The request, which carries the key, is
    /// zeroized either way, and so is the reply on failure.
    fn call(
        &self,
        op: u32,
        hdr: ReqHeader,
        parts: &[&[u8]],
        reply_cap: usize,
    ) -> Result<Vec<u8>, i32> {
        if !self.live.load(Ordering::Acquire) {
            return Err(ENODEV);
        }
        if crate::symbols::current_execution_id().0 == self.owner
            && self.owner != crate::symbols::KERNEL_MODULE_ID.0
        {
            // Inside the owner's own export call.
            return Err(CALL_REFUSED);
        }
        // Shared, both ways: the caller's own memory (KEYS, for dm-crypt) is
        // closed to the module, and the module's to the caller. The key is in
        // it only while the engine is asked, as it is in a DMA buffer on the
        // way to a built-in one's.
        let len = REQ_HEADER_LEN + parts.iter().map(|p| p.len()).sum::<usize>();
        let (mut req, mut reply) =
            with_shared_alloc(|| (Vec::with_capacity(len), vec![0u8; reply_cap]));
        for w in [
            hdr.key_len,
            hdr.iv_len,
            hdr.aad_len,
            hdr.data_len,
            hdr.tag_len,
            hdr.reserved,
        ] {
            req.extend_from_slice(&w.to_ne_bytes());
        }
        for p in parts {
            req.extend_from_slice(p);
        }
        let mut out_len = 0usize;
        // SAFETY: `callback_ok` placed the address in the owner's
        // image at registration and the registration promised this
        // signature; `call_in_module_context` refuses once the module
        // is no longer Live, so the text is mapped for the call.
        let cb: AlgCallback = unsafe { core::mem::transmute::<usize, AlgCallback>(self.callback) };
        let (cookie, req_ptr, req_len) = (self.cookie, req.as_ptr(), req.len());
        let (reply_ptr, out_ptr) = (reply.as_mut_ptr(), &mut out_len as *mut usize);
        let rc = crate::call_in_module_context(self.owner, || {
            cb(cookie, op, req_ptr, req_len, reply_ptr, reply_cap, out_ptr)
        });
        // The request carried the key.
        req.zeroize();
        if rc != 0 || out_len > reply_cap {
            reply.zeroize();
            return Err(if rc != 0 { rc } else { CALL_REFUSED });
        }
        reply.truncate(out_len);
        Ok(reply)
    }

    /// The module's answer, or — when it asked for one with
    /// [`ENOTSUPP`] and registered [`FLAG_NEED_FALLBACK`] — the
    /// fallback's.
    fn answer(
        &self,
        r: Result<Vec<u8>, i32>,
        fallback: impl FnOnce(&str) -> Result<Vec<u8>, CryptoError>,
        key_len: usize,
    ) -> Result<Vec<u8>, CryptoError> {
        match r {
            Ok(v) => Ok(v),
            Err(ENOTSUPP) if self.flags & FLAG_NEED_FALLBACK != 0 => {
                fallback(&self.fallback_driver(key_len)?)
            }
            Err(rc) => Err(map_rc(rc)),
        }
    }

    /// The best self-tested CPU implementation of this algorithm's
    /// name taking `key_len`-byte keys (Linux allocates the fallback
    /// by name with `CRYPTO_ALG_NEED_FALLBACK` masked out, which skips
    /// every driver that itself needs one; here every module and
    /// device driver is an offload one).
    fn fallback_driver(&self, key_len: usize) -> Result<String, CryptoError> {
        capi::list()
            .into_iter()
            .filter(|r| {
                r.info.name == self.name.as_str()
                    && r.info.kind == self.kind
                    && !r.info.offload
                    && r.state == capi::TestState::Passed
                    && (r.info.key_sizes.is_empty() || r.info.key_sizes.contains(&key_len))
            })
            .max_by_key(|r| r.info.priority)
            .map(|r| r.info.driver)
            .ok_or(CryptoError::NotFound)
    }

    fn sym(
        &self,
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        data: &[u8],
        tag: usize,
        dir: Dir,
    ) -> Result<Vec<u8>, i32> {
        let hdr = ReqHeader {
            key_len: key.len() as u32,
            iv_len: iv.len() as u32,
            aad_len: aad.len() as u32,
            data_len: data.len() as u32,
            tag_len: tag as u32,
            reserved: 0,
        };
        let op = match dir {
            Dir::Encrypt => OP_ENCRYPT,
            Dir::Decrypt => OP_DECRYPT,
        };
        self.call(op, hdr, &[key, iv, aad, data], data.len() + tag)
    }

    /// A kpp request on a validated secret (and peer); the reply must
    /// be `want` bytes, and an all-zero X25519 result is refused as
    /// the generic implementation refuses it.
    fn kpp(
        &self,
        op: u32,
        secret: &[u8],
        peer: &[u8],
        want: usize,
    ) -> Result<Vec<u8>, CryptoError> {
        let Some(curve) = self.curve else {
            return Err(CryptoError::NotFound);
        };
        if !curve.secret_ok(secret) || (op == OP_SHARED_SECRET && !curve.peer_ok(peer)) {
            return Err(CryptoError::BadKey);
        }
        let hdr = ReqHeader {
            key_len: secret.len() as u32,
            data_len: peer.len() as u32,
            ..ReqHeader::default()
        };
        let r = self.call(op, hdr, &[secret, peer], want);
        let mut out = self.answer(
            r,
            |driver| {
                let mut t = capi::alloc_kpp_driver(driver)?;
                t.set_secret(secret);
                if op == OP_PUBLIC_KEY {
                    capi::run_sync(t.public_key())
                } else {
                    capi::run_sync(t.shared_secret(peer.to_vec()))
                }
            },
            secret.len(),
        )?;
        let err = if out.len() != want {
            Some(CryptoError::Hardware)
        } else if curve == KppCurve::X25519 && all_zero(&out) {
            Some(CryptoError::BadKey)
        } else {
            None
        };
        match err {
            Some(e) => {
                out.zeroize();
                Err(e)
            }
            None => Ok(out),
        }
    }
}

impl HashImpl for ModAlg {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let hdr = ReqHeader {
            key_len: key.len() as u32,
            data_len: data.len() as u32,
            ..ReqHeader::default()
        };
        let r = self.call(OP_DIGEST, hdr, &[key, &data], self.out_size);
        let r = self
            .answer(
                r,
                |driver| {
                    let mut t = capi::alloc_hash_driver(driver)?;
                    if !key.is_empty() {
                        t.setkey(key)?;
                    }
                    t.digest_sync(&data)
                },
                key.len(),
            )
            .and_then(|d| {
                if d.len() == self.out_size {
                    Ok(d)
                } else {
                    Err(CryptoError::Hardware)
                }
            });
        capi::ready(r)
    }
}

impl SkcipherImpl for ModAlg {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let r = self.sym(key, iv, &[], &data, 0, dir);
        capi::ready(self.answer(
            r,
            |driver| {
                let mut t = capi::alloc_skcipher_driver(driver)?;
                t.setkey(key)?;
                match dir {
                    Dir::Encrypt => t.encrypt_sync(iv, &data),
                    Dir::Decrypt => t.decrypt_sync(iv, &data),
                }
            },
            key.len(),
        ))
    }
}

impl AeadImpl for ModAlg {
    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: Vec<u8>,
        data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        if !self.tag_ok(tag_len) {
            return capi::ready(Err(CryptoError::BadLength));
        }
        let r = self.sym(key, nonce, &aad, &data, tag_len, dir);
        capi::ready(self.answer(
            r,
            |driver| {
                let mut t = capi::alloc_aead_driver(driver)?;
                t.setkey(key)?;
                t.set_tag_len(tag_len)?;
                match dir {
                    Dir::Encrypt => t.seal_sync(nonce, &aad, &data),
                    Dir::Decrypt => t.open_sync(nonce, &aad, &data),
                }
            },
            key.len(),
        ))
    }

    fn tag_ok(&self, tag_len: usize) -> bool {
        tag_len < 32 && self.tag_mask & (1 << tag_len) != 0
    }
}

impl KppImpl for ModAlg {
    fn public_key(&self, secret: &[u8]) -> CryptoFuture {
        let want = self.curve.map_or(0, KppCurve::public_len);
        capi::ready(self.kpp(OP_PUBLIC_KEY, secret, &[], want))
    }

    fn shared_secret(&self, secret: &[u8], peer: Vec<u8>) -> CryptoFuture {
        capi::ready(self.kpp(OP_SHARED_SECRET, secret, &peer, self.out_size))
    }
}

impl ModAlg {
    fn akcipher(&self, op: u32, key: &[u8], data: &[u8]) -> CryptoFuture {
        if key.is_empty() || data.is_empty() {
            return capi::ready(Err(CryptoError::BadLength));
        }
        let hdr = ReqHeader {
            key_len: key.len() as u32,
            data_len: data.len() as u32,
            ..ReqHeader::default()
        };
        let r = self.call(op, hdr, &[key, data], self.out_size);
        capi::ready(self.answer(
            r,
            |driver| {
                let mut t = capi::alloc_akcipher_driver(driver)?;
                if op == OP_ENCRYPT {
                    t.set_pub_key(key);
                    capi::run_sync(t.encrypt(data.to_vec()))
                } else {
                    t.set_priv_key(key);
                    capi::run_sync(t.decrypt(data.to_vec()))
                }
            },
            0,
        ))
    }
}

impl AkcipherImpl for ModAlg {
    fn encrypt(&self, pk: &[u8], data: Vec<u8>) -> CryptoFuture {
        self.akcipher(OP_ENCRYPT, pk, &data)
    }

    fn decrypt(&self, sk: &[u8], data: Vec<u8>) -> CryptoFuture {
        self.akcipher(OP_DECRYPT, sk, &data)
    }
}

impl ModAlg {
    /// A signature request. The declared sizes are maxima (a
    /// `pkcs1(rsa,…)` key or signature follows the modulus), so the
    /// kernel refuses an over-long key, signature or randomness
    /// before the module sees it and bounds the reply by the
    /// declared maximum; an empty or over-long reply is a hardware
    /// failure, never a truncated signature a caller could mistake
    /// for a real one.
    fn sig(
        &self,
        op: u32,
        key: &[u8],
        ctx: &[u8],
        aad: &[u8],
        msg: &[u8],
        fallback: impl FnOnce(&str) -> Result<Vec<u8>, CryptoError>,
    ) -> Result<Vec<u8>, CryptoError> {
        // The reply cap follows the op: a public key is bounded by
        // its declared maximum, a signature by `out_size`, and a
        // verify reply must be empty.
        let cap = match op {
            OP_PUBLIC_KEY => self.sizes[0],
            OP_SIGN => self.out_size,
            _ => 0,
        };
        let hdr = ReqHeader {
            key_len: key.len() as u32,
            iv_len: ctx.len() as u32,
            aad_len: aad.len() as u32,
            data_len: msg.len() as u32,
            ..ReqHeader::default()
        };
        let r = self.call(op, hdr, &[key, ctx, aad, msg], cap);
        let mut out = self.answer(r, fallback, 0)?;
        if out.len() > cap
            || (op != OP_VERIFY && out.is_empty())
            || (op == OP_VERIFY && !out.is_empty())
        {
            out.zeroize();
            return Err(CryptoError::Hardware);
        }
        Ok(out)
    }

    /// A KEM request. Every object size is exact, so the kernel
    /// refuses a wrongly sized seed, key, randomness or ciphertext
    /// before the module sees it — with the same errors the
    /// generic handle raises — and a reply of any other size is a
    /// hardware failure.
    fn kem(
        &self,
        op: u32,
        key: &[u8],
        data: &[u8],
        want: usize,
        fallback: impl FnOnce(&str) -> Result<Vec<u8>, CryptoError>,
    ) -> Result<Vec<u8>, CryptoError> {
        let hdr = ReqHeader {
            key_len: key.len() as u32,
            data_len: data.len() as u32,
            ..ReqHeader::default()
        };
        let r = self.call(op, hdr, &[key, data], want);
        let mut out = self.answer(r, fallback, 0)?;
        if out.len() != want {
            out.zeroize();
            return Err(CryptoError::Hardware);
        }
        Ok(out)
    }
}

impl SigImpl for ModAlg {
    fn public_key(&self, sk: &[u8]) -> CryptoFuture {
        if sk.is_empty() || sk.len() > self.sizes[1] {
            return capi::ready(Err(CryptoError::BadKey));
        }
        capi::ready(self.sig(OP_PUBLIC_KEY, sk, &[], &[], &[], |driver| {
            let mut t = capi::alloc_sig_driver(driver)?;
            t.set_priv_key(sk)?;
            t.public_key()
                .map(<[u8]>::to_vec)
                .ok_or(CryptoError::Hardware)
        }))
    }

    fn sign(&self, sk: &[u8], msg: Vec<u8>, ctx: &[u8], rnd: &[u8]) -> CryptoFuture {
        if !self.can_sign() {
            return capi::ready(Err(CryptoError::NotFound));
        }
        if sk.is_empty() || sk.len() > self.sizes[1] {
            return capi::ready(Err(CryptoError::BadKey));
        }
        if !rnd.is_empty() && rnd.len() != self.sizes[2] {
            return capi::ready(Err(CryptoError::BadLength));
        }
        capi::ready(self.sig(OP_SIGN, sk, ctx, rnd, &msg, |driver| {
            let mut t = capi::alloc_sig_driver(driver)?;
            t.set_priv_key(sk)?;
            capi::run_sync(t.sign_with(msg.clone(), ctx, rnd))
        }))
    }

    fn verify(&self, pk: &[u8], msg: Vec<u8>, ctx: &[u8], sig: Vec<u8>) -> CryptoFuture {
        if pk.is_empty() || pk.len() > self.sizes[0] {
            return capi::ready(Err(CryptoError::BadKey));
        }
        if sig.is_empty() || sig.len() > self.out_size {
            return capi::ready(Err(CryptoError::Auth));
        }
        capi::ready(self.sig(OP_VERIFY, pk, ctx, &sig, &msg, |driver| {
            let mut t = capi::alloc_sig_driver(driver)?;
            t.set_pub_key(pk);
            capi::run_sync(t.verify_ctx(msg.clone(), ctx, sig.clone()))
        }))
    }

    fn rnd_len(&self) -> usize {
        self.sizes[2]
    }

    fn can_sign(&self) -> bool {
        self.flags & FLAG_VERIFY_ONLY == 0
    }
}

impl KemImpl for ModAlg {
    fn sizes(&self) -> KemSizes {
        KemSizes {
            seed: self.sizes[0],
            ek: self.sizes[1],
            dk: self.sizes[2],
            m: self.sizes[3],
            ct: self.sizes[4],
            ss: self.sizes[5],
        }
    }

    fn keygen(&self, seed: &[u8]) -> CryptoFuture {
        if seed.len() != self.sizes[0] {
            return capi::ready(Err(CryptoError::BadKey));
        }
        let want = self.sizes[1] + self.sizes[2];
        capi::ready(self.kem(OP_KEYGEN, seed, &[], want, |driver| {
            let t = capi::alloc_kem_driver(driver)?;
            let (ek, dk) = t.keypair_from_seed(seed)?;
            let mut both = ek;
            both.extend_from_slice(&dk);
            Ok(both)
        }))
    }

    fn encaps(&self, ek: &[u8], m: &[u8]) -> CryptoFuture {
        if ek.len() != self.sizes[1] {
            return capi::ready(Err(CryptoError::BadKey));
        }
        if m.len() != self.sizes[3] {
            return capi::ready(Err(CryptoError::BadLength));
        }
        let want = self.sizes[4] + self.sizes[5];
        capi::ready(self.kem(OP_ENCAPS, ek, m, want, |driver| {
            let t = capi::alloc_kem_driver(driver)?;
            let (ct, ss) = t.encaps_with(ek, m)?;
            let mut both = ct;
            both.extend_from_slice(&ss);
            Ok(both)
        }))
    }

    fn decaps(&self, dk: &[u8], ct: Vec<u8>) -> CryptoFuture {
        if dk.len() != self.sizes[2] {
            return capi::ready(Err(CryptoError::BadKey));
        }
        if ct.len() != self.sizes[4] {
            return capi::ready(Err(CryptoError::BadLength));
        }
        capi::ready(self.kem(OP_DECAPS, dk, &ct, self.sizes[5], |driver| {
            let mut t = capi::alloc_kem_driver(driver)?;
            t.set_decaps_key(dk)?;
            t.decaps(&ct).map(|ss| ss.to_vec())
        }))
    }
}

/// Queue `owner`'s version-1 algorithm `desc` (kinds hash, skcipher
/// and AEAD only) served by `callback(cookie, ..)`; returns its
/// handle. The self-test and registration run later, from a kernel
/// task ([`flush_pending`]).
pub fn register_alg(owner: u64, desc: &AlgDesc, callback: usize, cookie: u64) -> Result<u64, i32> {
    if desc.kind > KIND_AEAD {
        return Err(EINVAL);
    }
    register_alg_v2(owner, &AlgDescV2::from(desc), callback, cookie)
}

/// Queue `owner`'s version-2 algorithm `desc`, as [`register_alg`].
pub fn register_alg_v2(
    owner: u64,
    desc: &AlgDescV2,
    callback: usize,
    cookie: u64,
) -> Result<u64, i32> {
    if !callback_ok(owner, callback) {
        return Err(EINVAL);
    }
    let (Some(name), Some(driver)) = (name_of(&desc.name), name_of(&desc.driver)) else {
        return Err(EINVAL);
    };
    let kind = match desc.kind {
        KIND_HASH => Kind::Hash,
        KIND_SKCIPHER => Kind::Skcipher,
        KIND_AEAD => Kind::Aead,
        KIND_KPP => Kind::Kpp,
        KIND_AKCIPHER => Kind::Akcipher,
        _ => return Err(EINVAL),
    };
    let n_keys = desc.n_key_sizes as usize;
    let curve = KppCurve::of(&name);
    let asym = matches!(kind, Kind::Kpp | Kind::Akcipher);
    if n_keys > MAX_KEY_SIZES
        || desc.flags & !FLAGS_V2 != 0
        || desc.reserved != [0; 3]
        || (kind == Kind::Hash && !(1..=MAX_DIGEST).contains(&desc.out_size))
        || (kind == Kind::Aead && desc.tag_mask == 0)
        || (asym && (n_keys != 0 || desc.iv_size != 0 || desc.tag_mask != 0))
        || (kind == Kind::Kpp && curve.is_none_or(|c| c.len() != desc.out_size as usize))
        || (kind == Kind::Akcipher && !(1..=MAX_ASYM_OUT).contains(&desc.out_size))
    {
        return Err(EINVAL);
    }
    let info = AlgInfo {
        name: name.clone(),
        driver: driver.clone(),
        priority: desc.priority,
        kind,
        block_size: if asym { 0 } else { desc.block_size as usize },
        // An akcipher's output follows the key's modulus.
        out_size: if kind == Kind::Akcipher {
            0
        } else {
            desc.out_size as usize
        },
        iv_size: desc.iv_size as usize,
        key_sizes: desc.key_sizes[..n_keys]
            .iter()
            .map(|&k| k as usize)
            .collect(),
        offload: true,
    };
    let live = narf_lib::tcb_arena::TcbArc::new(AtomicBool::new(true));
    let adapter = narf_lib::sync::shared_arc(ModAlg {
        owner,
        callback,
        cookie,
        live: live.clone(),
        name: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
        kind,
        flags: desc.flags,
        out_size: desc.out_size as usize,
        tag_mask: desc.tag_mask,
        curve: if kind == Kind::Kpp { curve } else { None },
        sizes: [0; 6],
    });
    let imp = match kind {
        Kind::Hash => Imp::Hash(adapter),
        Kind::Skcipher => Imp::Skcipher(adapter),
        Kind::Kpp => Imp::Kpp(adapter),
        Kind::Akcipher => Imp::Akcipher(adapter),
        _ => Imp::Aead(adapter),
    };
    queue(owner, driver.into(), kind, live, info, imp)
}

/// Queue a validated registration for the self-test task; returns
/// its handle, or `-EEXIST` when the driver name is already queued.
fn queue(
    owner: u64,
    driver: narf_lib::tcb_arena::TcbString,
    kind: Kind,
    live: narf_lib::tcb_arena::TcbArc<AtomicBool>,
    info: AlgInfo,
    imp: Imp,
) -> Result<u64, i32> {
    // The self-test task, which reads it, is not the module.
    let info = narf_lib::shared_alloc::shared_clone(&info);
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    {
        let mut algs = ALGS.lock();
        if algs.iter().any(|a| a.driver.as_str() == driver.as_str()) {
            return Err(EEXIST);
        }
        algs.push(Alg {
            owner,
            handle,
            driver: narf_lib::tcb_arena::TcbString::copy_from_str(&driver),
            kind,
            state: narf_lib::tcb_arena::TcbArc::new(AtomicI32::new(STATE_PENDING)),
            live,
            pending: Some((info, imp)),
        });
    }
    kick();
    Ok(handle)
}

/// Queue `owner`'s version-3 algorithm `desc` (signature and KEM
/// kinds only), as [`register_alg`]. The declared object sizes are
/// validated here, once, so the request path only ever bounds
/// against them: every size is present and within
/// [`MAX_SIG_KEM_OBJECT`], a KEM's shared-secret size repeats
/// `out_size`, and the symmetric descriptor fields a signature or
/// KEM has no use for are zero rather than silently ignored.
pub fn register_alg_v3(
    owner: u64,
    desc: &AlgDescV3,
    callback: usize,
    cookie: u64,
) -> Result<u64, i32> {
    if !callback_ok(owner, callback) {
        return Err(EINVAL);
    }
    let (Some(name), Some(driver)) = (name_of(&desc.name), name_of(&desc.driver)) else {
        return Err(EINVAL);
    };
    let kind = match desc.kind {
        KIND_SIG => Kind::Sig,
        KIND_KEM => Kind::Kem,
        _ => return Err(EINVAL),
    };
    let bounded = |n: u32| (1..=MAX_SIG_KEM_OBJECT).contains(&n);
    if desc.flags & !FLAGS_V3 != 0
        || (kind == Kind::Kem && desc.flags & FLAG_VERIFY_ONLY != 0)
        || desc.reserved != [0; 2]
        || desc.block_size != 0
        || desc.iv_size != 0
        || desc.tag_mask != 0
        || desc.n_key_sizes != 0
        || desc.key_sizes != [0; MAX_KEY_SIZES]
        || !bounded(desc.out_size)
        || (kind == Kind::Sig
            && (!bounded(desc.sizes[0])
                || !bounded(desc.sizes[1])
                || desc.sizes[2] > MAX_SIG_KEM_OBJECT
                || desc.sizes[3..] != [0; 3]))
        || (kind == Kind::Kem
            && (!desc.sizes.iter().all(|&n| bounded(n)) || desc.sizes[5] != desc.out_size))
    {
        return Err(EINVAL);
    }
    let info = AlgInfo {
        name: name.clone(),
        driver: driver.clone(),
        priority: desc.priority,
        kind,
        block_size: 0,
        out_size: desc.out_size as usize,
        iv_size: 0,
        key_sizes: Vec::new(),
        offload: true,
    };
    let live = narf_lib::tcb_arena::TcbArc::new(AtomicBool::new(true));
    let adapter = narf_lib::sync::shared_arc(ModAlg {
        owner,
        callback,
        cookie,
        live: live.clone(),
        name: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
        kind,
        flags: desc.flags,
        out_size: desc.out_size as usize,
        tag_mask: 0,
        curve: None,
        sizes: desc.sizes.map(|n| n as usize),
    });
    let imp = match kind {
        Kind::Sig => Imp::Sig(adapter),
        _ => Imp::Kem(adapter),
    };
    queue(owner, driver.into(), kind, live, info, imp)
}

/// Start the registration task unless one is already queued.
fn kick() {
    if !FLUSH_QUEUED.swap(true, Ordering::AcqRel) {
        narf_scheduler::spawn(flush_task());
    }
}

async fn flush_task() {
    // A module registering from its init is not Live until init
    // returns, and its callbacks are refused until then.
    let mut waited_ms = 0;
    while flush_pending() && waited_ms < FLUSH_WAIT_MS {
        narf_time::sleep_ms(1).await;
        waited_ms += 1;
    }
    FLUSH_QUEUED.store(false, Ordering::Release);
    // Anything queued while the flag was still set, or still waiting
    // for its owner, gets another task.
    if flush_pending() {
        kick();
    }
}

/// How long the registration task waits for a loading owner.
const FLUSH_WAIT_MS: u32 = 60_000;

/// `Some(true)` when `owner`'s callbacks can run, `Some(false)` while
/// it is still loading, `None` once it is gone or going.
fn owner_ready(owner: u64) -> Option<bool> {
    if owner == crate::symbols::KERNEL_MODULE_ID.0 {
        return Some(true);
    }
    let module = crate::registry::lookup_by_id(crate::symbols::ModuleId(owner))?;
    let state = *module.state.lock();
    match state {
        crate::lifecycle::ModuleState::Live => Some(true),
        crate::lifecycle::ModuleState::Loading => Some(false),
        _ => None,
    }
}

/// Register every queued algorithm whose owner is Live with the
/// crypto API (self-test, fuzz, then live or refused). Returns whether
/// some still wait for their owner to finish loading. Runs from the
/// task [`register_alg`] spawns; tests call it directly.
pub fn flush_pending() -> bool {
    let mut waiting = false;
    let mut skip: Vec<u64> = Vec::new();
    loop {
        let next = {
            let algs = ALGS.lock();
            algs.iter()
                .filter(|a| a.pending.is_some() && !skip.contains(&a.handle))
                .map(|a| (a.handle, a.owner))
                .next()
        };
        let Some((handle, owner)) = next else {
            return waiting;
        };
        match owner_ready(owner) {
            Some(true) => {}
            Some(false) => {
                waiting = true;
                skip.push(handle);
                continue;
            }
            // Going away: retire_owner drops the entry.
            None => {
                skip.push(handle);
                continue;
            }
        }
        let next = {
            let mut algs = ALGS.lock();
            algs.iter_mut().find(|a| a.handle == handle).and_then(|a| {
                a.pending
                    .take()
                    .map(|p| (p, a.state.clone(), a.live.clone()))
            })
        };
        let Some(((info, imp), state, live)) = next else {
            continue;
        };
        if !live.load(Ordering::Acquire) {
            continue;
        }
        let driver = info.driver.clone();
        let rc = match capi::register(info, imp) {
            Ok(()) => STATE_LIVE,
            Err(CryptoError::SelfTest) => ELIBBAD,
            Err(_) => EEXIST,
        };
        // Unregistered while the self-test ran: take it back out.
        if !live.load(Ordering::Acquire) && rc == STATE_LIVE {
            capi::unregister(&driver);
        }
        state.store(rc, Ordering::Release);
    }
}

/// Registration outcome of `handle`: 0 queued, 1 live, `-ELIBBAD`
/// failed its self-test (kept by the API, never selected), `-EEXIST`
/// refused (driver name taken, or no reference vectors for the name),
/// `-ENOENT` unknown handle.
pub fn alg_state(owner: u64, handle: u64) -> i32 {
    ALGS.lock()
        .iter()
        .find(|a| a.handle == handle && a.owner == owner)
        .map_or(ENOENT, |a| a.state.load(Ordering::Acquire))
}

fn drop_alg(a: &Alg) {
    a.live.store(false, Ordering::Release);
    if a.kind == Kind::Hash {
        capi::unregister(&alloc::format!("hmac({})", a.driver));
    }
    capi::unregister(&a.driver);
}

/// Remove `owner`'s algorithm `handle` (Linux
/// `crypto_unregister_alg`).
pub fn unregister_alg(owner: u64, handle: u64) -> i32 {
    let a = {
        let mut algs = ALGS.lock();
        let Some(i) = algs.iter().position(|a| a.handle == handle) else {
            return ENOENT;
        };
        if algs[i].owner != owner {
            return EPERM;
        }
        algs.remove(i)
    };
    drop_alg(&a);
    0
}

/// The kernel side of one module entropy source.
struct ModRng {
    owner: u64,
    callback: usize,
    cookie: u64,
    live: narf_lib::tcb_arena::TcbArc<AtomicBool>,
}

impl HwRng for ModRng {
    fn read(&self, buf: &mut [u8], wait: bool) -> Result<usize, HwRngError> {
        if !self.live.load(Ordering::Acquire) {
            return Err(HwRngError::NoDevice);
        }
        if crate::symbols::current_execution_id().0 == self.owner
            && self.owner != crate::symbols::KERNEL_MODULE_ID.0
        {
            return Ok(0);
        }
        let len = buf.len().min(i32::MAX as usize);
        // SAFETY: as for `ModAlg::call`: validated module text with
        // the `RngCallback` signature, entered only while Live.
        let cb: RngCallback = unsafe { core::mem::transmute::<usize, RngCallback>(self.callback) };
        let (cookie, ptr) = (self.cookie, buf.as_mut_ptr());
        let rc = crate::call_in_module_context(self.owner, || {
            cb(cookie, ptr, len, u32::from(wait)).clamp(i64::from(i32::MIN), len as i64) as i32
        });
        match rc {
            n if n >= 0 => Ok(n as usize),
            // -ENODEV also comes from the call gate while the owner
            // is still loading; once it is gone `live` is false.
            EAGAIN | ENODEV => Ok(0),
            _ => Err(HwRngError::Io),
        }
    }
}

fn rng_err(e: HwRngError) -> i32 {
    -e.errno()
}

/// Register `owner`'s entropy source `name` (Linux `hwrng_register`;
/// `quality` 0 takes the default).
pub fn register_hwrng(owner: u64, name: &str, quality: u16, callback: usize, cookie: u64) -> i32 {
    if !callback_ok(owner, callback) || name.is_empty() {
        return EINVAL;
    }
    let live = narf_lib::tcb_arena::TcbArc::new(AtomicBool::new(true));
    let rng = narf_lib::sync::shared_arc(ModRng {
        owner,
        callback,
        cookie,
        live: live.clone(),
    });
    if let Err(e) = hwrng::register(name, quality, rng) {
        return rng_err(e);
    }
    RNGS.lock().push(Rng {
        owner,
        name: narf_lib::tcb_arena::TcbString::copy_from_str(name),
        live,
    });
    0
}

/// Remove `owner`'s entropy source `name`.
pub fn unregister_hwrng(owner: u64, name: &str) -> i32 {
    let r = {
        let mut rngs = RNGS.lock();
        let Some(i) = rngs.iter().position(|r| r.name == name) else {
            return ENOENT;
        };
        if rngs[i].owner != owner {
            return EPERM;
        }
        rngs.remove(i)
    };
    r.live.store(false, Ordering::Release);
    hwrng::unregister(&r.name);
    0
}

/// Drop everything `owner` registered (module unload or failed init).
pub fn retire_owner(owner: u64) {
    let algs: narf_lib::tcb_arena::TcbVec<Alg> = {
        let mut all = ALGS.lock();
        let (mine, rest) = core::mem::take(&mut *all)
            .into_iter()
            .partition(|a| a.owner == owner);
        *all = rest;
        mine
    };
    for a in &algs {
        drop_alg(a);
    }
    let rngs: narf_lib::tcb_arena::TcbVec<Rng> = {
        let mut all = RNGS.lock();
        let (mine, rest) = core::mem::take(&mut *all)
            .into_iter()
            .partition(|r| r.owner == owner);
        *all = rest;
        mine
    };
    for r in &rngs {
        r.live.store(false, Ordering::Release);
        hwrng::unregister(&r.name);
    }
}

#[path = "kabi_crypto_tests.rs"]
mod tests;
