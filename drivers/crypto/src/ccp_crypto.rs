// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2013-2019 Advanced Micro Devices, Inc.
// Linux sources for portions of this file:
// - drivers/crypto/ccp/ccp-crypto.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto.h
//   Original authors: Tom Lendacky (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-main.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-main.c
//   Original authors: Tom Lendacky (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-aes.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-aes.c
//   Original authors: Tom Lendacky (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-aes-xts.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-aes-xts.c
//   Original authors: Gary R Hook, Tom Lendacky (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-aes-cmac.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-aes-cmac.c
//   Original authors: Tom Lendacky (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-aes-galois.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-aes-galois.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-des3.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-des3.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-rsa.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-rsa.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-sha.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-sha.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// Related Linux source (v7.3-rc4): crypto/rsa_helper.c (RSA key DER layout).
// Linux kernel credits: see LICENSES.md.
// Modified for NARF. Attribution updated 2026-12-15.

//! The CCP's algorithms in the crypto API, as Linux's `ccp-crypto`
//! offers them (driver names `<alg>-ccp`, priority
//! `CCP_CRA_PRIORITY` = [`capi::PRIORITY_OFFLOAD`]):
//!
//! | name | driver | engine use |
//! |---|---|---|
//! | `ecb/cbc/ctr(aes)` | `ecb-aes-ccp` … | AES |
//! | `xts(aes)` | `xts-aes-ccp` | XTS-AES for a request of exactly one 16/512/1024/2048/4096-byte unit with 128- or 256-bit keys; everything else the best CPU `xts(aes)` (Linux's `CRYPTO_ALG_NEED_FALLBACK` fallback) |
//! | `cmac(aes)` | `cmac-aes-ccp` | AES-CMAC, subkeys derived on the engine |
//! | `gcm(aes)` | `gcm-aes-ccp` | GHASH + GCTR, tags 4, 8, 12–16 bytes |
//! | `ecb/cbc(des3_ede)` | `ecb-des3-ccp`, `cbc-des3-ccp` | 3DES |
//! | `sha1` … `sha512` | `sha1-ccp` … | SHA |
//! | `hmac(sha1)` … `hmac(sha512)` | `hmac-sha1-ccp` … | SHA, two passes |
//! | `rsa` | `rsa-ccp` | modular exponentiation, 8–4096-bit moduli, DER keys |
//! | `ecdh-nist-p256` | `ecdh-nist-p256-ccp` | ECC point multiply |
//!
//! Key sizes match the generic implementations (AES-128/192/256 for
//! CMAC and GCM, as Linux's `ccp_aes_cmac_setkey` and
//! `ccp_aes_gcm_setkey` accept), so the registration fuzz can compare
//! every size.
//!
//! Linux has no crypto API user of the CCP's ECC engine (its
//! `ccp_run_ecc_cmd` serves only in-kernel callers). NARF binds
//! `ecdh-nist-p256` to the point multiply, with the peer point and
//! the secret validated in software first (the engine checks
//! neither). ECDSA is not bound: signing needs the deterministic
//! RFC 6979 nonce and both need scalar arithmetic modulo the group
//! order, which the engine's modular functions could do but only as
//! a chain of five dependent commands per signature — left to the
//! CPU implementation.
//!
//! Linux's `rfc4106(gcm(aes))` is not a CCP algorithm either, so it
//! is not offered here.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_crypto::api::{
    self as capi, AeadImpl, AkcipherImpl, AlgInfo, CryptoError, CryptoFuture, Dir, HashImpl, Imp,
    Kind, KppImpl, SkcipherImpl,
};
use zeroize::Zeroizing;

use crate::amd_ccp::{AesAction, AesMode, CcpError, Des3Mode, ShaType, XtsUnit};
use crate::ccp::CcpDevice;
use crate::ccp_ops::{be_pad, sha_params, EccArg, EccPoint, P256};

fn crypto_err(e: CcpError) -> CryptoError {
    match e {
        CcpError::BadKey | CcpError::InvalidKeySize | CcpError::BadEccParam => CryptoError::BadKey,
        CcpError::BadIv => CryptoError::BadIv,
        CcpError::UnalignedLength => CryptoError::BadLength,
        CcpError::AuthFailed => CryptoError::Auth,
        _ => CryptoError::Hardware,
    }
}

fn action(dir: Dir) -> AesAction {
    match dir {
        Dir::Encrypt => AesAction::Encrypt,
        Dir::Decrypt => AesAction::Decrypt,
    }
}

fn boxed<F>(f: F) -> CryptoFuture
where
    F: core::future::Future<Output = Result<Vec<u8>, CcpError>> + Send + 'static,
{
    alloc::boxed::Box::pin(async move { f.await.map_err(crypto_err) })
}

struct CcpSkcipher {
    dev: Arc<CcpDevice>,
    mode: AesMode,
}

impl SkcipherImpl for CcpSkcipher {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        boxed(self.dev.aes_async(key, self.mode, action(dir), iv, data))
    }
}

/// `xts(aes)`: the engine for one whole unit, else the fallback
/// (`ccp_aes_xts_crypt`'s `use_fallback`).
struct CcpXts {
    dev: Arc<CcpDevice>,
}

/// The best CPU implementation of `name` that passed its self-test
/// and takes `key_len`-byte keys: Linux allocates the XTS fallback
/// with `CRYPTO_ALG_ASYNC` masked off, so never an offload driver.
fn cpu_fallback(name: &str, key_len: usize) -> Option<String> {
    capi::list()
        .into_iter()
        .filter(|r| {
            r.info.name == name
                && !r.info.offload
                && r.state == capi::TestState::Passed
                && r.info.key_sizes.contains(&key_len)
        })
        .max_by_key(|r| r.info.priority)
        .map(|r| r.info.driver)
}

impl SkcipherImpl for CcpXts {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let hw = matches!(key.len(), 32 | 64)
            && iv.len() == 16
            && XtsUnit::for_len(data.len()).is_some();
        if hw {
            return boxed(self.dev.xts_async(key, action(dir), iv, data));
        }
        let r = (|| {
            let driver = cpu_fallback("xts(aes)", key.len())
                .unwrap_or_else(|| String::from("xts-aes-generic"));
            let mut sw = capi::alloc_skcipher_driver(&driver)?;
            sw.setkey(key)?;
            match dir {
                Dir::Encrypt => sw.encrypt_sync(iv, &data),
                Dir::Decrypt => sw.decrypt_sync(iv, &data),
            }
        })();
        capi::ready(r)
    }
}

struct CcpCmac {
    dev: Arc<CcpDevice>,
}

impl HashImpl for CcpCmac {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        boxed(self.dev.cmac_async(key, data))
    }
}

/// `gcm(aes)` (`ccp-crypto-aes-galois.c`).
struct CcpGcm {
    dev: Arc<CcpDevice>,
}

impl AeadImpl for CcpGcm {
    fn tag_ok(&self, tag_len: usize) -> bool {
        // ccp_aes_gcm_setauthsize.
        matches!(tag_len, 4 | 8 | 12..=16)
    }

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
        if !matches!(key.len(), 16 | 24 | 32) {
            return capi::ready(Err(CryptoError::BadKey));
        }
        if nonce.len() != 12 {
            return capi::ready(Err(CryptoError::BadIv));
        }
        match dir {
            Dir::Encrypt => {
                let f = self
                    .dev
                    .gcm_async(key, nonce, aad, data, AesAction::Encrypt);
                alloc::boxed::Box::pin(async move {
                    let mut out = f.await.map_err(crypto_err)?;
                    out.truncate(out.len() - 16 + tag_len);
                    Ok(out)
                })
            }
            Dir::Decrypt => {
                let Some(split) = data.len().checked_sub(tag_len) else {
                    return capi::ready(Err(CryptoError::BadLength));
                };
                let mut data = data;
                let want = Zeroizing::new(data.split_off(split));
                let f = self
                    .dev
                    .gcm_async(key, nonce, aad, data, AesAction::Decrypt);
                alloc::boxed::Box::pin(async move {
                    let mut out = f.await.map_err(crypto_err)?;
                    let tag = out.split_off(out.len() - 16);
                    // crypto_memneq.
                    let diff = tag[..tag_len]
                        .iter()
                        .zip(want.iter())
                        .fold(0u8, |a, (x, y)| a | (x ^ y));
                    if diff != 0 {
                        let mut out = Zeroizing::new(out);
                        out.clear();
                        return Err(CryptoError::Auth);
                    }
                    Ok(out)
                })
            }
        }
    }
}

struct CcpDes3 {
    dev: Arc<CcpDevice>,
    mode: Des3Mode,
}

impl SkcipherImpl for CcpDes3 {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        boxed(self.dev.des3_async(key, self.mode, action(dir), iv, data))
    }
}

struct CcpSha {
    dev: Arc<CcpDevice>,
    ty: ShaType,
}

impl HashImpl for CcpSha {
    fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
        boxed(self.dev.sha_async(self.ty, data))
    }
}

/// `hmac(shaN)` on the engine (Linux `hmac-shaN-ccp`).
struct CcpHmac {
    dev: Arc<CcpDevice>,
    ty: ShaType,
}

impl HashImpl for CcpHmac {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        boxed(self.dev.hmac_async(self.ty, key, data))
    }
}

// ── RSA (ccp-crypto-rsa.c, keys per crypto/rsa_helper.c) ───────────

/// One DER TLV: (tag, contents, rest).
fn der_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&first, mut b) = b.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || b.len() < n {
            return None;
        }
        let v = b[..n]
            .iter()
            .fold(0usize, |a, &x| (a << 8) | usize::from(x));
        b = &b[n..];
        v
    };
    (b.len() >= len).then(|| (tag, &b[..len], &b[len..]))
}

/// The INTEGERs of a DER SEQUENCE, leading zero bytes stripped
/// (`ccp_copy_and_save_keypart`).
fn der_integers(key: &[u8], want: usize) -> Option<Vec<&[u8]>> {
    let (tag, body, rest) = der_tlv(key)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    let mut b = body;
    while out.len() < want {
        let (tag, v, r) = der_tlv(b)?;
        if tag != 0x02 {
            return None;
        }
        let skip = v.iter().take_while(|&&x| x == 0).count();
        out.push(&v[skip..]);
        b = r;
    }
    Some(out)
}

/// `(n, exponent)` from an `RSAPublicKey` (`e`) or `RSAPrivateKey`
/// (`d`), checked as `ccp_rsa_setkey` does.
fn rsa_key(der: &[u8], private: bool) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    let ints = if private {
        // version, n, e, d
        der_integers(der, 4).map(|v| (v[1], v[3]))
    } else {
        der_integers(der, 2).map(|v| (v[0], v[1]))
    };
    let (n, x) = ints.ok_or(CryptoError::BadKey)?;
    let bits = |v: &[u8]| v.len() * 8;
    let n_ok = (crate::ccp_ops::RSA_MIN_BITS..=crate::ccp_ops::RSA_MAX_BITS).contains(&bits(n));
    if !n_ok || x.is_empty() || x.len() > n.len() {
        return Err(CryptoError::BadKey);
    }
    Ok((n.to_vec(), Zeroizing::new(x.to_vec())))
}

struct CcpRsa {
    dev: Arc<CcpDevice>,
}

impl CcpRsa {
    fn run(&self, der: &[u8], private: bool, data: Vec<u8>) -> CryptoFuture {
        let (n, x) = match rsa_key(der, private) {
            Ok(k) => k,
            Err(e) => return capi::ready(Err(e)),
        };
        // The input as a number below n (crypto/rsa.c `_rsa_enc`).
        let skip = data.iter().take_while(|&&b| b == 0).count();
        let m = &data[skip..];
        if m.len() > n.len() || (m.len() == n.len() && m >= &n[..]) {
            return capi::ready(Err(CryptoError::BadLength));
        }
        boxed(self.dev.rsa_async(&x, &n, m.to_vec()))
    }
}

impl AkcipherImpl for CcpRsa {
    fn encrypt(&self, pk: &[u8], data: Vec<u8>) -> CryptoFuture {
        self.run(pk, false, data)
    }

    fn decrypt(&self, sk: &[u8], data: Vec<u8>) -> CryptoFuture {
        self.run(sk, true, data)
    }
}

// ── ECDH over P-256 on the ECC engine ──────────────────────────────

/// The 32-byte secret as generic `ecdh-nist-p256` accepts it.
fn p256_secret(secret: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let b = <[u8; 32]>::try_from(secret).map_err(|_| CryptoError::BadKey)?;
    narf_crypto::p256::scalar::Scalar::from_bytes_be(&b)
        .filter(|d| !d.is_zero())
        .ok_or(CryptoError::BadKey)?;
    Ok(Zeroizing::new(b.to_vec()))
}

struct CcpEcdh {
    dev: Arc<CcpDevice>,
}

impl CcpEcdh {
    fn mul(&self, secret: &[u8], point: EccPoint, x_only: bool) -> CryptoFuture {
        let d = match p256_secret(secret) {
            Ok(d) => d,
            Err(e) => return capi::ready(Err(e)),
        };
        let f = self.dev.ecc_async(P256, point, EccArg::Scalar(d));
        alloc::boxed::Box::pin(async move {
            // The point at infinity has no encoding: generic fails it
            // as a bad key too.
            let r = f.await.map_err(|e| match e {
                CcpError::EccFailed => CryptoError::BadKey,
                e => crypto_err(e),
            })?;
            let mut out = be_pad(&r.x, 32);
            if !x_only {
                out.extend_from_slice(&be_pad(&r.y, 32));
            }
            Ok(out)
        })
    }
}

impl KppImpl for CcpEcdh {
    fn public_key(&self, secret: &[u8]) -> CryptoFuture {
        let g = narf_crypto::p256::point::AffinePoint::generator().to_encoded();
        let Some(g) = g else {
            return capi::ready(Err(CryptoError::Hardware));
        };
        let point = EccPoint {
            x: g[..32].to_vec(),
            y: g[32..].to_vec(),
        };
        self.mul(secret, point, false)
    }

    fn shared_secret(&self, secret: &[u8], peer: Vec<u8>) -> CryptoFuture {
        // The engine does not check the peer is on the curve.
        if narf_crypto::p256::point::AffinePoint::from_encoded(&peer).is_none() {
            return capi::ready(Err(CryptoError::BadKey));
        }
        let point = EccPoint {
            x: peer[..32].to_vec(),
            y: peer[32..64].to_vec(),
        };
        self.mul(secret, point, true)
    }
}

// ── Registration ────────────────────────────────────────────────────

/// The algorithms the CCP offers through the crypto API, named
/// `<alg>-<suffix>` as Linux's `ccp-crypto` names them with suffix
/// `ccp` (`cbc-aes-ccp`, `sha256-ccp`, `rsa-ccp`).
pub fn algorithms(dev: &Arc<CcpDevice>, suffix: &str) -> Vec<(AlgInfo, Imp)> {
    let info = |name: &str, driver: String, kind, block, out, iv, keys: &[usize]| AlgInfo {
        name: String::from(name),
        driver,
        priority: capi::PRIORITY_OFFLOAD,
        kind,
        block_size: block,
        out_size: out,
        iv_size: iv,
        key_sizes: keys.to_vec(),
        offload: true,
    };
    let aes_keys: &[usize] = &[16, 24, 32];
    let mut out = Vec::new();
    for (name, mode, block, iv) in [
        ("ecb", AesMode::Ecb, 16, 0),
        ("cbc", AesMode::Cbc, 16, 16),
        ("ctr", AesMode::Ctr, 1, 16),
    ] {
        out.push((
            info(
                &format!("{name}(aes)"),
                format!("{name}-aes-{suffix}"),
                Kind::Skcipher,
                block,
                0,
                iv,
                aes_keys,
            ),
            Imp::Skcipher(Arc::new(CcpSkcipher {
                dev: dev.clone(),
                mode,
            })),
        ));
    }
    out.push((
        info(
            "xts(aes)",
            format!("xts-aes-{suffix}"),
            Kind::Skcipher,
            16,
            0,
            16,
            &[32, 48, 64],
        ),
        Imp::Skcipher(Arc::new(CcpXts { dev: dev.clone() })),
    ));
    out.push((
        info(
            "cmac(aes)",
            format!("cmac-aes-{suffix}"),
            Kind::Hash,
            16,
            16,
            0,
            &[16, 24, 32],
        ),
        Imp::Hash(Arc::new(CcpCmac { dev: dev.clone() })),
    ));
    out.push((
        info(
            "gcm(aes)",
            format!("gcm-aes-{suffix}"),
            Kind::Aead,
            1,
            16,
            12,
            &[16, 24, 32],
        ),
        Imp::Aead(Arc::new(CcpGcm { dev: dev.clone() })),
    ));
    for (name, mode, iv) in [("ecb", Des3Mode::Ecb, 0), ("cbc", Des3Mode::Cbc, 8)] {
        out.push((
            info(
                &format!("{name}(des3_ede)"),
                format!("{name}-des3-{suffix}"),
                Kind::Skcipher,
                8,
                0,
                iv,
                &[24],
            ),
            Imp::Skcipher(Arc::new(CcpDes3 {
                dev: dev.clone(),
                mode,
            })),
        ));
    }
    for (name, ty) in [
        ("sha1", ShaType::Sha1),
        ("sha224", ShaType::Sha224),
        ("sha256", ShaType::Sha256),
        ("sha384", ShaType::Sha384),
        ("sha512", ShaType::Sha512),
    ] {
        let p = sha_params(ty);
        out.push((
            info(
                name,
                format!("{name}-{suffix}"),
                Kind::Hash,
                p.block,
                p.digest,
                0,
                &[],
            ),
            Imp::Hash(Arc::new(CcpSha {
                dev: dev.clone(),
                ty,
            })),
        ));
        // ccp_register_hmac_alg: "hmac(<name>)" / "hmac-<driver>".
        out.push((
            info(
                &format!("hmac({name})"),
                format!("hmac-{name}-{suffix}"),
                Kind::Hash,
                p.block,
                p.digest,
                0,
                &[],
            ),
            Imp::Hash(Arc::new(CcpHmac {
                dev: dev.clone(),
                ty,
            })),
        ));
    }
    out.push((
        info("rsa", format!("rsa-{suffix}"), Kind::Akcipher, 0, 0, 0, &[]),
        Imp::Akcipher(Arc::new(CcpRsa { dev: dev.clone() })),
    ));
    out.push((
        info(
            "ecdh-nist-p256",
            format!("ecdh-nist-p256-{suffix}"),
            Kind::Kpp,
            0,
            32,
            0,
            &[],
        ),
        Imp::Kpp(Arc::new(CcpEcdh { dev: dev.clone() })),
    ));
    out
}

/// Register [`algorithms`] with the crypto API; each runs its
/// known-answer self-test (and the differential fuzz against generic)
/// on the engine first. Returns the driver names registered and those
/// that failed their self-test (kept, never selected). An algorithm
/// the API has no reference vectors for yet (`rsa` until a generic
/// RSA is registered) is skipped.
pub fn register_algs(dev: &Arc<CcpDevice>, suffix: &str) -> (Vec<String>, Vec<String>) {
    let mut ok = Vec::new();
    let mut failed = Vec::new();
    for (info, imp) in algorithms(dev, suffix) {
        let driver = info.driver.clone();
        match capi::register(info, imp) {
            Ok(()) => ok.push(driver),
            Err(CryptoError::SelfTest) => failed.push(driver),
            Err(_) => {}
        }
    }
    (ok, failed)
}

/// Remove what [`register_algs`] registered under `suffix`, and any
/// `hmac(...)` instances the template built over its hashes. Requests
/// already submitted finish on the engine.
pub fn unregister_algs(dev: &Arc<CcpDevice>, suffix: &str) {
    for (info, _) in algorithms(dev, suffix) {
        if info.kind == Kind::Hash {
            capi::unregister(&format!("hmac({})", info.driver));
        }
        capi::unregister(&info.driver);
    }
}
