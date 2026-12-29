// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/crypto/virtio/virtio_crypto_algs.c,
// drivers/crypto/virtio/virtio_crypto_skcipher_algs.c,
// drivers/crypto/virtio/virtio_crypto_akcipher_algs.c,
// drivers/crypto/virtio/virtio_crypto_mgr.c.
// Linux kernel credits: see LICENSES.md.

//! The crypto-API side: which of a device's algorithms become
//! registered implementations, and the trait objects that run them.
//!
//! [`register_algs`] is the whole boundary: it takes an [`Engine`],
//! registers one implementation per algorithm the device advertises
//! and the crypto API has a name (and generic counterpart) for, at
//! Linux's virtio priority (150) with `offload: true`, and returns what
//! it did; [`unregister_algs`] undoes it. Linux's driver binds only
//! `cbc(aes)` and `rsa`; this one covers every service of §5.9:
//!
//! | service  | algorithms registered                                   |
//! |----------|---------------------------------------------------------|
//! | CIPHER   | `ecb(aes)`, `cbc(aes)`, `ctr(aes)`, `xts(aes)`          |
//! | HASH     | `md5`, `sha1`, `sha224`…`sha512`, `sha3-224`…`sha3-512` |
//! | MAC      | `hmac(md5)`…`hmac(sha512)`, `cmac(aes)`, `xcbc(aes)`    |
//! | AEAD     | `gcm(aes)`, `ccm(aes)`, `rfc7539(chacha20,poly1305)`    |
//! | AKCIPHER | `rsa` (raw), `ecdsa-nist-p256` (verify on the device)   |
//!
//! Skipped, for want of a NARF counterpart: ARC4, DES/3DES (ECB, CBC,
//! CTR), KASUMI F8, SNOW 3G UEA2, AES F8, ZUC EEA3, SHAKE128/256,
//! CMAC-3DES, KASUMI F9, SNOW 3G UIA2, GMAC (AES, Twofish), CBC-MAC
//! (AES, KASUMI: the spec leaves its padding open), ZUC EIA3, DSA.
//! `ccm(aes)` hands the device the nonce of Linux's 16-byte IV (7 to
//! 13 bytes; its length gives `L`), as SP 800-38C states CCM's
//! inputs; the spec does not say. ECDSA signatures are made
//! by the generic code: the device's are randomized, and the API pins
//! `ecdsa-nist-p256` signing to deterministic RFC 6979 — the device
//! verifies.
//!
//! Before registering, each advertised algorithm and key size is run
//! once on the device; one the device refuses (QEMU advertises SHA-1
//! but implements no HASH service) is reported as refused, not
//! registered. Requests the device cannot carry — larger than
//! `max_size` or the DMA limit, an HMAC key beyond `max_auth_key_len`
//! — run on the generic implementation instead.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::task::{Context, Poll, Waker};

use narf_crypto::api::{
    self as api, AeadImpl, AkcipherImpl, AlgInfo, CryptoError, CryptoFuture, Dir, HashImpl, Imp,
    Kind, SigImpl, SkcipherImpl, TestState,
};
use narf_lib::shared_alloc::SharedAllocScope;
use zeroize::Zeroizing;

use super::der;
use super::engine::Engine;
use super::proto::{
    aead, akcipher, cipher, hash, mac, AkPara, Op, Service, SessionPara, OP_AKCIPHER_DECRYPT,
    OP_AKCIPHER_ENCRYPT, OP_DECRYPT, OP_ENCRYPT,
};

/// Linux's `virtio_crypto` algorithm priority (`cra_priority = 150`).
pub const PRIORITY_VIRTIO: u32 = 150;

/// How long one probe request may take before the algorithm is
/// reported as refused.
const PROBE_TIMEOUT_MS: u64 = 2_000;

/// One algorithm this driver knows how to run.
#[derive(Copy, Clone, Debug)]
enum Spec {
    Cipher {
        name: &'static str,
        base: &'static str,
        algo: u32,
    },
    Hash {
        name: &'static str,
        algo: u32,
    },
    Hmac {
        name: &'static str,
        inner: &'static str,
        algo: u32,
    },
    Cmac {
        name: &'static str,
        base: &'static str,
        algo: u32,
    },
    Aead {
        name: &'static str,
        base: &'static str,
        algo: u32,
    },
    Rsa,
    Ecdsa,
}

const SPECS: &[Spec] = &[
    Spec::Cipher {
        name: "ecb(aes)",
        base: "ecb-aes",
        algo: cipher::AES_ECB,
    },
    Spec::Cipher {
        name: "cbc(aes)",
        base: "cbc-aes",
        algo: cipher::AES_CBC,
    },
    Spec::Cipher {
        name: "ctr(aes)",
        base: "ctr-aes",
        algo: cipher::AES_CTR,
    },
    Spec::Cipher {
        name: "xts(aes)",
        base: "xts-aes",
        algo: cipher::AES_XTS,
    },
    Spec::Hash {
        name: "md5",
        algo: hash::MD5,
    },
    Spec::Hash {
        name: "sha1",
        algo: hash::SHA1,
    },
    Spec::Hash {
        name: "sha224",
        algo: hash::SHA_224,
    },
    Spec::Hash {
        name: "sha256",
        algo: hash::SHA_256,
    },
    Spec::Hash {
        name: "sha384",
        algo: hash::SHA_384,
    },
    Spec::Hash {
        name: "sha512",
        algo: hash::SHA_512,
    },
    Spec::Hash {
        name: "sha3-224",
        algo: hash::SHA3_224,
    },
    Spec::Hash {
        name: "sha3-256",
        algo: hash::SHA3_256,
    },
    Spec::Hash {
        name: "sha3-384",
        algo: hash::SHA3_384,
    },
    Spec::Hash {
        name: "sha3-512",
        algo: hash::SHA3_512,
    },
    Spec::Hmac {
        name: "hmac(md5)",
        inner: "md5",
        algo: mac::HMAC_MD5,
    },
    Spec::Hmac {
        name: "hmac(sha1)",
        inner: "sha1",
        algo: mac::HMAC_SHA1,
    },
    Spec::Hmac {
        name: "hmac(sha224)",
        inner: "sha224",
        algo: mac::HMAC_SHA_224,
    },
    Spec::Hmac {
        name: "hmac(sha256)",
        inner: "sha256",
        algo: mac::HMAC_SHA_256,
    },
    Spec::Hmac {
        name: "hmac(sha384)",
        inner: "sha384",
        algo: mac::HMAC_SHA_384,
    },
    Spec::Hmac {
        name: "hmac(sha512)",
        inner: "sha512",
        algo: mac::HMAC_SHA_512,
    },
    Spec::Cmac {
        name: "cmac(aes)",
        base: "cmac-aes",
        algo: mac::CMAC_AES,
    },
    Spec::Cmac {
        name: "xcbc(aes)",
        base: "xcbc-aes",
        algo: mac::XCBC_AES,
    },
    Spec::Aead {
        name: "gcm(aes)",
        base: "gcm-aes",
        algo: aead::GCM,
    },
    Spec::Aead {
        name: "ccm(aes)",
        base: "ccm-aes",
        algo: aead::CCM,
    },
    Spec::Aead {
        name: "rfc7539(chacha20,poly1305)",
        base: "rfc7539-chacha20-poly1305",
        algo: aead::CHACHA20_POLY1305,
    },
    Spec::Rsa,
    Spec::Ecdsa,
];

/// Advertised algorithms with no NARF counterpart, by (service, algo).
const UNSUPPORTED: &[(Service, u32, &str)] = &[
    (Service::Cipher, cipher::ARC4, "arc4"),
    (Service::Cipher, cipher::DES_ECB, "ecb(des)"),
    (Service::Cipher, cipher::DES_CBC, "cbc(des)"),
    (Service::Cipher, cipher::DES3_ECB, "ecb(des3_ede)"),
    (Service::Cipher, cipher::DES3_CBC, "cbc(des3_ede)"),
    (Service::Cipher, cipher::DES3_CTR, "ctr(des3_ede)"),
    (Service::Cipher, cipher::KASUMI_F8, "kasumi-f8"),
    (Service::Cipher, cipher::SNOW3G_UEA2, "snow3g-uea2"),
    (Service::Cipher, cipher::AES_F8, "aes-f8"),
    (Service::Cipher, cipher::ZUC_EEA3, "zuc-eea3"),
    (Service::Hash, hash::SHA3_SHAKE128, "shake128"),
    (Service::Hash, hash::SHA3_SHAKE256, "shake256"),
    (Service::Mac, mac::CMAC_3DES, "cmac(des3_ede)"),
    (Service::Mac, mac::KASUMI_F9, "kasumi-f9"),
    (Service::Mac, mac::SNOW3G_UIA2, "snow3g-uia2"),
    (Service::Mac, mac::GMAC_AES, "gmac(aes)"),
    (Service::Mac, mac::GMAC_TWOFISH, "gmac(twofish)"),
    (Service::Mac, mac::CBCMAC_AES, "cbcmac(aes)"),
    (Service::Mac, mac::CBCMAC_KASUMI_F9, "cbcmac(kasumi)"),
    (Service::Mac, mac::ZUC_EIA3, "zuc-eia3"),
    (Service::Akcipher, akcipher::DSA, "dsa"),
];

impl Spec {
    fn name(&self) -> &'static str {
        match *self {
            Spec::Cipher { name, .. }
            | Spec::Hash { name, .. }
            | Spec::Hmac { name, .. }
            | Spec::Cmac { name, .. }
            | Spec::Aead { name, .. } => name,
            Spec::Rsa => "rsa",
            Spec::Ecdsa => "ecdsa-nist-p256",
        }
    }

    fn driver_base(&self) -> String {
        match *self {
            Spec::Cipher { base, .. } | Spec::Cmac { base, .. } | Spec::Aead { base, .. } => {
                String::from(base)
            }
            Spec::Hash { name, .. } => String::from(name),
            Spec::Hmac { inner, .. } => format!("hmac-{inner}"),
            Spec::Rsa => String::from("rsa"),
            Spec::Ecdsa => String::from("ecdsa-nist-p256"),
        }
    }

    fn kind(&self) -> Kind {
        match self {
            Spec::Cipher { .. } => Kind::Skcipher,
            Spec::Hash { .. } | Spec::Hmac { .. } | Spec::Cmac { .. } => Kind::Hash,
            Spec::Aead { .. } => Kind::Aead,
            Spec::Rsa => Kind::Akcipher,
            Spec::Ecdsa => Kind::Sig,
        }
    }

    fn service_algo(&self) -> (Service, u32) {
        match *self {
            Spec::Cipher { algo, .. } => (Service::Cipher, algo),
            Spec::Hash { algo, .. } => (Service::Hash, algo),
            Spec::Hmac { algo, .. } | Spec::Cmac { algo, .. } => (Service::Mac, algo),
            Spec::Aead { algo, .. } => (Service::Aead, algo),
            Spec::Rsa => (Service::Akcipher, akcipher::RSA),
            Spec::Ecdsa => (Service::Akcipher, akcipher::ECDSA),
        }
    }
}

/// The tested generic (priority 100) implementation of `name`.
pub fn generic_info(name: &str, kind: Kind) -> Option<AlgInfo> {
    api::list()
        .into_iter()
        .find(|r| {
            r.info.name == name
                && r.info.kind == kind
                && r.info.priority == api::PRIORITY_GENERIC
                && r.state == TestState::Passed
        })
        .map(|r| r.info)
}

/// What [`register_algs`] did.
#[derive(Clone, Debug, Default)]
pub struct Registration {
    /// Driver-name suffix (`virtio`, `virtio1`, …).
    pub suffix: String,
    /// Registered and self-tested: `(name, driver)`.
    pub registered: Vec<(String, String)>,
    /// Handed to the registry but not selectable: `(driver, error)`.
    /// `SelfTest` entries stay registered (marked failed) until
    /// [`unregister_algs`]; `Duplicate` means the registry refused the
    /// registration (a driver name already taken, or a name with no
    /// self-test vectors).
    pub failed: Vec<(String, CryptoError)>,
    /// Advertised, but the device refused every probe request.
    pub refused: Vec<&'static str>,
    /// Advertised, with no NARF counterpart: not registered.
    pub unsupported: Vec<&'static str>,
}

impl Registration {
    /// Driver names this registration put in the registry.
    fn owned(&self) -> impl Iterator<Item = &str> {
        self.registered.iter().map(|(_, d)| d.as_str()).chain(
            self.failed
                .iter()
                .filter(|(_, e)| *e == CryptoError::SelfTest)
                .map(|(d, _)| d.as_str()),
        )
    }

    /// The driver registered for algorithm `name`, if any.
    pub fn driver_for(&self, name: &str) -> Option<&str> {
        self.registered
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, d)| d.as_str())
    }
}

/// Poll `fut` with no executor until it resolves or `ms` pass.
pub fn block_for<F: Future>(fut: F, ms: u64) -> Option<F::Output> {
    let mut fut = core::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    let deadline = narf_time::Deadline::after_ms(ms);
    loop {
        if let Poll::Ready(r) = fut.as_mut().poll(&mut cx) {
            return Some(r);
        }
        if deadline.expired() {
            return None;
        }
        core::hint::spin_loop();
    }
}

fn probe_key(n: usize) -> Zeroizing<Vec<u8>> {
    // Distinct halves (XTS refuses equal ones).
    Zeroizing::new(
        (0..n)
            .map(|i| (i as u8).wrapping_mul(29).wrapping_add(1))
            .collect(),
    )
}

/// Run one small request of `spec` with a `key_len`-byte key; whether
/// the device completed it.
fn probe(eng: &Engine, spec: &Spec, key_len: usize, iv_len: usize, out: usize) -> bool {
    let key = probe_key(key_len);
    let iv = vec![0u8; iv_len];
    let src = [0x5au8; 32];
    let fut = async {
        match *spec {
            Spec::Cipher { algo, .. } => {
                let para = SessionPara::Cipher {
                    algo,
                    op: OP_ENCRYPT,
                };
                let op = Op::Cipher {
                    algo,
                    encrypt: true,
                    iv: &iv,
                    src: &src[..16],
                };
                eng.run(&para, &key, &op).await.is_ok()
            }
            Spec::Hash { algo, .. } => {
                let para = SessionPara::Hash {
                    algo,
                    result_len: out as u32,
                };
                let op = Op::Hash {
                    algo,
                    src: &src[..3],
                    result_len: out as u32,
                };
                eng.run(&para, &[], &op).await.is_ok()
            }
            Spec::Hmac { algo, .. } | Spec::Cmac { algo, .. } => {
                let para = SessionPara::Mac {
                    algo,
                    result_len: out as u32,
                };
                let op = Op::Mac {
                    algo,
                    src: &src[..3],
                    result_len: out as u32,
                };
                eng.run(&para, &key, &op).await.is_ok()
            }
            Spec::Aead { algo, .. } => {
                // Linux's CCM IV: `L - 1`, then the nonce (`L` = 2).
                let mut civ = iv.clone();
                if let Some(b) = civ.first_mut() {
                    *b = 1;
                }
                let Ok(iv) = device_iv(algo, &civ) else {
                    return false;
                };
                let para = SessionPara::Aead {
                    algo,
                    tag_len: 16,
                    aad_len: 0,
                    op: OP_ENCRYPT,
                };
                let op = Op::Aead {
                    algo,
                    encrypt: true,
                    iv,
                    aad: &[],
                    src: &src[..16],
                    tag_len: 16,
                };
                eng.run(&para, &key, &op).await.is_ok()
            }
            Spec::Rsa | Spec::Ecdsa => true,
        }
    };
    block_for(fut, PROBE_TIMEOUT_MS).unwrap_or(false)
}

/// The implementation and description of `spec` on `eng`, or why not.
enum Built {
    Ok(AlgInfo, Imp),
    Refused,
    /// No generic counterpart to take sizes from (and fall back to).
    NoGeneric,
}

fn build(eng: &Arc<Engine>, spec: &Spec, suffix: &str) -> Built {
    let cfg = &eng.cfg;
    let driver = format!("{}-{suffix}", spec.driver_base());
    let mk = |g: &AlgInfo, key_sizes: Vec<usize>| AlgInfo {
        name: String::from(spec.name()),
        driver: driver.clone(),
        priority: PRIORITY_VIRTIO,
        kind: spec.kind(),
        block_size: g.block_size,
        out_size: g.out_size,
        iv_size: g.iv_size,
        key_sizes,
        offload: true,
    };
    // The key sizes the device takes, of those the generic code takes.
    let sizes = |g: &AlgInfo, max: u32| -> Vec<usize> {
        g.key_sizes
            .iter()
            .copied()
            .filter(|&k| k as u64 <= max as u64)
            .filter(|&k| probe(eng, spec, k, g.iv_size, g.out_size))
            .collect()
    };
    match *spec {
        Spec::Cipher { name, algo, .. } => {
            let Some(g) = generic_info(name, Kind::Skcipher) else {
                return Built::NoGeneric;
            };
            let ks = sizes(&g, cfg.max_cipher_key_len);
            if ks.is_empty() {
                return Built::Refused;
            }
            let imp = Arc::new(VSkcipher {
                eng: Arc::clone(eng),
                algo,
                block: g.block_size,
                stealing: name.starts_with("xts("),
                generic: g.driver.clone(),
            });
            Built::Ok(mk(&g, ks), Imp::Skcipher(imp))
        }
        Spec::Hash { name, algo } => {
            let Some(g) = generic_info(name, Kind::Hash) else {
                return Built::NoGeneric;
            };
            if !probe(eng, spec, 0, 0, g.out_size) {
                return Built::Refused;
            }
            let imp = Arc::new(VHash {
                eng: Arc::clone(eng),
                algo,
                out: g.out_size,
                generic: g.driver.clone(),
            });
            Built::Ok(mk(&g, Vec::new()), Imp::Hash(imp))
        }
        Spec::Hmac { inner, algo, .. } => {
            let Some(g) = generic_info(inner, Kind::Hash) else {
                return Built::NoGeneric;
            };
            let probe_len = 16.min(cfg.max_auth_key_len as usize);
            if !probe(eng, spec, probe_len, 0, g.out_size) {
                return Built::Refused;
            }
            let imp = Arc::new(VHmac {
                eng: Arc::clone(eng),
                algo,
                out: g.out_size,
                block: g.block_size,
                inner: g.driver.clone(),
            });
            Built::Ok(mk(&g, Vec::new()), Imp::Hash(imp))
        }
        Spec::Cmac { name, algo, .. } => {
            let Some(g) = generic_info(name, Kind::Hash) else {
                return Built::NoGeneric;
            };
            let ks = sizes(&g, cfg.max_auth_key_len);
            if ks.is_empty() {
                return Built::Refused;
            }
            let imp = Arc::new(VCmac {
                eng: Arc::clone(eng),
                algo,
                out: g.out_size,
                generic: g.driver.clone(),
            });
            Built::Ok(mk(&g, ks), Imp::Hash(imp))
        }
        Spec::Aead { name, algo, .. } => {
            let Some(g) = generic_info(name, Kind::Aead) else {
                return Built::NoGeneric;
            };
            let ks = sizes(&g, cfg.max_cipher_key_len);
            if ks.is_empty() {
                return Built::Refused;
            }
            let imp = Arc::new(VAead {
                eng: Arc::clone(eng),
                algo,
                generic: g.driver.clone(),
            });
            Built::Ok(mk(&g, ks), Imp::Aead(imp))
        }
        Spec::Rsa => {
            // Raw RSA's sizes follow the key (`rsa-generic` declares
            // none either); describe it as Linux's virtio `rsa`.
            let info = AlgInfo {
                name: String::from("rsa"),
                driver,
                priority: PRIORITY_VIRTIO,
                kind: Kind::Akcipher,
                block_size: 1,
                out_size: 0,
                iv_size: 0,
                key_sizes: Vec::new(),
                offload: true,
            };
            Built::Ok(
                info,
                Imp::Akcipher(Arc::new(VRsa {
                    eng: Arc::clone(eng),
                })),
            )
        }
        Spec::Ecdsa => {
            let Some(g) = generic_info("ecdsa-nist-p256", Kind::Sig) else {
                return Built::NoGeneric;
            };
            // Signing is the generic code's; offer it when that build can.
            let can_sign = api::alloc_sig_driver(&g.driver).is_ok_and(|mut t| {
                t.set_priv_key(&[1u8; 32]).is_ok() && t.sign_sync(&[0u8; 32]).is_ok()
            });
            let imp = Arc::new(VEcdsa {
                eng: Arc::clone(eng),
                generic: g.driver.clone(),
                can_sign,
            });
            Built::Ok(mk(&g, Vec::new()), Imp::Sig(imp))
        }
    }
}

/// Register every algorithm `eng`'s device advertises and the crypto
/// API can name, with driver names ending in `-{suffix}`.
pub fn register_algs(eng: &Arc<Engine>, suffix: &str) -> Registration {
    // The registry's users run in every domain, and each drops what it drops
    // in its own.
    let _shared = SharedAllocScope::enter();
    let mut reg = Registration {
        suffix: String::from(suffix),
        ..Registration::default()
    };
    for &(service, algo, name) in UNSUPPORTED {
        if eng.cfg.has(service, algo) {
            reg.unsupported.push(name);
        }
    }
    let mut built = Vec::new();
    for spec in SPECS {
        let (service, algo) = spec.service_algo();
        if !eng.cfg.has(service, algo) {
            continue;
        }
        match build(eng, spec, suffix) {
            Built::Ok(info, imp) => built.push((info, imp)),
            Built::Refused => reg.refused.push(spec.name()),
            Built::NoGeneric => reg.unsupported.push(spec.name()),
        }
    }
    // Probe sessions are not worth keeping.
    let _ = block_for(eng.flush_sessions(), PROBE_TIMEOUT_MS);
    for (info, imp) in built {
        let name = info.name.clone();
        let driver = info.driver.clone();
        match api::register(info, imp) {
            Ok(()) => reg.registered.push((name, driver)),
            Err(e) => reg.failed.push((driver, e)),
        }
    }
    reg
}

/// Remove what [`register_algs`] registered, and any `hmac(...)`
/// template instance built over one of its hashes.
pub fn unregister_algs(reg: &Registration) {
    for driver in reg.owned() {
        api::unregister(driver);
        api::unregister(&format!("hmac({driver})"));
    }
}

// ── implementations ────────────────────────────────────────────────

fn boxed<F>(f: F) -> CryptoFuture
where
    F: Future<Output = Result<Vec<u8>, CryptoError>> + Send + 'static,
{
    Box::pin(f)
}

fn take(mut v: Zeroizing<Vec<u8>>) -> Vec<u8> {
    core::mem::take(&mut *v)
}

/// `skcipher` over the CIPHER service.
struct VSkcipher {
    eng: Arc<Engine>,
    algo: u32,
    block: usize,
    /// XTS: ciphertext stealing, any length from one block.
    stealing: bool,
    generic: String,
}

impl SkcipherImpl for VSkcipher {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        if self.stealing && data.len() < self.block
            || !self.stealing && self.block > 1 && data.len() % self.block != 0
        {
            return api::ready(Err(CryptoError::BadLength));
        }
        if data.is_empty() {
            return api::ready(Ok(Vec::new()));
        }
        let encrypt = dir == Dir::Encrypt;
        let probe = Op::Cipher {
            algo: self.algo,
            encrypt,
            iv,
            src: &data,
        };
        if !self.eng.fits(&probe, key.len()) {
            return soft_skcipher(&self.generic, key, iv, data, dir);
        }
        let (eng, algo) = (Arc::clone(&self.eng), self.algo);
        let key = Zeroizing::new(key.to_vec());
        let iv = iv.to_vec();
        boxed(async move {
            let para = SessionPara::Cipher {
                algo,
                op: if encrypt { OP_ENCRYPT } else { OP_DECRYPT },
            };
            let op = Op::Cipher {
                algo,
                encrypt,
                iv: &iv,
                src: &data,
            };
            let (out, _) = eng
                .run(&para, &key, &op)
                .await
                .map_err(|e| e.to_crypto(false))?;
            Ok(take(out))
        })
    }
}

fn soft_skcipher(generic: &str, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
    let mut tfm = match api::alloc_skcipher_driver(generic) {
        Ok(t) => t,
        Err(e) => return api::ready(Err(e)),
    };
    if let Err(e) = tfm.setkey(key) {
        return api::ready(Err(e));
    }
    match dir {
        Dir::Encrypt => tfm.encrypt(iv, data),
        Dir::Decrypt => tfm.decrypt(iv, data),
    }
}

/// `ahash` over the HASH service.
struct VHash {
    eng: Arc<Engine>,
    algo: u32,
    out: usize,
    generic: String,
}

impl HashImpl for VHash {
    fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let (algo, out) = (self.algo, self.out as u32);
        let probe = Op::Hash {
            algo,
            src: &data,
            result_len: out,
        };
        if !self.eng.fits(&probe, 0) {
            return match api::alloc_hash_driver(&self.generic) {
                Ok(t) => t.digest(data),
                Err(e) => api::ready(Err(e)),
            };
        }
        let eng = Arc::clone(&self.eng);
        boxed(async move {
            let para = SessionPara::Hash {
                algo,
                result_len: out,
            };
            let op = Op::Hash {
                algo,
                src: &data,
                result_len: out,
            };
            let (d, _) = eng
                .run(&para, &[], &op)
                .await
                .map_err(|e| e.to_crypto(false))?;
            Ok(take(d))
        })
    }
}

/// HMAC in software over the generic hash `inner` (RFC 2104), for keys
/// and lengths the device cannot take.
pub async fn soft_hmac(
    inner: String,
    block: usize,
    key: Zeroizing<Vec<u8>>,
    data: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    let h = api::alloc_hash_driver(&inner)?;
    let mut k0 = Zeroizing::new(vec![0u8; block]);
    if key.len() > block {
        let kh = h.digest(key.to_vec()).await?;
        k0[..kh.len()].copy_from_slice(&kh);
    } else {
        k0[..key.len()].copy_from_slice(&key);
    }
    let mut ipad = Zeroizing::new(Vec::with_capacity(block + data.len()));
    ipad.extend(k0.iter().map(|b| b ^ 0x36));
    ipad.extend_from_slice(&data);
    let ih = h.digest(core::mem::take(&mut *ipad)).await?;
    let mut opad = Zeroizing::new(Vec::with_capacity(block + ih.len()));
    opad.extend(k0.iter().map(|b| b ^ 0x5c));
    opad.extend_from_slice(&ih);
    h.digest(core::mem::take(&mut *opad)).await
}

/// `hmac(...)` over the MAC service.
struct VHmac {
    eng: Arc<Engine>,
    algo: u32,
    out: usize,
    block: usize,
    /// The generic inner hash's driver.
    inner: String,
}

impl HashImpl for VHmac {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let (eng, algo, out, block) = (
            Arc::clone(&self.eng),
            self.algo,
            self.out as u32,
            self.block,
        );
        let inner = self.inner.clone();
        let key = Zeroizing::new(key.to_vec());
        boxed(async move {
            // RFC 2104 §2: a key longer than the block is hashed first;
            // doing it here keeps long keys within max_auth_key_len.
            let key = if key.len() > block {
                let h = api::alloc_hash_driver(&inner)?;
                Zeroizing::new(h.digest(key.to_vec()).await?)
            } else {
                key
            };
            let op = Op::Mac {
                algo,
                src: &data,
                result_len: out,
            };
            if key.len() > eng.cfg.max_auth_key_len as usize || !eng.fits(&op, key.len()) {
                return soft_hmac(inner, block, key, data).await;
            }
            let para = SessionPara::Mac {
                algo,
                result_len: out,
            };
            let (d, _) = eng
                .run(&para, &key, &op)
                .await
                .map_err(|e| e.to_crypto(false))?;
            Ok(take(d))
        })
    }
}

/// `cmac(aes)` over the MAC service.
struct VCmac {
    eng: Arc<Engine>,
    algo: u32,
    out: usize,
    generic: String,
}

impl HashImpl for VCmac {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let (algo, out) = (self.algo, self.out as u32);
        let probe = Op::Mac {
            algo,
            src: &data,
            result_len: out,
        };
        if !self.eng.fits(&probe, key.len()) {
            let mut t = match api::alloc_hash_driver(&self.generic) {
                Ok(t) => t,
                Err(e) => return api::ready(Err(e)),
            };
            if let Err(e) = t.setkey(key) {
                return api::ready(Err(e));
            }
            return t.digest(data);
        }
        let eng = Arc::clone(&self.eng);
        let key = Zeroizing::new(key.to_vec());
        boxed(async move {
            let para = SessionPara::Mac {
                algo,
                result_len: out,
            };
            let op = Op::Mac {
                algo,
                src: &data,
                result_len: out,
            };
            let (d, _) = eng
                .run(&para, &key, &op)
                .await
                .map_err(|e| e.to_crypto(false))?;
            Ok(take(d))
        })
    }
}

/// `aead` over the AEAD service.
struct VAead {
    eng: Arc<Engine>,
    algo: u32,
    generic: String,
}

/// The IV the device takes for `nonce`, the crypto API's IV: the same
/// bytes, except for CCM, whose API IV is Linux's (`L - 1`, the nonce,
/// counter bytes) and whose device IV is the nonce alone.
fn device_iv(algo: u32, nonce: &[u8]) -> Result<&[u8], CryptoError> {
    if algo != aead::CCM {
        return Ok(nonce);
    }
    match nonce.first() {
        Some(&l1 @ 1..=7) if nonce.len() == 16 => Ok(&nonce[1..15 - l1 as usize]),
        _ => Err(CryptoError::BadIv),
    }
}

impl AeadImpl for VAead {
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
            return api::ready(Err(CryptoError::BadLength));
        }
        let encrypt = dir == Dir::Encrypt;
        if !encrypt && data.len() < tag_len {
            return api::ready(Err(CryptoError::BadLength));
        }
        let algo = self.algo;
        let iv = match device_iv(algo, nonce) {
            Ok(iv) => iv,
            Err(e) => return api::ready(Err(e)),
        };
        // CCM encodes the message length in `L` = 15 - nonce bytes.
        if algo == aead::CCM {
            let body = if encrypt {
                data.len()
            } else {
                data.len() - tag_len
            };
            let l = 15 - iv.len();
            if l < 8 && (body as u64) >> (8 * l) != 0 {
                return api::ready(Err(CryptoError::BadLength));
            }
        }
        let probe = Op::Aead {
            algo,
            encrypt,
            iv,
            aad: &aad,
            src: &data,
            tag_len: tag_len as u32,
        };
        if !self.eng.fits(&probe, key.len()) {
            let mut t = match api::alloc_aead_driver(&self.generic) {
                Ok(t) => t,
                Err(e) => return api::ready(Err(e)),
            };
            if let Err(e) = t.setkey(key).and_then(|()| t.set_tag_len(tag_len)) {
                return api::ready(Err(e));
            }
            return match dir {
                Dir::Encrypt => t.seal(nonce, aad, data),
                Dir::Decrypt => t.open(nonce, aad, data),
            };
        }
        let eng = Arc::clone(&self.eng);
        let key = Zeroizing::new(key.to_vec());
        let nonce = iv.to_vec();
        boxed(async move {
            let para = SessionPara::Aead {
                algo,
                tag_len: tag_len as u32,
                aad_len: aad.len() as u32,
                op: if encrypt { OP_ENCRYPT } else { OP_DECRYPT },
            };
            let op = Op::Aead {
                algo,
                encrypt,
                iv: &nonce,
                aad: &aad,
                src: &data,
                tag_len: tag_len as u32,
            };
            let (out, _) = eng
                .run(&para, &key, &op)
                .await
                .map_err(|e| e.to_crypto(false))?;
            Ok(take(out))
        })
    }

    fn tag_ok(&self, tag_len: usize) -> bool {
        match self.algo {
            aead::GCM => matches!(tag_len, 4 | 8 | 12..=16),
            aead::CCM => matches!(tag_len, 4 | 6 | 8 | 10 | 12 | 14 | 16),
            _ => tag_len == 16,
        }
    }
}

/// Raw RSA over the AKCIPHER service (Linux `virtio-crypto-rsa`).
struct VRsa {
    eng: Arc<Engine>,
}

impl VRsa {
    fn run(&self, key: &[u8], data: Vec<u8>, private: bool) -> CryptoFuture {
        let Some(k) = der::rsa_modulus_len(key, private) else {
            return api::ready(Err(CryptoError::BadKey));
        };
        // Leading zeros are not part of the number; the device takes
        // the input padded to the modulus length (Linux pads with
        // leading zeros too).
        let skip = data.len().saturating_sub(k);
        if data[..skip].iter().any(|&b| b != 0) {
            return api::ready(Err(CryptoError::BadLength));
        }
        let mut src = vec![0u8; k];
        src[k - (data.len() - skip)..].copy_from_slice(&data[skip..]);
        let eng = Arc::clone(&self.eng);
        let key = Zeroizing::new(key.to_vec());
        let src = Zeroizing::new(src);
        boxed(async move {
            let para = SessionPara::Akcipher {
                algo: akcipher::RSA,
                key_type: if private {
                    akcipher::KEY_TYPE_PRIVATE
                } else {
                    akcipher::KEY_TYPE_PUBLIC
                },
                para: AkPara::Rsa {
                    padding: akcipher::RSA_RAW_PADDING,
                    hash: akcipher::RSA_NO_HASH,
                },
            };
            let op = Op::Akcipher {
                algo: akcipher::RSA,
                opcode: if private {
                    OP_AKCIPHER_DECRYPT
                } else {
                    OP_AKCIPHER_ENCRYPT
                },
                src: &src,
                dst_len: k as u32,
            };
            let (out, used) = eng
                .run(&para, &key, &op)
                .await
                .map_err(|e| e.to_crypto(false))?;
            // A device may write fewer than `k` bytes (the used length
            // counts them plus the status byte): left-pad to `k`, the
            // length raw RSA's output always has.
            let n = (used as usize).saturating_sub(1);
            if n == 0 || n >= k {
                return Ok(take(out));
            }
            let mut r = vec![0u8; k];
            r[k - n..].copy_from_slice(&out[..n]);
            Ok(r)
        })
    }
}

impl AkcipherImpl for VRsa {
    fn encrypt(&self, pk: &[u8], data: Vec<u8>) -> CryptoFuture {
        self.run(pk, data, false)
    }

    fn decrypt(&self, sk: &[u8], data: Vec<u8>) -> CryptoFuture {
        self.run(sk, data, true)
    }
}

/// `ecdsa-nist-p256` verification over the AKCIPHER service; key
/// derivation and signing on the generic implementation.
struct VEcdsa {
    eng: Arc<Engine>,
    generic: String,
    can_sign: bool,
}

impl SigImpl for VEcdsa {
    fn public_key(&self, sk: &[u8]) -> CryptoFuture {
        let pk = api::alloc_sig_driver(&self.generic).and_then(|mut t| {
            t.set_priv_key(sk)?;
            t.public_key()
                .map(<[u8]>::to_vec)
                .ok_or(CryptoError::BadKey)
        });
        api::ready(pk)
    }

    fn sign(&self, sk: &[u8], msg: Vec<u8>, ctx: &[u8], rnd: &[u8]) -> CryptoFuture {
        let mut t = match api::alloc_sig_driver(&self.generic) {
            Ok(t) => t,
            Err(e) => return api::ready(Err(e)),
        };
        if let Err(e) = t.set_priv_key(sk) {
            return api::ready(Err(e));
        }
        t.sign_with(msg, ctx, rnd)
    }

    fn verify(&self, pk: &[u8], msg: Vec<u8>, ctx: &[u8], sig: Vec<u8>) -> CryptoFuture {
        if !ctx.is_empty() {
            return api::ready(Err(CryptoError::BadLength));
        }
        // As the generic code: a 32-byte digest and a 64-byte r ‖ s.
        if msg.len() != 32 || sig.len() != 64 {
            return api::ready(Err(CryptoError::Auth));
        }
        if pk.len() != 65 || pk[0] != 0x04 {
            return api::ready(Err(CryptoError::BadKey));
        }
        let Some(der_sig) = der::ecdsa_sig_der(&sig) else {
            return api::ready(Err(CryptoError::Auth));
        };
        let eng = Arc::clone(&self.eng);
        let key = pk.to_vec();
        boxed(async move {
            let para = SessionPara::Akcipher {
                algo: akcipher::ECDSA,
                key_type: akcipher::KEY_TYPE_PUBLIC,
                para: AkPara::Ecdsa {
                    curve: akcipher::CURVE_NIST_P256,
                },
            };
            let op = Op::AkVerify {
                algo: akcipher::ECDSA,
                sig: &der_sig,
                digest: &msg,
            };
            eng.run(&para, &key, &op)
                .await
                .map_err(|e| e.to_crypto(true))?;
            Ok(Vec::new())
        })
    }

    fn rnd_len(&self) -> usize {
        0
    }

    fn can_sign(&self) -> bool {
        self.can_sign
    }
}
