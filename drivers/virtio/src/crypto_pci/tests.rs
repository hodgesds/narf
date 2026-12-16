// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/crypto/virtio/virtio_crypto_core.c,
// drivers/crypto/virtio/virtio_crypto_skcipher_algs.c.
// Linux kernel credits: see LICENSES.md.

//! virtio-crypto smokes (`drivers/virtio/crypto`).
//!
//! Two halves. The `model` smokes run everywhere: they drive the engine
//! and the registered algorithms against the software device model
//! ([`super::model`]) in each request format — legacy, REVISION_1
//! sessions, stateless — and through the paths QEMU cannot reach
//! (HASH, MAC, AEAD, AKCIPHER, `INVSESS`, `NOSPC`, held requests,
//! `max_size` fallback). The `pci` smokes need the kernel-test QEMU
//! device (`cargo narf` adds `virtio-crypto-pci` on the builtin backend)
//! and skip without it: probe and configuration, session lifecycle, the
//! registered algorithms' self-tests and fuzzing against the generic
//! code, concurrent requests, device error statuses, and teardown with
//! requests in flight followed by a re-probe.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::Ordering;
use core::task::{Context, Poll, Waker};

use narf_crypto::api::{self as api, CryptoError, Dir, Kind, TestState};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use super::algs::{block_for, register_algs, unregister_algs, Registration};
use super::der;
use super::device::negotiate;
use super::engine::{EngError, Engine, Transport, XportError, MAX_CACHED_SESSIONS};
use super::model::{Model, ModelSpec};
use super::proto::{
    self, aead, akcipher, cipher, hash, mac, Config, Format, Mode, Op, Service, SessionPara,
    Status, OP_DECRYPT, OP_ENCRYPT,
};
use super::{attach, devices, remove, CryptoDevice, VIRTIO_CRYPTO_PCI_DEVICE, VIRTIO_PCI_VENDOR};

type BoxFut<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Wait (no executor) for `fut`, up to 10 s.
fn wait<F: Future>(fut: F) -> Option<F::Output> {
    block_for(fut, 10_000)
}

/// Poll every future once, round-robin, until all resolve or `ms` pass;
/// `sample` runs between rounds. Results in input order.
fn drive_all<T>(mut futs: Vec<BoxFut<T>>, ms: u64, mut sample: impl FnMut()) -> Option<Vec<T>> {
    let mut cx = Context::from_waker(Waker::noop());
    let mut out: Vec<Option<T>> = futs.iter().map(|_| None).collect();
    let deadline = narf_time::Deadline::after_ms(ms);
    loop {
        let mut pending = 0;
        for (i, f) in futs.iter_mut().enumerate() {
            if out[i].is_some() {
                continue;
            }
            match f.as_mut().poll(&mut cx) {
                Poll::Ready(v) => out[i] = Some(v),
                Poll::Pending => pending += 1,
            }
        }
        sample();
        if pending == 0 {
            return out.into_iter().collect();
        }
        if deadline.expired() {
            return None;
        }
        core::hint::spin_loop();
    }
}

fn model_engine(spec: ModelSpec) -> (Arc<Model>, Arc<Engine>) {
    let cfg = spec.cfg;
    let model = Model::new(spec);
    let xport: Arc<dyn Transport> = model.clone();
    let eng = Engine::new(xport, cfg, model.format());
    (model, eng)
}

fn cbc_enc() -> SessionPara {
    SessionPara::Cipher {
        algo: cipher::AES_CBC,
        op: OP_ENCRYPT,
    }
}

fn cbc_op<'a>(iv: &'a [u8], src: &'a [u8]) -> Op<'a> {
    Op::Cipher {
        algo: cipher::AES_CBC,
        encrypt: true,
        iv,
        src,
    }
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// `cbc(aes)` encryption by the generic implementation.
fn generic_cbc(key: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let g = super::algs::generic_info("cbc(aes)", Kind::Skcipher)?;
    let mut t = api::alloc_skcipher_driver(&g.driver).ok()?;
    t.setkey(key).ok()?;
    t.encrypt_sync(iv, data).ok()
}

/// The names `ModelSpec::full` makes the driver register (besides
/// `rsa`, which waits for the generic RSA and its vectors).
const MODEL_NAMES: &[&str] = &[
    "ecb(aes)",
    "cbc(aes)",
    "ctr(aes)",
    "xts(aes)",
    "md5",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha3-224",
    "sha3-256",
    "sha3-384",
    "sha3-512",
    "hmac(md5)",
    "hmac(sha1)",
    "hmac(sha224)",
    "hmac(sha256)",
    "hmac(sha384)",
    "hmac(sha512)",
    "cmac(aes)",
    "xcbc(aes)",
    "gcm(aes)",
    "ccm(aes)",
    "rfc7539(chacha20,poly1305)",
    "ecdsa-nist-p256",
];

/// A failure message naming what failed. The smoke harness carries
/// `&'static str`, so the formatted text is leaked; it is printed on the
/// console too.
fn fail_msg(text: String) -> &'static str {
    use core::fmt::Write as _;
    let _ = writeln!(narf_console::Writer, "virtio-crypto test: {text}");
    alloc::boxed::Box::leak(text.into_boxed_str())
}

/// xorshift64* for [`diff_fuzz`]; seeded from the driver name, so a
/// failure repeats.
struct Rng(u64);

impl Rng {
    fn new(seed: &str) -> Self {
        let h = seed.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        });
        Rng(h | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Lengths around block and page edges, as the crypto API's fuzzer
/// picks them.
const EDGES: &[usize] = &[
    0, 1, 3, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 112, 127, 128, 129, 191, 192, 255, 256,
    257, 383, 384, 511, 512, 513, 1023, 1024, 1025, 2047, 4095, 4096, 4097,
];

fn pick_len(rng: &mut Rng, min: usize, step: usize) -> usize {
    let raw = if rng.below(2) == 0 {
        EDGES[rng.below(EDGES.len())]
    } else {
        rng.below(4200)
    };
    let raw = raw.max(min);
    if step > 1 {
        (raw / step).max(1) * step
    } else {
        raw
    }
}

/// How a result reads in a failure message.
fn show(r: &Result<Vec<u8>, CryptoError>, other: &Result<Vec<u8>, CryptoError>) -> String {
    match (r, other) {
        (Ok(a), Ok(b)) => match a.iter().zip(b.iter()).position(|(x, y)| x != y) {
            Some(at) => alloc::format!("{} bytes, first difference at byte {at}", a.len()),
            None => alloc::format!("{} bytes", a.len()),
        },
        (Ok(a), Err(_)) => alloc::format!("{} bytes", a.len()),
        (Err(e), _) => alloc::format!("{e:?}"),
    }
}

/// Compare the registered `driver` with `reference` on `iters` requests
/// made the way the crypto API's fuzzer makes them; on a mismatch, say
/// which algorithm, iteration, direction and sizes.
fn diff_fuzz(driver: &str, reference: &str, iters: usize) -> Result<(), String> {
    let Some(info) = api::list()
        .into_iter()
        .map(|r| r.info)
        .find(|i| i.driver == driver)
    else {
        return Err(alloc::format!("{driver}: not registered"));
    };
    let name = &info.name;
    let mut rng = Rng::new(driver);
    let pick_key = |rng: &mut Rng| -> Vec<u8> {
        if !info.key_sizes.is_empty() {
            let n = info.key_sizes[rng.below(info.key_sizes.len())];
            rng.bytes(n)
        } else if name.starts_with("hmac(") {
            let n = rng.below(2 * info.block_size + 8);
            rng.bytes(n)
        } else {
            Vec::new()
        }
    };
    let bad =
        |i: usize, what: String| Err(alloc::format!("{name} ({driver}), iteration {i}: {what}"));
    match info.kind {
        Kind::Skcipher => {
            let (Ok(mut a), Ok(mut b)) = (
                api::alloc_skcipher_driver(driver),
                api::alloc_skcipher_driver(reference),
            ) else {
                return Err(alloc::format!(
                    "{name}: cannot allocate {driver} or {reference}"
                ));
            };
            let stealing = name.starts_with("xts(");
            let (min, step) = if info.block_size > 1 && stealing {
                (info.block_size, 1)
            } else if info.block_size > 1 {
                (info.block_size, info.block_size)
            } else {
                (0, 1)
            };
            for i in 0..iters {
                let key = pick_key(&mut rng);
                let mut iv = rng.bytes(info.iv_size);
                if rng.below(4) == 0 {
                    let tail = iv.len().min(8);
                    let at = iv.len() - tail;
                    iv[at..].iter_mut().for_each(|x| *x = 0xff);
                }
                let n = pick_len(&mut rng, min, step);
                let data = rng.bytes(n);
                let enc = rng.below(2) == 0;
                if a.setkey(&key).is_err() || b.setkey(&key).is_err() {
                    return bad(i, alloc::format!("setkey of {} bytes refused", key.len()));
                }
                let (x, y) = if enc {
                    (a.encrypt_sync(&iv, &data), b.encrypt_sync(&iv, &data))
                } else {
                    (a.decrypt_sync(&iv, &data), b.decrypt_sync(&iv, &data))
                };
                if x.is_err() || x != y {
                    let dir = if enc { "encrypt" } else { "decrypt" };
                    return bad(
                        i,
                        alloc::format!(
                            "{dir}, key {} bytes, {n} bytes: driver {}, reference {}",
                            key.len(),
                            show(&x, &y),
                            show(&y, &x)
                        ),
                    );
                }
            }
        }
        Kind::Hash => {
            let (Ok(mut a), Ok(mut b)) = (
                api::alloc_hash_driver(driver),
                api::alloc_hash_driver(reference),
            ) else {
                return Err(alloc::format!(
                    "{name}: cannot allocate {driver} or {reference}"
                ));
            };
            let keyed = !info.key_sizes.is_empty() || name.starts_with("hmac(");
            for i in 0..iters {
                let key = pick_key(&mut rng);
                let n = pick_len(&mut rng, 0, 1);
                let data = rng.bytes(n);
                if keyed && (a.setkey(&key).is_err() || b.setkey(&key).is_err()) {
                    return bad(i, alloc::format!("setkey of {} bytes refused", key.len()));
                }
                let (x, y) = (a.digest_sync(&data), b.digest_sync(&data));
                if x.is_err() || x != y {
                    return bad(
                        i,
                        alloc::format!(
                            "digest, key {} bytes, {n} bytes: driver {}, reference {}",
                            key.len(),
                            show(&x, &y),
                            show(&y, &x)
                        ),
                    );
                }
            }
        }
        Kind::Aead => {
            let (Ok(mut a), Ok(mut b)) = (
                api::alloc_aead_driver(driver),
                api::alloc_aead_driver(reference),
            ) else {
                return Err(alloc::format!(
                    "{name}: cannot allocate {driver} or {reference}"
                ));
            };
            for i in 0..iters {
                let key = pick_key(&mut rng);
                let mut nonce = rng.bytes(info.iv_size);
                if name.starts_with("ccm(") {
                    if let Some(l) = nonce.first_mut() {
                        *l = 1 + rng.below(7) as u8;
                    }
                }
                let alen = if rng.below(3) == 0 {
                    pick_len(&mut rng, 0, 1)
                } else {
                    rng.below(48)
                };
                let aad = rng.bytes(alen);
                let n = pick_len(&mut rng, 0, 1);
                let data = rng.bytes(n);
                if a.setkey(&key).is_err()
                    || b.setkey(&key).is_err()
                    || a.set_tag_len(info.out_size).is_err()
                    || b.set_tag_len(info.out_size).is_err()
                {
                    return bad(i, alloc::format!("setkey of {} bytes refused", key.len()));
                }
                let what = |dir: &str| {
                    alloc::format!(
                        "{dir}, key {} bytes, nonce {} bytes, aad {alen} bytes, {n} bytes",
                        key.len(),
                        nonce.len()
                    )
                };
                let (x, y) = (
                    a.seal_sync(&nonce, &aad, &data),
                    b.seal_sync(&nonce, &aad, &data),
                );
                if x.is_err() || x != y {
                    return bad(
                        i,
                        alloc::format!(
                            "{}: driver {}, reference {}",
                            what("seal"),
                            show(&x, &y),
                            show(&y, &x)
                        ),
                    );
                }
                let sealed = x.unwrap_or_default();
                let opened = a.open_sync(&nonce, &aad, &sealed);
                if opened.as_deref() != Ok(&data[..]) {
                    let want = Ok(data.clone());
                    return bad(
                        i,
                        alloc::format!("{}: driver {}", what("open"), show(&opened, &want)),
                    );
                }
                let mut tampered = sealed;
                let mid = tampered.len() / 2;
                if let Some(x) = tampered.get_mut(mid) {
                    *x ^= 1;
                }
                let r = a.open_sync(&nonce, &aad, &tampered);
                if r != Err(CryptoError::Auth) {
                    return bad(
                        i,
                        alloc::format!("{} (tampered): driver {}", what("open"), show(&r, &r)),
                    );
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// The reference a registration is compared with: the generic
/// implementation, or for `hmac(...)` (a template the generic set does
/// not register) the template over the best inner hash. Both are
/// instantiated here, before the virtio drivers exist: generics such as
/// `ccm(aes)` register on first lookup, and the crypto API's fuzzer
/// finds no counterpart until they have.
fn references(names: &[&str]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for &name in names {
        let driver = if name.starts_with("hmac(") {
            api::alloc_hash(name).ok().map(|t| t.info().driver.clone())
        } else {
            let _ = api::alloc_skcipher(name);
            let _ = api::alloc_hash(name);
            let _ = api::alloc_aead(name);
            [
                Kind::Skcipher,
                Kind::Hash,
                Kind::Aead,
                Kind::Sig,
                Kind::Akcipher,
            ]
            .into_iter()
            .find_map(|k| super::algs::generic_info(name, k))
            .map(|g| g.driver)
        };
        if let Some(d) = driver {
            out.push((String::from(name), d));
        }
    }
    out
}

/// Register the model's algorithms under `suffix`, check what was
/// registered, compare each with its reference `iters` times (and with
/// the crypto API's own fuzzer where a generic exists), unregister.
/// `None` on success.
fn register_and_fuzz(
    model: &Model,
    eng: &Arc<Engine>,
    suffix: &str,
    iters: usize,
) -> Option<&'static str> {
    let refs = references(MODEL_NAMES);
    let reg = register_algs(eng, suffix);
    let r = check_registration(&reg, &refs, iters);
    unregister_algs(&reg);
    if r.is_none() && model.stats.malformed.load(Ordering::Relaxed) != 0 {
        return Some("the model saw malformed requests");
    }
    r
}

fn check_registration(
    reg: &Registration,
    refs: &[(String, String)],
    iters: usize,
) -> Option<&'static str> {
    for name in MODEL_NAMES {
        if reg.driver_for(name).is_none() {
            return Some(fail_msg(alloc::format!(
                "{name} was not registered (failed {:?}, refused {:?})",
                reg.failed,
                reg.refused
            )));
        }
    }
    if !reg.refused.is_empty() {
        return Some(fail_msg(alloc::format!(
            "the model refused probe requests for {:?}",
            reg.refused
        )));
    }
    if let Some((d, e)) = reg
        .failed
        .iter()
        .find(|(d, e)| *e == CryptoError::SelfTest || !d.starts_with("rsa-"))
    {
        return Some(fail_msg(alloc::format!("{d} failed to register: {e:?}")));
    }
    for name in ["cbc(des3_ede)", "shake128", "gmac(aes)", "cbcmac(aes)"] {
        if !reg.unsupported.contains(&name) {
            return Some(fail_msg(alloc::format!(
                "{name} was not reported unsupported"
            )));
        }
    }
    for (name, driver) in &reg.registered {
        let Some((_, reference)) = refs.iter().find(|(n, _)| n == name) else {
            return Some(fail_msg(alloc::format!(
                "{name}: no reference to compare with"
            )));
        };
        if let Err(why) = diff_fuzz(driver, reference, iters) {
            return Some(fail_msg(why));
        }
        match api::fuzz_driver(driver, iters) {
            Ok(true) => {}
            // `hmac(...)`: no generic entry; diff_fuzz compared it with
            // the template.
            Err(CryptoError::NotFound) if name.starts_with("hmac(") => {}
            r => {
                return Some(fail_msg(alloc::format!(
                    "{name} ({driver}): the crypto API's fuzzer disagrees ({r:?}) where diff_fuzz agreed"
                )))
            }
        }
    }
    None
}

// ── wire format ─────────────────────────────────────────────────────

fn smoke_vcrypto_proto_layouts() -> TestResult {
    let legacy = Format::default();
    let rev1 = Format::from_features(1 << proto::F_REVISION_1);
    let stateless = Format::from_features(0x3f);
    kt_assert!(rev1.rev1 && !rev1.stateless(Service::Cipher));
    kt_assert!(stateless.stateless(Service::Cipher) && stateless.stateless(Service::Akcipher));
    // Stateless bits mean nothing without REVISION_1.
    kt_assert!(!Format::from_features(0x3e).stateless(Service::Hash));

    let key = [0u8; 16];
    let hashp = SessionPara::Hash {
        algo: hash::SHA_256,
        result_len: 32,
    };
    let macp = SessionPara::Mac {
        algo: mac::HMAC_SHA_256,
        result_len: 32,
    };
    let aeadp = SessionPara::Aead {
        algo: aead::GCM,
        tag_len: 16,
        aad_len: 0,
        op: OP_ENCRYPT,
    };
    // Control requests: 16-byte header, then 56 bytes (legacy) or the
    // structure's own size, then the key.
    kt_assert_eq!(
        proto::ctrl_create(legacy, &cbc_enc(), &key).len(),
        16 + 56 + 16
    );
    kt_assert_eq!(
        proto::ctrl_create(rev1, &cbc_enc(), &key).len(),
        16 + 56 + 16
    );
    kt_assert_eq!(proto::ctrl_create(legacy, &hashp, &[]).len(), 16 + 56);
    kt_assert_eq!(proto::ctrl_create(rev1, &hashp, &[]).len(), 16 + 8);
    kt_assert_eq!(proto::ctrl_create(rev1, &macp, &key).len(), 16 + 16 + 16);
    kt_assert_eq!(proto::ctrl_create(rev1, &aeadp, &key).len(), 16 + 24 + 16);
    kt_assert_eq!(
        proto::ctrl_destroy(legacy, Service::Cipher, 7).len(),
        16 + 56
    );
    kt_assert_eq!(proto::ctrl_destroy(rev1, Service::Cipher, 7).len(), 16 + 8);
    let c = proto::ctrl_create(legacy, &cbc_enc(), &key);
    kt_assert_eq!(&c[0..4], &0x0002u32.to_le_bytes()[..]);
    kt_assert_eq!(&c[4..8], &cipher::AES_CBC.to_le_bytes()[..]);
    kt_assert_eq!(
        &c[16 + 48..16 + 52],
        &proto::SYM_OP_CIPHER.to_le_bytes()[..]
    );
    let akp = SessionPara::Akcipher {
        algo: akcipher::RSA,
        key_type: akcipher::KEY_TYPE_PUBLIC,
        para: proto::AkPara::Rsa {
            padding: 0,
            hash: 0,
        },
    };
    kt_assert_eq!(
        &proto::ctrl_create(rev1, &akp, &key)[0..4],
        &0x0404u32.to_le_bytes()[..]
    );

    // Data requests: 24-byte header, 48 bytes (legacy) or exact.
    let iv = [0u8; 16];
    let src = [0u8; 32];
    let op = cbc_op(&iv, &src);
    let r = proto::data_req(legacy, Mode::Session(3), &op);
    kt_assert!(r
        .as_ref()
        .is_ok_and(|r| r.out.len() == 24 + 48 + 16 + 32 && r.in_len() == 33));
    let h = Op::Hash {
        algo: hash::SHA_256,
        src: &src,
        result_len: 32,
    };
    let r = proto::data_req(legacy, Mode::Session(3), &h);
    kt_assert!(r.as_ref().is_ok_and(|r| r.out.len() == 24 + 48 + 32));
    let r = proto::data_req(rev1, Mode::Session(3), &h);
    kt_assert!(r.as_ref().is_ok_and(|r| r.out.len() == 24 + 8 + 32));
    // Flag: zero unless the service's stateless mode is negotiated.
    kt_assert!(r.as_ref().is_ok_and(|r| r.out[16..20] == [0, 0, 0, 0]));
    let r = proto::data_req(stateless, Mode::Session(3), &h);
    kt_assert!(r.as_ref().is_ok_and(|r| r.out[16..20] == [1, 0, 0, 0]));
    let cbc = cbc_enc();
    let mode = Mode::Stateless {
        para: &cbc,
        key: &key,
    };
    let r = proto::data_req(stateless, mode, &op);
    kt_assert!(r
        .as_ref()
        .is_ok_and(|r| r.out.len() == 24 + 76 + 16 + 16 + 32));
    let a = Op::Aead {
        algo: aead::GCM,
        encrypt: false,
        iv: &iv[..12],
        aad: &[],
        src: &src[..8],
        tag_len: 16,
    };
    kt_assert_eq!(
        proto::data_req(rev1, Mode::Session(1), &a).err(),
        Some(proto::ProtoError::Length)
    );
    let mismatch = Mode::Stateless {
        para: &hashp,
        key: &[],
    };
    kt_assert_eq!(
        proto::data_req(stateless, mismatch, &op).err(),
        Some(proto::ProtoError::Mismatch)
    );

    // Configuration space.
    let cfg = Config {
        status: proto::S_HW_READY,
        max_dataqueues: 3,
        services: 0b11111,
        cipher_algos: 1 << 3 | 1 << 40,
        hash_algos: 1 << 4,
        mac_algos: 1 << 26 | 1 << 53,
        aead_algos: 1 << 1,
        max_cipher_key_len: 64,
        max_auth_key_len: 512,
        akcipher_algos: 1 << 1 | 1 << 3,
        max_size: 0x1_2345_6789,
    };
    kt_assert_eq!(Config::parse(&cfg.encode()), cfg);
    kt_assert!(cfg.has(Service::Mac, mac::XCBC_AES) && !cfg.has(Service::Mac, 64));
    let mut no_ak = cfg;
    no_ak.services = 0b01111;
    kt_assert_eq!(Config::parse(&no_ak.encode()).akcipher_algos, 0);

    // Feature negotiation.
    let v1 = 1u64 << crate::VIRTIO_F_VERSION_1;
    kt_assert_eq!(negotiate(0x3f), None);
    kt_assert_eq!(negotiate(v1 | 0x3e), Some(v1));
    kt_assert_eq!(negotiate(v1 | 0x3f | 1 << 40), Some(v1 | 0x3f));

    // Status mapping.
    kt_assert_eq!(
        EngError::Session(Status::Err).to_crypto(false),
        CryptoError::BadKey
    );
    kt_assert_eq!(
        EngError::Session(Status::NotSupp).to_crypto(false),
        CryptoError::NotFound
    );
    kt_assert_eq!(
        EngError::Status(Status::BadMsg).to_crypto(false),
        CryptoError::Auth
    );
    kt_assert_eq!(
        EngError::Status(Status::KeyRejected).to_crypto(true),
        CryptoError::Auth
    );
    kt_assert_eq!(
        EngError::Status(Status::Err).to_crypto(false),
        CryptoError::BadLength
    );
    kt_assert_eq!(
        EngError::Status(Status::Unknown(9)).to_crypto(false),
        CryptoError::Hardware
    );
    kt_assert_eq!(
        EngError::Xport(XportError::Dead).to_crypto(false),
        CryptoError::Hardware
    );

    // DER.
    let mut rs = [0u8; 64];
    rs[0] = 0x80; // r needs a leading zero byte
    rs[33] = 0x01; // s has a leading zero byte to drop
    rs[63] = 0x02;
    let d = der::ecdsa_sig_der(&rs);
    kt_assert!(d
        .as_ref()
        .is_some_and(|d| d[0] == 0x30 && d[2] == 0x02 && d[3] == 33));
    kt_assert_eq!(
        d.and_then(|d| der::ecdsa_sig_raw(&d, 32)).as_deref(),
        Some(&rs[..])
    );
    // SEQUENCE { INTEGER 0x00c10203, INTEGER 3 } and its private form.
    let public = [
        0x30, 0x09, 0x02, 0x04, 0x00, 0xc1, 0x02, 0x03, 0x02, 0x01, 0x03,
    ];
    kt_assert_eq!(der::rsa_modulus_len(&public, false), Some(3));
    let private = [
        0x30, 0x0c, 0x02, 0x01, 0x00, 0x02, 0x04, 0x00, 0xc1, 0x02, 0x03, 0x02, 0x01, 0x03,
    ];
    kt_assert_eq!(der::rsa_modulus_len(&private, true), Some(3));
    kt_assert_eq!(der::rsa_modulus_len(&public[..5], false), None);
    TestResult::Pass
}
kernel_test_in!("drivers/virtio/crypto", smoke_vcrypto_proto_layouts);

// ── against the device model ────────────────────────────────────────

fn smoke_vcrypto_model_legacy_algs() -> TestResult {
    let (model, eng) = model_engine(ModelSpec::full());
    match register_and_fuzz(&model, &eng, "vmodel", 100) {
        None => TestResult::Pass,
        Some(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/virtio/crypto", smoke_vcrypto_model_legacy_algs);

fn smoke_vcrypto_model_rev1_algs() -> TestResult {
    let mut spec = ModelSpec::full();
    spec.features = 1 << proto::F_REVISION_1;
    spec.data_queues = 2;
    let (model, eng) = model_engine(spec);
    kt_assert!(eng.fmt.rev1);
    match register_and_fuzz(&model, &eng, "vmodelr", 40) {
        None => TestResult::Pass,
        Some(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/virtio/crypto", smoke_vcrypto_model_rev1_algs);

fn smoke_vcrypto_model_stateless_algs() -> TestResult {
    let mut spec = ModelSpec::full();
    spec.features = 0x3f;
    let (model, eng) = model_engine(spec);
    if let Some(why) = register_and_fuzz(&model, &eng, "vmodels", 40) {
        return TestResult::Fail(why);
    }
    // Stateless requests take no sessions.
    kt_assert_eq!(model.stats.created.load(Ordering::Relaxed), 0);
    kt_assert_eq!(eng.stats.sessions_created.load(Ordering::Relaxed), 0);
    TestResult::Pass
}
kernel_test_in!("drivers/virtio/crypto", smoke_vcrypto_model_stateless_algs);

fn smoke_vcrypto_model_session_lifecycle() -> TestResult {
    let mut spec = ModelSpec::full();
    spec.max_sessions = 40;
    let (model, eng) = model_engine(spec);
    let key = [3u8; 16];
    let iv = [9u8; 16];
    let src = pattern(64, 1);
    // Create, use, destroy, use again: INVSESS.
    let Some(Ok(id)) = wait(eng.create_session(&cbc_enc(), &key)) else {
        return TestResult::Fail("session create failed");
    };
    kt_assert_eq!(model.sessions(), 1);
    let got = wait(eng.run_session(id, &cbc_op(&iv, &src)));
    kt_assert!(
        matches!(&got, Some(Ok((c, _))) if Some(c.to_vec()) == generic_cbc(&key, &iv, &src))
    );
    kt_assert_eq!(wait(eng.destroy_session(Service::Cipher, id)), Some(Ok(())));
    kt_assert_eq!(model.sessions(), 0);
    let gone = wait(eng.run_session(id, &cbc_op(&iv, &src)));
    kt_assert!(matches!(gone, Some(Err(EngError::Status(Status::InvSess)))));
    kt_assert!(matches!(
        wait(eng.destroy_session(Service::Cipher, id)),
        Some(Err(EngError::Session(_)))
    ));

    // The cache: a lost session is recreated once.
    kt_assert!(matches!(
        wait(eng.run(&cbc_enc(), &key, &cbc_op(&iv, &src))),
        Some(Ok(_))
    ));
    model.forget_sessions();
    kt_assert!(matches!(
        wait(eng.run(&cbc_enc(), &key, &cbc_op(&iv, &src))),
        Some(Ok(_))
    ));
    kt_assert_eq!(eng.stats.retries.load(Ordering::Relaxed), 1);

    // The cache is bounded; idle sessions beyond it are destroyed.
    for i in 0..40u8 {
        let k = [i; 16];
        kt_assert!(matches!(
            wait(eng.run(&cbc_enc(), &k, &cbc_op(&iv, &src))),
            Some(Ok(_))
        ));
    }
    kt_assert!(eng.cached_sessions() <= MAX_CACHED_SESSIONS);
    kt_assert!(model.sessions() <= MAX_CACHED_SESSIONS);
    kt_assert!(model.stats.destroyed.load(Ordering::Relaxed) >= 8);
    kt_assert!(wait(eng.flush_sessions()).is_some());
    kt_assert_eq!(eng.cached_sessions(), 0);
    kt_assert_eq!(model.sessions(), 0);

    // Out of device sessions: idle ones are given back and the create
    // retried.
    let mut spec = ModelSpec::full();
    spec.max_sessions = 2;
    let (small, eng) = model_engine(spec);
    for i in 0..5u8 {
        let k = [i; 16];
        kt_assert!(matches!(
            wait(eng.run(&cbc_enc(), &k, &cbc_op(&iv, &src))),
            Some(Ok(_))
        ));
    }
    kt_assert!(small.sessions() <= 2);
    kt_assert_eq!(small.stats.malformed.load(Ordering::Relaxed), 0);
    kt_assert_eq!(model.stats.malformed.load(Ordering::Relaxed), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/crypto",
    smoke_vcrypto_model_session_lifecycle
);

/// The registered algorithms refuse what they must, through the
/// registry.
fn registry_error_paths(
    reg: &Registration,
    key: &[u8],
    iv: &[u8],
    src: &[u8],
) -> Result<(), &'static str> {
    let cbc = reg.driver_for("cbc(aes)").ok_or("no cbc(aes)")?;
    let mut t = api::alloc_skcipher_driver(cbc).map_err(|_| "cbc alloc")?;
    if t.setkey(&[0u8; 17]) != Err(CryptoError::BadKey) {
        return Err("a 17-byte AES key was accepted");
    }
    t.setkey(key).map_err(|_| "setkey")?;
    if t.encrypt_sync(iv, &src[..15]) != Err(CryptoError::BadLength) {
        return Err("an unaligned CBC request was not refused");
    }
    let gcm = reg.driver_for("gcm(aes)").ok_or("no gcm(aes)")?;
    let mut a = api::alloc_aead_driver(gcm).map_err(|_| "gcm alloc")?;
    a.setkey(key).map_err(|_| "gcm setkey")?;
    let mut sealed = a
        .seal_sync(&iv[..12], &[1, 2, 3], src)
        .map_err(|_| "seal")?;
    if a.open_sync(&iv[..12], &[1, 2, 3], &sealed).as_deref() != Ok(src) {
        return Err("open did not return the plaintext");
    }
    if let Some(b) = sealed.last_mut() {
        *b ^= 1;
    }
    if a.open_sync(&iv[..12], &[1, 2, 3], &sealed) != Err(CryptoError::Auth) {
        return Err("a tampered tag opened");
    }
    let ccm = reg.driver_for("ccm(aes)").ok_or("no ccm(aes)")?;
    let mut c = api::alloc_aead_driver(ccm).map_err(|_| "ccm alloc")?;
    c.setkey(key).map_err(|_| "ccm setkey")?;
    // Linux's CCM IV: `L - 1` first, 1 to 7.
    let mut civ = [0u8; 16];
    if c.seal_sync(&civ, &[], src) != Err(CryptoError::BadIv) {
        return Err("a CCM IV with L = 1 was accepted");
    }
    // L = 2 bytes of length: messages below 64 KiB.
    civ[0] = 1;
    if c.seal_sync(&civ, &[], &vec![0u8; 1 << 16]) != Err(CryptoError::BadLength) {
        return Err("a CCM message beyond L = 2 was accepted");
    }
    let sealed = c.seal_sync(&civ, &[9], src).map_err(|_| "ccm seal")?;
    if c.open_sync(&civ, &[9], &sealed).as_deref() != Ok(src) {
        return Err("ccm open did not return the plaintext");
    }
    let ecdsa = reg.driver_for("ecdsa-nist-p256").ok_or("no ecdsa")?;
    let mut s = api::alloc_sig_driver(ecdsa).map_err(|_| "sig alloc")?;
    s.set_priv_key(&[7u8; 32]).map_err(|_| "set_priv_key")?;
    let digest = [0x42u8; 32];
    // Verification is the device's whether or not this build signs.
    if s.verify_sync(&digest, &[0u8; 64]) != Err(CryptoError::Auth)
        || s.verify_sync(&digest, &[1u8; 63]) != Err(CryptoError::Auth)
    {
        return Err("a malformed signature verified");
    }
    if let Ok(sig) = s.sign_sync(&digest) {
        if s.verify_sync(&digest, &sig).is_err() {
            return Err("a valid signature did not verify");
        }
        let mut bad = sig;
        bad[40] ^= 1;
        if s.verify_sync(&digest, &bad) != Err(CryptoError::Auth) {
            return Err("a corrupted signature verified");
        }
    }
    Ok(())
}

fn smoke_vcrypto_model_error_paths() -> TestResult {
    let (model, eng) = model_engine(ModelSpec::full());
    let key = [5u8; 16];
    let iv = [0u8; 16];
    let src = pattern(32, 2);
    // A key the device refuses at session creation.
    let bad = wait(eng.create_session(&cbc_enc(), &[1u8; 17]));
    kt_assert!(matches!(bad, Some(Err(e)) if e.to_crypto(false) == CryptoError::BadKey));
    // Statuses on data requests.
    let run = |eng: &Engine| wait(eng.run(&cbc_enc(), &key, &cbc_op(&iv, &src)));
    for (st, want) in [
        (Status::Err, CryptoError::BadLength),
        (Status::NotSupp, CryptoError::NotFound),
        (Status::BadMsg, CryptoError::Auth),
        (Status::Unknown(0x7f), CryptoError::Hardware),
    ] {
        model.inject_data(st);
        kt_assert!(matches!(run(eng.as_ref()), Some(Err(e)) if e.to_crypto(false) == want));
    }
    kt_assert!(matches!(run(eng.as_ref()), Some(Ok(_))));
    model.inject_create(Status::NotSupp);
    let k2 = [6u8; 16];
    let r = wait(eng.run(&cbc_enc(), &k2, &cbc_op(&iv, &src)));
    kt_assert!(matches!(r, Some(Err(e)) if e.to_crypto(false) == CryptoError::NotFound));

    // Through the registry: lengths the driver refuses, a tampered tag,
    // a bad signature.
    let reg = register_algs(&eng, "vmodele");
    let result = registry_error_paths(&reg, &key, &iv, &src);
    unregister_algs(&reg);
    if let Err(why) = result {
        return TestResult::Fail(why);
    }

    // An advertised algorithm the device refuses is reported, not
    // registered.
    let mut spec = ModelSpec::full();
    spec.cfg.services = 1 << Service::Hash as u32;
    spec.cfg.hash_algos = 1 << hash::SHA_256;
    let (refusing, eng) = model_engine(spec);
    refusing.inject_create(Status::NotSupp);
    let reg = register_algs(&eng, "vmodelf");
    unregister_algs(&reg);
    kt_assert!(reg.registered.is_empty());
    kt_assert_eq!(reg.refused, vec!["sha256"]);
    kt_assert_eq!(model.stats.malformed.load(Ordering::Relaxed), 0);
    TestResult::Pass
}
kernel_test_in!("drivers/virtio/crypto", smoke_vcrypto_model_error_paths);

fn smoke_vcrypto_model_concurrency() -> TestResult {
    const N: usize = 32;
    let mut spec = ModelSpec::full();
    spec.data_queues = 4;
    let (model, eng) = model_engine(spec);
    let key = [0x11u8; 32];
    let iv = [0x22u8; 16];
    // Warm the session so every request below is a data request.
    kt_assert!(matches!(
        wait(eng.run(&cbc_enc(), &key, &cbc_op(&iv, &pattern(16, 0)))),
        Some(Ok(_))
    ));
    model.set_hold(true);
    let mut futs: Vec<BoxFut<Option<Vec<u8>>>> = Vec::new();
    for i in 0..N {
        let eng = Arc::clone(&eng);
        futs.push(Box::pin(async move {
            let src = pattern(48 + 16 * (i % 4), i as u8);
            let op = cbc_op(&iv, &src);
            eng.run(&cbc_enc(), &key, &op)
                .await
                .ok()
                .map(|(c, _)| c.to_vec())
        }));
    }
    let mut released = false;
    let res = drive_all(futs, 10_000, || {
        // Everything is posted after the first round; then let it go.
        if !released && model.held() == N {
            released = true;
            model.set_hold(false);
        }
    });
    model.set_hold(false);
    let Some(res) = res else {
        return TestResult::Fail("held requests did not complete");
    };
    kt_assert!(released);
    kt_assert!(model.stats.peak_held.load(Ordering::Relaxed) >= N as u64);
    for (i, r) in res.iter().enumerate() {
        let src = pattern(48 + 16 * (i % 4), i as u8);
        kt_assert!(r.is_some() && *r == generic_cbc(&key, &iv, &src));
    }
    // Round-robin over the four data queues.
    kt_assert!(model.per_queue().iter().all(|&n| n >= (N / 4) as u64));
    TestResult::Pass
}
kernel_test_in!("drivers/virtio/crypto", smoke_vcrypto_model_concurrency);

fn smoke_vcrypto_model_teardown_in_flight() -> TestResult {
    let (model, eng) = model_engine(ModelSpec::full());
    let key = [0x33u8; 16];
    let iv = [0u8; 16];
    kt_assert!(matches!(
        wait(eng.run(&cbc_enc(), &key, &cbc_op(&iv, &pattern(16, 0)))),
        Some(Ok(_))
    ));
    model.set_hold(true);
    let mut futs: Vec<BoxFut<Result<(), EngError>>> = Vec::new();
    for i in 0..16u8 {
        let eng = Arc::clone(&eng);
        futs.push(Box::pin(async move {
            let src = pattern(32, i);
            eng.run(&cbc_enc(), &key, &cbc_op(&iv, &src))
                .await
                .map(|_| ())
        }));
    }
    // Post them all, abandon four.
    let mut cx = Context::from_waker(Waker::noop());
    for f in futs.iter_mut() {
        kt_assert!(f.as_mut().poll(&mut cx).is_pending());
    }
    kt_assert_eq!(model.held(), 16);
    futs.truncate(12);
    model.kill();
    let Some(res) = drive_all(futs, 5_000, || {}) else {
        return TestResult::Fail("requests in flight at teardown never resolved");
    };
    kt_assert!(res
        .iter()
        .all(|r| matches!(r, Err(e) if e.to_crypto(false) == CryptoError::Hardware)));
    // Nothing is accepted afterwards.
    let after = wait(eng.run(&cbc_enc(), &key, &cbc_op(&iv, &pattern(16, 1))));
    kt_assert!(matches!(
        after,
        Some(Err(EngError::Xport(XportError::Dead)))
    ));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/crypto",
    smoke_vcrypto_model_teardown_in_flight
);

/// Requests beyond `max_size` and HMAC keys beyond `max_auth_key_len`
/// are computed in software, the rest on the device.
fn oversize_checks(reg: &Registration, model: &Model) -> Result<(), &'static str> {
    let sha = reg.driver_for("sha256").ok_or("sha256 not registered")?;
    let hmac = reg
        .driver_for("hmac(sha512)")
        .ok_or("hmac(sha512) not registered")?;
    let generic = |name: &str| super::algs::generic_info(name, Kind::Hash).map(|g| g.driver);
    let g_sha = api::alloc_hash_driver(&generic("sha256").ok_or("no generic sha256")?)
        .map_err(|_| "generic sha256")?;
    let t = api::alloc_hash_driver(sha).map_err(|_| "sha256 alloc")?;
    let before = model.stats.data.load(Ordering::Relaxed);
    let big = pattern(1000, 3);
    if t.digest_sync(&big).ok() != g_sha.digest_sync(&big).ok() {
        return Err("an oversize digest disagreed with the generic code");
    }
    if model.stats.data.load(Ordering::Relaxed) != before {
        return Err("an oversize request reached the device");
    }
    let small = pattern(100, 4);
    if t.digest_sync(&small).ok() != g_sha.digest_sync(&small).ok() {
        return Err("a small digest disagreed with the generic code");
    }
    if model.stats.data.load(Ordering::Relaxed) != before + 1 {
        return Err("a small request did not reach the device");
    }
    // A 16-byte HMAC key goes to the device; a 40-byte one is within
    // the block but beyond the device's 32 (software); a 200-byte one
    // is hashed to 64, still beyond (software). All must agree with
    // RFC 2104 over the generic SHA-512.
    let inner = generic("sha512").ok_or("no generic sha512")?;
    let tmpl = |key: &[u8], data: &[u8]| {
        let f = super::algs::soft_hmac(
            inner.clone(),
            128,
            zeroize::Zeroizing::new(key.to_vec()),
            data.to_vec(),
        );
        api::run_sync(Box::pin(f)).ok()
    };
    let mut h = api::alloc_hash_driver(hmac).map_err(|_| "hmac alloc")?;
    for klen in [16usize, 40, 200] {
        let key = pattern(klen, 5);
        h.setkey(&key).map_err(|_| "hmac setkey")?;
        if h.digest_sync(&small).ok() != tmpl(&key, &small) {
            return Err("an HMAC disagreed with the software HMAC");
        }
    }
    Ok(())
}

fn smoke_vcrypto_model_oversize_falls_back() -> TestResult {
    let mut spec = ModelSpec::full();
    spec.cfg.services = 1 << Service::Hash as u32 | 1 << Service::Mac as u32;
    spec.cfg.hash_algos = 1 << hash::SHA_256;
    spec.cfg.mac_algos = 1 << mac::HMAC_SHA_512;
    spec.cfg.max_size = 256;
    spec.cfg.max_auth_key_len = 32;
    let (model, eng) = model_engine(spec);
    let reg = register_algs(&eng, "vmodelo");
    let result = oversize_checks(&reg, &model);
    unregister_algs(&reg);
    if let Err(why) = result {
        return TestResult::Fail(why);
    }
    kt_assert_eq!(model.stats.malformed.load(Ordering::Relaxed), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/crypto",
    smoke_vcrypto_model_oversize_falls_back
);

// ── against the QEMU device ─────────────────────────────────────────

fn device() -> Result<Arc<CryptoDevice>, TestResult> {
    if let Some(d) = devices().into_iter().next() {
        return Ok(d);
    }
    let present = narf_bus::devices()
        .iter()
        .any(|d| d.id.vendor == VIRTIO_PCI_VENDOR && d.id.device == VIRTIO_CRYPTO_PCI_DEVICE);
    Err(if present {
        TestResult::Fail("a virtio-crypto device is present but not bound")
    } else {
        TestResult::Skip("no virtio-crypto device")
    })
}

/// Whether the device's backend computes AES-CBC. QEMU's builtin
/// backend always advertises it, but built without a crypto library it
/// answers every AES session create with `ERR`, and the driver then
/// registers nothing; the smokes below check what such a device still
/// does (sessions refused, `NOTSUPP`, `INVSESS` round trips on the data
/// queue, teardown, re-probe) and skip only the crypto they cannot see.
fn aes_works(dev: &CryptoDevice) -> bool {
    dev.reg.driver_for("cbc(aes)").is_some()
}

/// A session id no device issued: a data request naming it is answered
/// `INVSESS` whatever the backend computes, a full data-queue round trip.
const NO_SESSION: u64 = 0x7fff_0000_0000_0001;

/// `n` concurrent `INVSESS` round trips on `eng`'s data queues.
fn invsess_futs(eng: &Arc<Engine>, n: usize, len: usize) -> Vec<BoxFut<Result<(), EngError>>> {
    (0..n)
        .map(|i| {
            let eng = Arc::clone(eng);
            let fut: BoxFut<Result<(), EngError>> = Box::pin(async move {
                let src = pattern(len, i as u8);
                let iv = [0u8; 16];
                eng.run_session(NO_SESSION, &cbc_op(&iv, &src))
                    .await
                    .map(|_| ())
            });
            fut
        })
        .collect()
}

fn is_invsess(r: &Result<(), EngError>) -> bool {
    matches!(r, Err(EngError::Status(Status::InvSess)))
}

fn smoke_vcrypto_pci_probe_config() -> TestResult {
    let dev = match device() {
        Ok(d) => d,
        Err(r) => return r,
    };
    super::log_device(&dev);
    let c = dev.pci.cfg;
    kt_assert!(dev.pci.hw_ready());
    kt_assert!(c.max_dataqueues >= 1);
    kt_assert!(c.max_cipher_key_len >= 32);
    kt_assert_eq!(dev.engine.cfg, c);
    kt_assert!(dev.pci.features & (1 << crate::VIRTIO_F_VERSION_1) != 0);
    kt_assert_eq!(dev.engine.fmt, dev.pci.format());
    // QEMU's backend advertises AES-CBC sessions; the driver registered
    // them, or reported the device's refusal of its probe.
    kt_assert!(c.has(Service::Cipher, cipher::AES_CBC));
    if aes_works(&dev) {
        kt_assert_eq!(dev.reg.driver_for("cbc(aes)"), Some("cbc-aes-virtio"));
    } else {
        kt_assert!(dev.reg.refused.contains(&"cbc(aes)"));
    }
    kt_assert!(dev
        .reg
        .registered
        .iter()
        .all(|(_, d)| d.ends_with(&dev.reg.suffix)));
    kt_assert!(dev
        .reg
        .failed
        .iter()
        .all(|(_, e)| *e != CryptoError::SelfTest));
    kt_assert_eq!(dev.pci.in_flight(), 0);
    TestResult::Pass
}
kernel_test_in!("drivers/virtio/crypto", smoke_vcrypto_pci_probe_config);

fn smoke_vcrypto_pci_session_lifecycle() -> TestResult {
    let dev = match device() {
        Ok(d) => d,
        Err(r) => return r,
    };
    let eng = &dev.engine;
    let key = [0x5au8; 16];
    let iv = [0xa5u8; 16];
    let src = pattern(64, 7);
    // Ids the device never issued: destroy refused, data INVSESS.
    let r = wait(eng.destroy_session(Service::Cipher, NO_SESSION));
    kt_assert!(matches!(r, Some(Err(EngError::Session(_)))));
    let r = wait(eng.run_session(NO_SESSION, &cbc_op(&iv, &src)));
    kt_assert!(matches!(r, Some(Err(EngError::Status(Status::InvSess)))));
    let created = wait(eng.create_session(&cbc_enc(), &key));
    let id = match created {
        Some(Ok(id)) => id,
        // A backend without AES refuses the session; the device's
        // answer is the status, and nothing more can be created.
        Some(Err(EngError::Session(Status::Err))) if !aes_works(&dev) => {
            kt_assert_eq!(dev.pci.in_flight(), 0);
            return TestResult::Skip(
                "the device's backend refuses AES sessions (QEMU without a crypto library); \
                 unknown-session paths passed",
            );
        }
        other => {
            return TestResult::Fail(fail_msg(alloc::format!(
                "cbc(aes) session create: {other:?}"
            )))
        }
    };
    let got = wait(eng.run_session(id, &cbc_op(&iv, &src)));
    kt_assert!(
        matches!(&got, Some(Ok((c, _))) if Some(c.to_vec()) == generic_cbc(&key, &iv, &src))
    );
    // A decrypt session undoes it.
    let dec = SessionPara::Cipher {
        algo: cipher::AES_CBC,
        op: OP_DECRYPT,
    };
    let Some(Ok(did)) = wait(eng.create_session(&dec, &key)) else {
        return TestResult::Fail("decrypt session create failed");
    };
    let ct = generic_cbc(&key, &iv, &src).unwrap_or_default();
    let back = wait(eng.run_session(
        did,
        &Op::Cipher {
            algo: cipher::AES_CBC,
            encrypt: false,
            iv: &iv,
            src: &ct,
        },
    ));
    kt_assert!(matches!(&back, Some(Ok((p, _))) if p.as_slice() == src.as_slice()));
    kt_assert_eq!(
        wait(eng.destroy_session(Service::Cipher, did)),
        Some(Ok(()))
    );
    kt_assert_eq!(wait(eng.destroy_session(Service::Cipher, id)), Some(Ok(())));
    // The device no longer knows it.
    let gone = wait(eng.run_session(id, &cbc_op(&iv, &src)));
    kt_assert!(matches!(gone, Some(Err(EngError::Status(Status::InvSess)))));

    // The cache stays bounded and flushes.
    let created = eng.stats.sessions_created.load(Ordering::Relaxed);
    for i in 0..40u8 {
        let k = [i; 16];
        kt_assert!(matches!(
            wait(eng.run(&cbc_enc(), &k, &cbc_op(&iv, &src))),
            Some(Ok(_))
        ));
    }
    kt_assert!(eng.stats.sessions_created.load(Ordering::Relaxed) >= created + 40);
    kt_assert!(eng.cached_sessions() <= MAX_CACHED_SESSIONS);
    kt_assert!(wait(eng.flush_sessions()).is_some());
    kt_assert_eq!(eng.cached_sessions(), 0);
    kt_assert_eq!(dev.pci.in_flight(), 0);
    TestResult::Pass
}
kernel_test_in!("drivers/virtio/crypto", smoke_vcrypto_pci_session_lifecycle);

fn smoke_vcrypto_pci_registered_algs_kat_fuzz() -> TestResult {
    let dev = match device() {
        Ok(d) => d,
        Err(r) => return r,
    };
    if dev.reg.registered.is_empty() {
        // Every probe refused (QEMU's backend without a crypto
        // library): nothing to test, and nothing may have half-registered.
        kt_assert!(!aes_works(&dev) && dev.reg.refused.contains(&"cbc(aes)"));
        kt_assert!(dev.reg.failed.is_empty());
        return TestResult::Skip(
            "the device's backend refused every probe request (QEMU without a crypto library)",
        );
    }
    let records = api::list();
    for (name, driver) in &dev.reg.registered {
        // Registration ran the known-answer vectors; a pass is what
        // made it selectable.
        let Some(rec) = records.iter().find(|r| &r.info.driver == driver) else {
            return TestResult::Fail(fail_msg(alloc::format!("{driver} is not in the registry")));
        };
        kt_assert_eq!(rec.state, TestState::Passed);
        kt_assert!(rec.info.offload && rec.info.priority == super::PRIORITY_VIRTIO);
        match api::fuzz_driver(driver, 500) {
            Ok(true) => {}
            // No generic `hmac(...)` entry to compare with.
            Err(CryptoError::NotFound) if name.starts_with("hmac(") => {}
            r => {
                return TestResult::Fail(fail_msg(alloc::format!(
                    "{name} ({driver}) disagreed with the generic code: {r:?}"
                )))
            }
        }
    }
    // A self-test failure would be listed as failed with SelfTest.
    kt_assert!(dev
        .reg
        .failed
        .iter()
        .all(|(_, e)| *e != CryptoError::SelfTest));
    kt_assert_eq!(dev.pci.in_flight(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/crypto",
    smoke_vcrypto_pci_registered_algs_kat_fuzz
);

/// Run `futs` with interrupts on when the device completes through
/// MSI-X (restored after), else polled.
fn drive_with_irqs<T>(dev: &CryptoDevice, futs: Vec<BoxFut<T>>, ms: u64) -> Option<Vec<T>> {
    let irq = dev.pci.msix_mode != 0;
    let was_on = narf_arch::interrupts_enabled();
    if irq && !was_on {
        // SAFETY: interrupt controllers are up; the device's vectors are
        // installed. Restored below.
        unsafe { narf_arch::enable_interrupts() };
    }
    let res = drive_all(futs, ms, || {});
    if irq && !was_on {
        // SAFETY: counterpart to the enable above.
        unsafe { narf_arch::disable_interrupts() };
    }
    res
}

fn smoke_vcrypto_pci_concurrent_requests() -> TestResult {
    // More than one data queue's worth (64 requests at two descriptors
    // each), so some wait for space.
    const N: usize = 96;
    let dev = match device() {
        Ok(d) => d,
        Err(r) => return r,
    };
    // Round trips every backend answers.
    let Some(res) = drive_with_irqs(&dev, invsess_futs(&dev.engine, N, 256), 20_000) else {
        return TestResult::Fail("concurrent INVSESS requests did not complete in 20 s");
    };
    kt_assert!(res.iter().all(is_invsess));
    kt_assert_eq!(dev.pci.in_flight(), 0);
    if !aes_works(&dev) {
        return TestResult::Pass;
    }
    // And real ones, checked against the generic code.
    let Some(driver) = dev.reg.driver_for("cbc(aes)").map(String::from) else {
        return TestResult::Fail("cbc(aes) not registered");
    };
    let key = [0x77u8; 32];
    let iv = [0x01u8; 16];
    let Ok(mut tfm) = api::alloc_skcipher_driver(&driver) else {
        return TestResult::Fail("cbc(aes) alloc failed");
    };
    kt_assert!(tfm.setkey(&key).is_ok());
    // Warm the session.
    kt_assert!(tfm.encrypt_sync(&iv, &pattern(16, 0)).is_ok());
    let mut futs: Vec<BoxFut<Result<Vec<u8>, CryptoError>>> = Vec::new();
    for i in 0..N {
        let src = pattern(16 * (1 + i % 8), i as u8);
        let dir = if i % 3 == 0 {
            Dir::Decrypt
        } else {
            Dir::Encrypt
        };
        futs.push(match dir {
            Dir::Encrypt => tfm.encrypt(&iv, src),
            Dir::Decrypt => tfm.decrypt(&iv, src),
        });
    }
    let Some(res) = drive_with_irqs(&dev, futs, 20_000) else {
        return TestResult::Fail("concurrent requests did not complete in 20 s");
    };
    let g = super::algs::generic_info("cbc(aes)", Kind::Skcipher);
    let Some(Ok(mut gt)) = g.map(|g| api::alloc_skcipher_driver(&g.driver)) else {
        return TestResult::Fail("no generic cbc(aes)");
    };
    kt_assert!(gt.setkey(&key).is_ok());
    for (i, r) in res.iter().enumerate() {
        let src = pattern(16 * (1 + i % 8), i as u8);
        let want = if i % 3 == 0 {
            gt.decrypt_sync(&iv, &src)
        } else {
            gt.encrypt_sync(&iv, &src)
        };
        kt_assert!(r.is_ok() && *r == want);
    }
    kt_assert_eq!(dev.pci.in_flight(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/crypto",
    smoke_vcrypto_pci_concurrent_requests
);

fn smoke_vcrypto_pci_error_paths() -> TestResult {
    let dev = match device() {
        Ok(d) => d,
        Err(r) => return r,
    };
    let eng = &dev.engine;
    // An AES key length the device refuses at session creation.
    let bad = wait(eng.create_session(&cbc_enc(), &[1u8; 17]));
    kt_assert!(matches!(bad, Some(Err(e)) if e.to_crypto(false) == CryptoError::BadKey));
    // A service the device does not implement.
    if !dev.reg.registered.iter().any(|(n, _)| n == "sha1") {
        let h = SessionPara::Hash {
            algo: hash::SHA1,
            result_len: 20,
        };
        let r = wait(eng.create_session(&h, &[]));
        kt_assert!(matches!(r, Some(Err(EngError::Session(Status::NotSupp)))));
        kt_assert!(matches!(r, Some(Err(e)) if e.to_crypto(false) == CryptoError::NotFound));
    }
    // A session the device does not know.
    let src = pattern(32, 9);
    let iv = [0u8; 16];
    let r = wait(eng.run_session(NO_SESSION, &cbc_op(&iv, &src)));
    kt_assert!(matches!(r, Some(Err(EngError::Status(Status::InvSess)))));
    if aes_works(&dev) {
        // A request the device refuses: CBC over a partial block (the
        // registered driver refuses it before the device sees it).
        let key = [2u8; 16];
        let partial = pattern(15, 1);
        let r = wait(eng.run(&cbc_enc(), &key, &cbc_op(&iv, &partial)));
        kt_assert!(matches!(r, Some(Err(EngError::Status(Status::Err)))));
        let Ok(mut t) = api::alloc_skcipher_driver("cbc-aes-virtio") else {
            return TestResult::Fail("cbc-aes-virtio not registered");
        };
        kt_assert!(t.setkey(&key).is_ok());
        kt_assert_eq!(t.encrypt_sync(&iv, &partial), Err(CryptoError::BadLength));
        kt_assert_eq!(t.setkey(&[0u8; 17]), Err(CryptoError::BadKey));
        // The device still works.
        let ok = wait(eng.run(&cbc_enc(), &key, &cbc_op(&iv, &src)));
        kt_assert!(
            matches!(&ok, Some(Ok((c, _))) if Some(c.to_vec()) == generic_cbc(&key, &iv, &src))
        );
    } else {
        // The refusal maps as a key the device rejected.
        let r = wait(eng.create_session(&cbc_enc(), &[2u8; 16]));
        kt_assert!(matches!(r, Some(Err(e)) if e.to_crypto(false) == CryptoError::BadKey));
    }
    kt_assert_eq!(dev.pci.in_flight(), 0);
    TestResult::Pass
}
kernel_test_in!("drivers/virtio/crypto", smoke_vcrypto_pci_error_paths);

fn smoke_vcrypto_pci_teardown_in_flight() -> TestResult {
    const N: usize = 32;
    let dev = match device() {
        Ok(d) => d,
        Err(r) => return r,
    };
    let index = dev.index;
    let aes = aes_works(&dev);
    let before: Vec<String> = dev.reg.registered.iter().map(|(n, _)| n.clone()).collect();
    let key = [0x44u8; 16];
    let iv = [0u8; 16];
    let eng = Arc::clone(&dev.engine);
    let mut futs = if aes {
        kt_assert!(matches!(
            wait(eng.run(&cbc_enc(), &key, &cbc_op(&iv, &pattern(16, 0)))),
            Some(Ok(_))
        ));
        let mut futs: Vec<BoxFut<Result<(), EngError>>> = Vec::new();
        for i in 0..N {
            let eng = Arc::clone(&eng);
            futs.push(Box::pin(async move {
                let src = pattern(4096, i as u8);
                eng.run(&cbc_enc(), &key, &cbc_op(&iv, &src))
                    .await
                    .map(|_| ())
            }));
        }
        futs
    } else {
        invsess_futs(&eng, N, 4096)
    };
    // Post them all, abandon a few, tear the device down. QEMU may
    // answer a request inside the notify write, so some resolve on
    // their first poll; those are kept, never polled again.
    let mut cx = Context::from_waker(Waker::noop());
    let mut res = Vec::new();
    futs.retain_mut(|f| match f.as_mut().poll(&mut cx) {
        Poll::Ready(r) => {
            res.push(r);
            false
        }
        Poll::Pending => true,
    });
    let keep = futs.len().saturating_sub(4);
    futs.truncate(keep);
    let Some((bus, cap)) = remove(index) else {
        return TestResult::Fail("remove found no device");
    };
    let Some(rest) = drive_all(futs, 5_000, || {}) else {
        return TestResult::Fail("requests in flight at teardown never resolved");
    };
    res.extend(rest);
    kt_assert!(res.iter().all(|r| matches!(
        r,
        Ok(())
            | Err(EngError::Status(Status::InvSess))
            | Err(EngError::Xport(XportError::Dead | XportError::NotReady))
    )));
    kt_assert!(dev.pci.is_dead());
    kt_assert_eq!(dev.pci.in_flight(), 0);
    kt_assert!(api::alloc_skcipher_driver("cbc-aes-virtio").is_err());
    kt_assert!(devices().iter().all(|d| d.index != index));
    // Nothing is posted to a dead device.
    let r = wait(eng.run_session(NO_SESSION, &cbc_op(&iv, &pattern(16, 1))));
    kt_assert!(matches!(r, Some(Err(EngError::Xport(_)))));
    drop(eng);
    drop(dev);

    // Probe it again: it comes back under the same name, registers the
    // same algorithms, and answers.
    let dev = match attach(bus, cap) {
        Ok(d) => d,
        Err(e) => {
            return TestResult::Fail(fail_msg(alloc::format!(
                "re-probe after teardown failed: {e:?}"
            )))
        }
    };
    super::log_device(&dev);
    kt_assert_eq!(dev.index, index);
    let after: Vec<String> = dev.reg.registered.iter().map(|(n, _)| n.clone()).collect();
    kt_assert_eq!(after, before);
    let r = wait(
        dev.engine
            .run_session(NO_SESSION, &cbc_op(&iv, &pattern(16, 2))),
    );
    kt_assert!(matches!(r, Some(Err(EngError::Status(Status::InvSess)))));
    if aes {
        kt_assert_eq!(dev.reg.driver_for("cbc(aes)"), Some("cbc-aes-virtio"));
        let Ok(mut t) = api::alloc_skcipher_driver("cbc-aes-virtio") else {
            return TestResult::Fail("cbc-aes-virtio missing after re-probe");
        };
        kt_assert!(t.setkey(&key).is_ok());
        let src = pattern(64, 3);
        kt_assert_eq!(t.encrypt_sync(&iv, &src).ok(), generic_cbc(&key, &iv, &src));
    }
    kt_assert_eq!(dev.pci.in_flight(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/crypto",
    smoke_vcrypto_pci_teardown_in_flight
);
