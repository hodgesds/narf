// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/algapi.c, crypto/kpp.c,
// crypto/akcipher.c, crypto/ecdh.c, drivers/char/hw_random/core.c.
// Linux kernel credits: see LICENSES.md.

//! In-kernel smokes for the module crypto surface (`kabi_crypto.rs`),
//! group `modules/kabi`.
//!
//! The registrations belong to the kernel's own id
//! (`symbols::KERNEL_MODULE_ID`), whose callbacks the module call gate
//! runs directly, so the callbacks below stand in for module text.

use core::sync::atomic::{AtomicU32, Ordering::SeqCst};

use narf_crypto::api::{self as capi, CryptoError};
use narf_crypto::hwrng;
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use super::*;

/// The kernel's id: the call gate calls its callbacks straight through.
const OWNER: u64 = 0;

fn desc(name: &str, driver: &str, kind: u32, out: u32) -> AlgDesc {
    let mut d = AlgDesc {
        name: [0; NAME_LEN],
        driver: [0; NAME_LEN],
        kind,
        priority: capi::PRIORITY_OFFLOAD,
        block_size: 64,
        out_size: out,
        iv_size: 0,
        tag_mask: 0,
        n_key_sizes: 0,
        key_sizes: [0; MAX_KEY_SIZES],
    };
    d.name[..name.len()].copy_from_slice(name.as_bytes());
    d.driver[..driver.len()].copy_from_slice(driver.as_bytes());
    d
}

/// Reads the request a module callback receives.
///
/// # Safety
/// `req` names `len` readable bytes.
unsafe fn request<'a>(req: *const u8, len: usize) -> Option<(ReqHeader, &'a [u8])> {
    if len < REQ_HEADER_LEN {
        return None;
    }
    // SAFETY: the caller promises `len` readable bytes.
    let all = unsafe { core::slice::from_raw_parts(req, len) };
    let w =
        |i: usize| u32::from_ne_bytes([all[4 * i], all[4 * i + 1], all[4 * i + 2], all[4 * i + 3]]);
    let hdr = ReqHeader {
        key_len: w(0),
        iv_len: w(1),
        aad_len: w(2),
        data_len: w(3),
        tag_len: w(4),
        reserved: w(5),
    };
    Some((hdr, &all[REQ_HEADER_LEN..]))
}

/// Run the queued self-tests here and wait out one the registration
/// task may have taken on another CPU; returns `handle`'s state.
fn settle(handle: u64) -> i32 {
    flush_pending();
    let deadline = narf_time::Deadline::after_ns(5_000_000_000);
    loop {
        let state = alg_state(OWNER, handle);
        if state != STATE_PENDING || deadline.expired() {
            return state;
        }
        core::hint::spin_loop();
    }
}

static SHA_CALLS: AtomicU32 = AtomicU32::new(0);

/// A module SHA-256: right, or wrong when `cookie` is 1.
extern "C" fn sha_cb(
    cookie: u64,
    op: u32,
    req: *const u8,
    req_len: usize,
    reply: *mut u8,
    cap: usize,
    out: *mut usize,
) -> i32 {
    SHA_CALLS.fetch_add(1, SeqCst);
    // SAFETY: the kernel passes `req_len` readable bytes.
    let Some((hdr, body)) = (unsafe { request(req, req_len) }) else {
        return EINVAL;
    };
    if op != OP_DIGEST || hdr.key_len != 0 || body.len() != hdr.data_len as usize || cap < 32 {
        return EINVAL;
    }
    let mut h = narf_crypto::sha256::Sha256::new();
    h.update(body);
    let mut d = h.finalize();
    if cookie == 1 {
        d[0] ^= 1;
    }
    // SAFETY: the kernel passes `cap` writable bytes and a valid `out`.
    unsafe {
        core::ptr::copy_nonoverlapping(d.as_ptr(), reply, 32);
        out.write(32);
    }
    0
}

fn smoke_kabi_crypto_alg_lifecycle() -> TestResult {
    let good = desc("sha256", "sha256-kabi-test", KIND_HASH, 32);
    let calls = SHA_CALLS.load(SeqCst);
    let Ok(h) = register_alg(OWNER, &good, sha_cb as usize, 0) else {
        return TestResult::Fail("register_alg refused a valid descriptor");
    };
    // Queued (the registration task may already have tested it on
    // another CPU); a second registration of the name is refused at
    // once.
    kt_assert!(matches!(alg_state(OWNER, h), STATE_PENDING | STATE_LIVE));
    kt_assert_eq!(register_alg(OWNER, &good, sha_cb as usize, 0), Err(EEXIST));
    kt_assert_eq!(settle(h), STATE_LIVE);
    // The self-test and fuzz went through the module callback.
    kt_assert!(SHA_CALLS.load(SeqCst) > calls);
    let Ok(tfm) = capi::alloc_hash_driver("sha256-kabi-test") else {
        let _ = unregister_alg(OWNER, h);
        return TestResult::Fail("module algorithm not allocatable");
    };
    // SHA-256("abc") begins ba7816bf (FIPS 180-4 example).
    let abc = tfm.digest_sync(b"abc");
    kt_assert!(abc
        .as_deref()
        .is_ok_and(|d| d[..4] == [0xba, 0x78, 0x16, 0xbf]));
    // Someone else cannot remove it.
    kt_assert_eq!(unregister_alg(OWNER + 1, h), EPERM);
    kt_assert_eq!(unregister_alg(OWNER, h), 0);
    kt_assert_eq!(alg_state(OWNER, h), ENOENT);
    kt_assert_eq!(
        capi::alloc_hash_driver("sha256-kabi-test").err(),
        Some(CryptoError::NotFound)
    );
    // A transform still held never calls into the departed module.
    let calls = SHA_CALLS.load(SeqCst);
    kt_assert_eq!(tfm.digest_sync(b"abc"), Err(CryptoError::NotFound));
    kt_assert_eq!(SHA_CALLS.load(SeqCst), calls);
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_crypto_alg_lifecycle);

fn smoke_kabi_crypto_refusals() -> TestResult {
    // A wrong implementation fails its self-test and is never used.
    let bad = desc("sha256", "sha256-kabi-bad", KIND_HASH, 32);
    let Ok(h) = register_alg(OWNER, &bad, sha_cb as usize, 1) else {
        return TestResult::Fail("register_alg refused");
    };
    kt_assert_eq!(settle(h), ELIBBAD);
    kt_assert!(capi::alloc_hash("sha256").is_ok_and(|t| t.info().driver != "sha256-kabi-bad"));
    kt_assert_eq!(unregister_alg(OWNER, h), 0);
    // A name the API has no reference vectors for is refused.
    let unknown = desc("sha256-nope", "nope-kabi-test", KIND_HASH, 32);
    let Ok(h) = register_alg(OWNER, &unknown, sha_cb as usize, 0) else {
        return TestResult::Fail("register_alg refused");
    };
    kt_assert_eq!(settle(h), EEXIST);
    kt_assert_eq!(unregister_alg(OWNER, h), 0);
    // Malformed descriptors.
    let mut d = desc("sha256", "x-kabi-test", 9, 32);
    kt_assert_eq!(register_alg(OWNER, &d, sha_cb as usize, 0), Err(EINVAL));
    d.kind = KIND_HASH;
    d.out_size = 0;
    kt_assert_eq!(register_alg(OWNER, &d, sha_cb as usize, 0), Err(EINVAL));
    d.out_size = 32;
    d.n_key_sizes = MAX_KEY_SIZES as u32 + 1;
    kt_assert_eq!(register_alg(OWNER, &d, sha_cb as usize, 0), Err(EINVAL));
    d.n_key_sizes = 0;
    kt_assert_eq!(register_alg(OWNER, &d, 0, 0), Err(EINVAL));
    let empty = desc("", "", KIND_HASH, 32);
    kt_assert_eq!(register_alg(OWNER, &empty, sha_cb as usize, 0), Err(EINVAL));
    kt_assert_eq!(alg_state(OWNER, u64::MAX), ENOENT);
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_crypto_refusals);

static RNG_CALLS: AtomicU32 = AtomicU32::new(0);

/// A module entropy source: `cookie` 0 fills with a counter, 1 has
/// nothing yet, 2 has failed.
extern "C" fn rng_cb(cookie: u64, buf: *mut u8, len: usize, _wait: u32) -> i64 {
    let n = RNG_CALLS.fetch_add(1, SeqCst);
    match cookie {
        0 => {
            for i in 0..len {
                // SAFETY: the kernel passes `len` writable bytes.
                unsafe { buf.add(i).write((n as u8).wrapping_add(i as u8) | 1) };
            }
            len as i64
        }
        1 => i64::from(EAGAIN),
        _ => -5,
    }
}

fn smoke_kabi_crypto_hwrng() -> TestResult {
    let feeder = hwrng::__test_set_feeder_autostart(false);
    let snap = hwrng::__test_snapshot();
    let ok = register_hwrng(OWNER, "kabi-test-rng", 0, rng_cb as usize, 0);
    let dup = register_hwrng(OWNER, "kabi-test-rng", 0, rng_cb as usize, 0);
    let listed = hwrng::available().iter().any(|n| n == "kabi-test-rng");
    let quality = hwrng::quality_of("kabi-test-rng");
    let _ = hwrng::store_current("kabi-test-rng");
    let mut buf = [0u8; 16];
    let calls = RNG_CALLS.load(SeqCst);
    let read = hwrng::read(&mut buf, false);
    let called = RNG_CALLS.load(SeqCst) > calls;
    let foreign = unregister_hwrng(OWNER + 1, "kabi-test-rng");
    let removed = unregister_hwrng(OWNER, "kabi-test-rng");
    let again = unregister_hwrng(OWNER, "kabi-test-rng");
    // Empty and failed sources.
    let empty = register_hwrng(OWNER, "kabi-test-empty", 0, rng_cb as usize, 1);
    let failed = register_hwrng(OWNER, "kabi-test-fail", 0, rng_cb as usize, 2);
    let _ = hwrng::store_current("kabi-test-empty");
    let empty_read = hwrng::read(&mut buf, false);
    let _ = hwrng::store_current("kabi-test-fail");
    let failed_read = hwrng::read(&mut buf, false);
    // Module unload drops what it registered.
    retire_owner(OWNER);
    let left = hwrng::available()
        .iter()
        .filter(|n| n.starts_with("kabi-test-"))
        .count();
    hwrng::__test_restore(&snap);
    hwrng::__test_set_feeder_autostart(feeder);

    kt_assert_eq!(ok, 0);
    kt_assert_eq!(dup, -17);
    kt_assert!(listed);
    kt_assert_eq!(quality, Some(hwrng::QUALITY_MAX));
    kt_assert_eq!(read, Ok(16));
    kt_assert!(called);
    kt_assert!(buf.iter().all(|&b| b & 1 == 1));
    kt_assert_eq!(foreign, EPERM);
    kt_assert_eq!(removed, 0);
    kt_assert_eq!(again, ENOENT);
    kt_assert_eq!((empty, failed), (0, 0));
    kt_assert_eq!(empty_read, Err(hwrng::HwRngError::WouldBlock));
    kt_assert_eq!(failed_read, Err(hwrng::HwRngError::Io));
    kt_assert_eq!(left, 0);
    kt_assert_eq!(register_hwrng(OWNER, "", 0, rng_cb as usize, 0), EINVAL);
    kt_assert_eq!(register_hwrng(OWNER, "kabi-test-rng", 0, 0, 0), EINVAL);
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_crypto_hwrng);

fn smoke_kabi_crypto_retire_drops_algs() -> TestResult {
    let d = desc("sha256", "sha256-kabi-retire", KIND_HASH, 32);
    let Ok(h) = register_alg(OWNER, &d, sha_cb as usize, 0) else {
        return TestResult::Fail("register_alg refused");
    };
    kt_assert_eq!(settle(h), STATE_LIVE);
    let tfm = capi::alloc_hash_driver("sha256-kabi-retire");
    kt_assert!(tfm.is_ok());
    retire_owner(OWNER);
    kt_assert_eq!(alg_state(OWNER, h), ENOENT);
    kt_assert!(capi::list()
        .iter()
        .all(|r| !r.info.driver.contains("kabi-retire")));
    kt_assert!(tfm.is_ok_and(|t| t.digest_sync(b"x") == Err(CryptoError::NotFound)));
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_crypto_retire_drops_algs);

/// A version-2 descriptor at priority 1: below every generic
/// implementation, so the registration never displaces the selected
/// one while the smoke runs (and skips the differential fuzz).
fn desc2(name: &str, driver: &str, kind: u32, out: u32, flags: u32) -> AlgDescV2 {
    let mut d = AlgDescV2::from(&desc(name, driver, kind, out));
    d.priority = 1;
    d.block_size = 0;
    d.flags = flags;
    d
}

/// Copies `v` into a callback's reply.
///
/// # Safety
/// `reply` names `cap` writable bytes and `out` is valid.
unsafe fn answer(v: &[u8], reply: *mut u8, cap: usize, out: *mut usize) -> i32 {
    if v.len() > cap {
        return EINVAL;
    }
    // SAFETY: the caller promises `cap` writable bytes and a valid `out`.
    unsafe {
        core::ptr::copy_nonoverlapping(v.as_ptr(), reply, v.len());
        out.write(v.len());
    }
    0
}

static KPP_CALLS: AtomicU32 = AtomicU32::new(0);
/// 0: answer right; 1: one byte short; 2: [`ENOTSUPP`].
static KPP_MODE: AtomicU32 = AtomicU32::new(0);

/// A module ECDH P-256 computed by the generic implementation.
extern "C" fn kpp_cb(
    _cookie: u64,
    op: u32,
    req: *const u8,
    req_len: usize,
    reply: *mut u8,
    cap: usize,
    out: *mut usize,
) -> i32 {
    KPP_CALLS.fetch_add(1, SeqCst);
    // SAFETY: the kernel passes `req_len` readable bytes.
    let Some((hdr, body)) = (unsafe { request(req, req_len) }) else {
        return EINVAL;
    };
    let k = hdr.key_len as usize;
    if body.len() != k + hdr.data_len as usize || hdr.iv_len != 0 || hdr.aad_len != 0 {
        return EINVAL;
    }
    if KPP_MODE.load(SeqCst) == 2 {
        return ENOTSUPP;
    }
    let (secret, peer) = body.split_at(k);
    let Ok(mut t) = capi::alloc_kpp_driver("ecdh-nist-p256-generic") else {
        return ENODEV;
    };
    t.set_secret(secret);
    let r = match op {
        OP_PUBLIC_KEY if peer.is_empty() => capi::run_sync(t.public_key()),
        OP_SHARED_SECRET => capi::run_sync(t.shared_secret(peer.to_vec())),
        _ => return EINVAL,
    };
    let Ok(mut v) = r else {
        return EKEYREJECTED;
    };
    if KPP_MODE.load(SeqCst) == 1 {
        v.pop();
    }
    // SAFETY: the kernel passes `cap` writable bytes and a valid `out`.
    unsafe { answer(&v, reply, cap, out) }
}

fn generic_p256(secret: &[u8], peer: Option<&[u8]>) -> Result<Vec<u8>, CryptoError> {
    let mut t = capi::alloc_kpp_driver("ecdh-nist-p256-generic")?;
    t.set_secret(secret);
    match peer {
        None => capi::run_sync(t.public_key()),
        Some(p) => capi::run_sync(t.shared_secret(p.to_vec())),
    }
}

fn smoke_kabi_crypto_v2_kpp() -> TestResult {
    KPP_MODE.store(0, SeqCst);
    let d = desc2(
        "ecdh-nist-p256",
        "ecdh-nist-p256-kabi-test",
        KIND_KPP,
        32,
        0,
    );
    let calls = KPP_CALLS.load(SeqCst);
    let Ok(h) = register_alg_v2(OWNER, &d, kpp_cb as usize, 0) else {
        return TestResult::Fail("register_alg_v2 refused a kpp descriptor");
    };
    kt_assert_eq!(settle(h), STATE_LIVE);
    kt_assert!(KPP_CALLS.load(SeqCst) > calls);
    let Ok(mut tfm) = capi::alloc_kpp_driver("ecdh-nist-p256-kabi-test") else {
        let _ = unregister_alg(OWNER, h);
        return TestResult::Fail("module kpp not allocatable");
    };
    let (a, b) = ([0x11u8; 32], [0x22u8; 32]);
    let pub_b = generic_p256(&b, None);
    tfm.set_secret(&a);
    let pub_a = capi::run_sync(tfm.public_key());
    let shared = pub_b
        .as_ref()
        .map_err(|e| *e)
        .and_then(|pb| capi::run_sync(tfm.shared_secret(pb.clone())));
    kt_assert!(pub_a.is_ok() && pub_a == generic_p256(&a, None));
    kt_assert!(
        shared.is_ok()
            && shared
                == pub_b
                    .as_deref()
                    .map_err(|e| *e)
                    .and_then(|pb| generic_p256(&a, Some(pb)))
    );
    // Invalid inputs fail with BadKey before the module sees them.
    let calls = KPP_CALLS.load(SeqCst);
    let mut off_curve = pub_b.clone().unwrap_or_default();
    if let Some(last) = off_curve.last_mut() {
        *last ^= 1;
    }
    kt_assert_eq!(
        capi::run_sync(tfm.shared_secret(off_curve)),
        Err(CryptoError::BadKey)
    );
    kt_assert_eq!(
        capi::run_sync(tfm.shared_secret(vec![0u8; 64])),
        Err(CryptoError::BadKey)
    );
    tfm.set_secret(&[0u8; 32]);
    kt_assert_eq!(capi::run_sync(tfm.public_key()), Err(CryptoError::BadKey));
    // At or above the group order.
    tfm.set_secret(&[0xffu8; 32]);
    kt_assert_eq!(capi::run_sync(tfm.public_key()), Err(CryptoError::BadKey));
    tfm.set_secret(&a[..31]);
    kt_assert_eq!(capi::run_sync(tfm.public_key()), Err(CryptoError::BadKey));
    kt_assert_eq!(KPP_CALLS.load(SeqCst), calls);
    // A reply of the wrong size, and ENOTSUPP without the fallback
    // flag, are hardware failures.
    tfm.set_secret(&a);
    KPP_MODE.store(1, SeqCst);
    let short = capi::run_sync(tfm.public_key());
    KPP_MODE.store(2, SeqCst);
    let unsupported = capi::run_sync(tfm.public_key());
    KPP_MODE.store(0, SeqCst);
    kt_assert_eq!(short, Err(CryptoError::Hardware));
    kt_assert_eq!(unsupported, Err(CryptoError::Hardware));
    kt_assert_eq!(unregister_alg(OWNER, h), 0);
    kt_assert_eq!(capi::run_sync(tfm.public_key()), Err(CryptoError::NotFound));
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_crypto_v2_kpp);

static FALLBACK_CALLS: AtomicU32 = AtomicU32::new(0);

/// A module that hands every request to the fallback.
extern "C" fn notsupp_cb(
    _cookie: u64,
    _op: u32,
    _req: *const u8,
    _req_len: usize,
    _reply: *mut u8,
    _cap: usize,
    _out: *mut usize,
) -> i32 {
    FALLBACK_CALLS.fetch_add(1, SeqCst);
    ENOTSUPP
}

/// A module RSA computed by `rsa-generic` from the request's key.
extern "C" fn rsa_cb(
    _cookie: u64,
    op: u32,
    req: *const u8,
    req_len: usize,
    reply: *mut u8,
    cap: usize,
    out: *mut usize,
) -> i32 {
    // SAFETY: the kernel passes `req_len` readable bytes.
    let Some((hdr, body)) = (unsafe { request(req, req_len) }) else {
        return EINVAL;
    };
    let k = hdr.key_len as usize;
    if body.len() != k + hdr.data_len as usize || cap != 512 {
        return EINVAL;
    }
    let (key, data) = body.split_at(k);
    let Ok(mut t) = capi::alloc_akcipher_driver("rsa-generic") else {
        return ENODEV;
    };
    let r = match op {
        OP_ENCRYPT => {
            t.set_pub_key(key);
            capi::run_sync(t.encrypt(data.to_vec()))
        }
        OP_DECRYPT => {
            t.set_priv_key(key);
            capi::run_sync(t.decrypt(data.to_vec()))
        }
        _ => return EINVAL,
    };
    match r {
        // SAFETY: the kernel passes `cap` writable bytes and a valid `out`.
        Ok(v) => unsafe { answer(&v, reply, cap, out) },
        Err(CryptoError::BadKey) => EKEYREJECTED,
        Err(_) => EINVAL,
    }
}

fn smoke_kabi_crypto_v2_akcipher_and_fallback() -> TestResult {
    // RSA through the module, keys forwarded in the request.
    let rsa = desc2("rsa", "rsa-kabi-test", KIND_AKCIPHER, 512, 0);
    let Ok(h_rsa) = register_alg_v2(OWNER, &rsa, rsa_cb as usize, 0) else {
        return TestResult::Fail("register_alg_v2 refused an akcipher descriptor");
    };
    kt_assert_eq!(settle(h_rsa), STATE_LIVE);
    let info = capi::alloc_akcipher_driver("rsa-kabi-test").map(|t| t.info().clone());
    kt_assert!(info.is_ok_and(|i| i.out_size == 0 && i.offload));
    // Everything on the fallback, for a symmetric and an asymmetric
    // kind: the self-tests pass through the CPU implementations.
    let mut cbc = desc2(
        "cbc(aes)",
        "cbc-aes-kabi-fallback",
        KIND_SKCIPHER,
        0,
        FLAG_NEED_FALLBACK,
    );
    cbc.block_size = 16;
    cbc.iv_size = 16;
    cbc.n_key_sizes = 3;
    cbc.key_sizes[..3].copy_from_slice(&[16, 24, 32]);
    let calls = FALLBACK_CALLS.load(SeqCst);
    let Ok(h_cbc) = register_alg_v2(OWNER, &cbc, notsupp_cb as usize, 0) else {
        let _ = unregister_alg(OWNER, h_rsa);
        return TestResult::Fail("register_alg_v2 refused a skcipher descriptor");
    };
    let rsa_fb = desc2(
        "rsa",
        "rsa-kabi-fallback",
        KIND_AKCIPHER,
        512,
        FLAG_NEED_FALLBACK,
    );
    let Ok(h_rsa_fb) = register_alg_v2(OWNER, &rsa_fb, notsupp_cb as usize, 0) else {
        let _ = unregister_alg(OWNER, h_rsa);
        let _ = unregister_alg(OWNER, h_cbc);
        return TestResult::Fail("register_alg_v2 refused a fallback akcipher");
    };
    // The same module without the flag fails its self-test.
    cbc.driver = [0; NAME_LEN];
    cbc.driver[..17].copy_from_slice(b"cbc-aes-kabi-nofb");
    cbc.flags = 0;
    let Ok(h_nofb) = register_alg_v2(OWNER, &cbc, notsupp_cb as usize, 0) else {
        retire_owner(OWNER);
        return TestResult::Fail("register_alg_v2 refused");
    };
    let states = (settle(h_cbc), settle(h_rsa_fb), settle(h_nofb));
    let called = FALLBACK_CALLS.load(SeqCst) > calls;
    let key = [7u8; 16];
    let iv = [9u8; 16];
    let data = [0x5au8; 48];
    let via_module = capi::alloc_skcipher_driver("cbc-aes-kabi-fallback").and_then(|mut t| {
        t.setkey(&key)?;
        t.encrypt_sync(&iv, &data)
    });
    let reference = capi::alloc_skcipher("cbc(aes)").and_then(|mut t| {
        t.setkey(&key)?;
        t.encrypt_sync(&iv, &data)
    });
    // Empty asymmetric input never reaches the module.
    let empty = capi::alloc_akcipher_driver("rsa-kabi-fallback").map(|mut t| {
        t.set_pub_key(&[0x30, 0]);
        capi::run_sync(t.encrypt(Vec::new()))
    });
    retire_owner(OWNER);
    kt_assert_eq!(states, (STATE_LIVE, STATE_LIVE, ELIBBAD));
    kt_assert!(called);
    kt_assert!(via_module.is_ok() && via_module == reference);
    kt_assert!(empty.is_ok_and(|r| r == Err(CryptoError::BadLength)));
    kt_assert!(capi::list()
        .iter()
        .all(|r| !r.info.driver.contains("-kabi-")));
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_crypto_v2_akcipher_and_fallback);

fn smoke_kabi_crypto_v2_refusals() -> TestResult {
    let cb = kpp_cb as usize;
    // Version 1 has no asymmetric kinds.
    let v1 = desc("ecdh-nist-p256", "kpp-kabi-v1", KIND_KPP, 32);
    kt_assert_eq!(register_alg(OWNER, &v1, cb, 0), Err(EINVAL));
    let ok = desc2("ecdh-nist-p256", "kpp-kabi-refused", KIND_KPP, 32, 0);
    // Unknown flags, reserved words, kinds.
    let mut d = ok;
    d.flags = 1 << 7;
    kt_assert_eq!(register_alg_v2(OWNER, &d, cb, 0), Err(EINVAL));
    d = ok;
    d.reserved[2] = 1;
    kt_assert_eq!(register_alg_v2(OWNER, &d, cb, 0), Err(EINVAL));
    d = ok;
    d.kind = KIND_AKCIPHER + 1;
    kt_assert_eq!(register_alg_v2(OWNER, &d, cb, 0), Err(EINVAL));
    // Key agreement only for the curves the kernel validates, at
    // their shared-secret size, without symmetric parameters.
    let unknown = desc2("ecdh-nist-p521", "kpp-kabi-refused", KIND_KPP, 66, 0);
    kt_assert_eq!(register_alg_v2(OWNER, &unknown, cb, 0), Err(EINVAL));
    d = ok;
    d.out_size = 48;
    kt_assert_eq!(register_alg_v2(OWNER, &d, cb, 0), Err(EINVAL));
    d = ok;
    d.n_key_sizes = 1;
    d.key_sizes[0] = 32;
    kt_assert_eq!(register_alg_v2(OWNER, &d, cb, 0), Err(EINVAL));
    d = ok;
    d.iv_size = 16;
    kt_assert_eq!(register_alg_v2(OWNER, &d, cb, 0), Err(EINVAL));
    // Akcipher output bounds; digest bound.
    let mut ak = desc2("rsa", "rsa-kabi-refused", KIND_AKCIPHER, 0, 0);
    kt_assert_eq!(register_alg_v2(OWNER, &ak, cb, 0), Err(EINVAL));
    ak.out_size = MAX_ASYM_OUT + 1;
    kt_assert_eq!(register_alg_v2(OWNER, &ak, cb, 0), Err(EINVAL));
    let big = desc2("sha256", "sha-kabi-refused", KIND_HASH, MAX_DIGEST + 1, 0);
    kt_assert_eq!(register_alg_v2(OWNER, &big, cb, 0), Err(EINVAL));
    kt_assert!(capi::list()
        .iter()
        .all(|r| !r.info.driver.contains("kabi-refused")));
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_crypto_v2_refusals);
