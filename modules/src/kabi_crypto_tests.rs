// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/algapi.c,
// drivers/char/hw_random/core.c.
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
