// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the crypto API registry (subsystem `crypto`).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll};

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use sha2::Digest;

use super::*;

fn hex(s: &str) -> Vec<u8> {
    let d = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| (d(p[0]) << 4) | d(p[1]))
        .collect()
}

fn sha256_info(driver: &str, priority: u32, offload: bool) -> AlgInfo {
    AlgInfo {
        name: String::from("sha256"),
        driver: String::from(driver),
        priority,
        kind: Kind::Hash,
        block_size: 64,
        out_size: 32,
        iv_size: 0,
        key_sizes: Vec::new(),
        offload,
    }
}

/// A stand-in offload engine: a correct SHA-256 whose request is
/// pending for a few polls, like a queued hardware descriptor.
struct SlowSha256 {
    polls: Arc<AtomicUsize>,
}

struct Pending {
    left: usize,
    data: Vec<u8>,
    polls: Arc<AtomicUsize>,
}

impl Future for Pending {
    type Output = Result<Vec<u8>, CryptoError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.polls.fetch_add(1, Ordering::Relaxed);
        if self.left > 0 {
            self.left -= 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(Ok(sha2::Sha256::digest(&self.data).to_vec()))
    }
}

impl HashImpl for SlowSha256 {
    fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
        Box::pin(Pending {
            left: 3,
            data,
            polls: self.polls.clone(),
        })
    }
}

/// An engine that returns the wrong digest.
struct BrokenSha256;

impl HashImpl for BrokenSha256 {
    fn digest(&self, _key: &[u8], _data: Vec<u8>) -> CryptoFuture {
        ready(Ok(vec![0u8; 32]))
    }
}

fn smoke_crypto_api_generic_set_passes() -> TestResult {
    let all = list();
    for name in testmgr::names().iter().filter(|n| !n.starts_with("hmac(")) {
        let rec = all
            .iter()
            .find(|r| r.info.name == *name && r.info.priority == PRIORITY_GENERIC);
        kt_assert!(rec.is_some(), "generic implementation missing");
        kt_assert_eq!(rec.map(|r| r.state), Some(TestState::Passed));
    }
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_api_generic_set_passes);

fn smoke_crypto_api_hash_and_hmac() -> TestResult {
    let Ok(h) = alloc_hash("sha512") else {
        return TestResult::Fail("sha512 not found");
    };
    kt_assert_eq!(h.digest_size(), 64);
    kt_assert_eq!(
        h.digest_sync(b"abc"),
        Ok(hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        ))
    );
    let Ok(mut m) = alloc_hash("hmac(sha256)") else {
        return TestResult::Fail("hmac(sha256) template did not instantiate");
    };
    kt_assert_eq!(m.info().driver.as_str(), "hmac(sha256-generic)");
    kt_assert_eq!(m.digest_sync(b"x"), Err(CryptoError::NoKey));
    kt_assert_eq!(m.setkey(b"Jefe"), Ok(()));
    kt_assert_eq!(
        m.digest_sync(b"what do ya want for nothing?"),
        Ok(hex(
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        ))
    );
    // A second allocation reuses the registered instance.
    kt_assert!(alloc_hash("hmac(sha256)").is_ok());
    kt_assert_eq!(
        list()
            .iter()
            .filter(|r| r.info.name == "hmac(sha256)")
            .count(),
        1
    );
    // Plain hashes take no key; templates over keyed MACs are refused.
    let mut plain = alloc_hash("sha256").unwrap_or_else(|_| unreachable!());
    kt_assert_eq!(plain.setkey(b"k"), Err(CryptoError::BadKey));
    kt_assert!(alloc_hash("hmac(cmac(aes))").is_err());
    kt_assert!(alloc_hash("whirlpool").is_err());
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_api_hash_and_hmac);

fn smoke_crypto_api_skcipher() -> TestResult {
    let Ok(mut c) = alloc_skcipher("cbc(aes)") else {
        return TestResult::Fail("cbc(aes) not found");
    };
    kt_assert_eq!(c.encrypt_sync(&[0; 16], &[0; 16]), Err(CryptoError::NoKey));
    kt_assert_eq!(c.setkey(&[0; 15]), Err(CryptoError::BadKey));
    kt_assert_eq!(c.setkey(&[7; 32]), Ok(()));
    kt_assert_eq!(c.encrypt_sync(&[0; 8], &[0; 16]), Err(CryptoError::BadIv));
    kt_assert_eq!(
        c.encrypt_sync(&[0; 16], &[0; 17]),
        Err(CryptoError::BadLength)
    );
    let pt: Vec<u8> = (0..64u8).collect();
    let ct = c.encrypt_sync(&[9; 16], &pt);
    kt_assert!(ct.as_ref().is_ok_and(|ct| ct.len() == 64 && *ct != pt));
    kt_assert_eq!(
        c.decrypt_sync(&[9; 16], &ct.unwrap_or_default()),
        Ok(pt.clone())
    );

    let Ok(mut x) = alloc_skcipher("xts(aes)") else {
        return TestResult::Fail("xts(aes) not found");
    };
    kt_assert_eq!(x.setkey(&[1; 32]), Ok(()));
    kt_assert_eq!(
        x.encrypt_sync(&[0; 16], &[0; 15]),
        Err(CryptoError::BadLength)
    );
    let ct = x.encrypt_sync(&[3; 16], &pt[..37]).unwrap_or_default();
    kt_assert_eq!(ct.len(), 37);
    kt_assert_eq!(x.decrypt_sync(&[3; 16], &ct), Ok(pt[..37].to_vec()));

    let Ok(mut r) = alloc_skcipher("ctr(aes)") else {
        return TestResult::Fail("ctr(aes) not found");
    };
    kt_assert_eq!(r.setkey(&[5; 24]), Ok(()));
    let ct = r.encrypt_sync(&[0xff; 16], &pt[..45]).unwrap_or_default();
    kt_assert_eq!(r.decrypt_sync(&[0xff; 16], &ct), Ok(pt[..45].to_vec()));
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_api_skcipher);

fn smoke_crypto_api_aead() -> TestResult {
    for (name, key_len) in [
        ("gcm(aes)", 16usize),
        ("gcm(aes)", 32),
        ("rfc7539(chacha20,poly1305)", 32),
    ] {
        let Ok(mut a) = alloc_aead(name) else {
            return TestResult::Fail("aead not found");
        };
        kt_assert_eq!(a.tag_len(), 16);
        kt_assert_eq!(a.setkey(&vec![0x42; key_len]), Ok(()));
        let sealed = a
            .seal_sync(&[1; 12], b"hdr", b"payload bytes")
            .unwrap_or_default();
        kt_assert_eq!(sealed.len(), 13 + 16);
        kt_assert_eq!(
            a.open_sync(&[1; 12], b"hdr", &sealed),
            Ok(b"payload bytes".to_vec())
        );
        kt_assert_eq!(
            a.open_sync(&[1; 12], b"hdX", &sealed),
            Err(CryptoError::Auth)
        );
        kt_assert_eq!(
            a.open_sync(&[1; 12], b"hdr", &sealed[..10]),
            Err(CryptoError::BadLength)
        );
        kt_assert_eq!(a.seal_sync(&[1; 8], b"", b"p"), Err(CryptoError::BadIv));
    }
    let Ok(mut g) = alloc_aead("gcm(aes)") else {
        return TestResult::Fail("gcm(aes) not found");
    };
    kt_assert_eq!(g.set_tag_len(12), Ok(()));
    kt_assert_eq!(g.set_tag_len(5), Err(CryptoError::BadLength));
    kt_assert_eq!(g.setkey(&[0; 24]), Err(CryptoError::BadKey));
    kt_assert_eq!(g.setkey(&[0; 16]), Ok(()));
    let sealed = g.seal_sync(&[0; 12], b"", b"short tag").unwrap_or_default();
    kt_assert_eq!(sealed.len(), 9 + 12);
    kt_assert_eq!(
        g.open_sync(&[0; 12], b"", &sealed),
        Ok(b"short tag".to_vec())
    );
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_api_aead);

fn smoke_crypto_api_offload_priority() -> TestResult {
    let polls = Arc::new(AtomicUsize::new(0));
    let imp = Imp::Hash(Arc::new(SlowSha256 {
        polls: polls.clone(),
    }));
    kt_assert_eq!(
        register(
            sha256_info("sha256-kt-offload", PRIORITY_OFFLOAD, true),
            imp.clone()
        ),
        Ok(())
    );
    // The self-test awaited the pending request.
    kt_assert!(polls.load(Ordering::Relaxed) >= 4);
    kt_assert_eq!(
        register(
            sha256_info("sha256-kt-offload", PRIORITY_OFFLOAD, true),
            imp
        ),
        Err(CryptoError::Duplicate)
    );

    let h = alloc_hash("sha256").unwrap_or_else(|_| unreachable!());
    kt_assert_eq!(h.info().driver.as_str(), "sha256-kt-offload");
    kt_assert_eq!(
        h.digest_sync(b"abc"),
        Ok(hex(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        ))
    );
    let report = hwaccel_status();
    kt_assert!(report
        .accelerated
        .iter()
        .any(|(n, d)| n == "sha256" && d == "sha256-kt-offload"));
    kt_assert!(alloc_hash_driver("sha256-generic").is_ok());

    // Unregistering hands the name back to the generic driver; the
    // handle already allocated keeps working.
    kt_assert!(unregister("sha256-kt-offload"));
    kt_assert!(!unregister("sha256-kt-offload"));
    kt_assert_eq!(
        alloc_hash("sha256").map(|t| t.info().driver.clone()),
        Ok(String::from("sha256-generic"))
    );
    kt_assert!(h.digest_sync(b"abc").is_ok());
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_api_offload_priority);

fn smoke_crypto_api_selftest_gate() -> TestResult {
    let imp = Imp::Hash(Arc::new(BrokenSha256));
    kt_assert_eq!(
        register(
            sha256_info("sha256-kt-broken", PRIORITY_CPU + 1, true),
            imp.clone()
        ),
        Err(CryptoError::SelfTest)
    );
    let rec = list()
        .into_iter()
        .find(|r| r.info.driver == "sha256-kt-broken");
    kt_assert_eq!(
        rec.as_ref().map(|r| (r.state, r.selected)),
        Some((TestState::Failed, false))
    );
    kt_assert_eq!(
        alloc_hash("sha256").map(|t| t.info().driver.clone()),
        Ok(String::from("sha256-generic"))
    );
    kt_assert!(alloc_hash_driver("sha256-kt-broken").is_err());
    kt_assert!(unregister("sha256-kt-broken"));

    // No vectors, no registration; kind must match the name's
    // implementation.
    let mut info = sha256_info("rot13-kt", PRIORITY_OFFLOAD, true);
    info.name = String::from("rot13");
    kt_assert!(register(info, imp).is_err());
    let mut info = sha256_info("sha256-kt-kind", PRIORITY_OFFLOAD, true);
    info.kind = Kind::Skcipher;
    kt_assert!(register(info, Imp::Hash(Arc::new(BrokenSha256))).is_err());
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_api_selftest_gate);
