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
    // The instance is built over the best tested `sha256` (a CPU driver
    // such as `sha256-ni` or `sha256-ce` where the CPU has one, else
    // `sha256-generic`), is named after it and takes its priority.
    let Ok(inner) = alloc_hash("sha256") else {
        return TestResult::Fail("sha256 not found");
    };
    kt_assert_eq!(
        m.info().driver,
        alloc::format!("hmac({})", inner.info().driver)
    );
    kt_assert_eq!(m.info().priority, inner.info().priority);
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
    // A user of the handle is asked for a key only where the hash cannot do
    // without one, not where it is optional.
    for (name, needed) in [
        ("sha256", false),
        ("blake2b-512", false),
        ("blake2s-256", false),
        ("crc32c", false),
        ("hmac(sha256)", true),
        ("cmac(aes)", true),
    ] {
        let needs = alloc_hash(name).map(|tfm| user::UserTfm::needs_key(&tfm));
        kt_assert_eq!(needs, Ok(needed));
    }
    // Plain hashes take no key; templates over keyed MACs are refused.
    let mut plain = alloc_hash("sha256").unwrap_or_else(|_| unreachable!());
    kt_assert_eq!(plain.setkey(b"k"), Err(CryptoError::BadKey));
    kt_assert!(alloc_hash("hmac(cmac(aes))").is_err());
    kt_assert!(alloc_hash("whirlpool").is_err());
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_api_hash_and_hmac);

/// [`HashTfm::stream`] gives the digest of the whole message however the
/// message is split, and a clone goes on on its own.
fn smoke_crypto_api_hash_stream() -> TestResult {
    /// Names and the key lengths to try, 0 for an unkeyed hash.
    const HASHES: [(&str, &[usize]); 29] = [
        ("md5", &[0]),
        ("sha1", &[0]),
        ("sha224", &[0]),
        ("sha256", &[0]),
        ("sha384", &[0]),
        ("sha512", &[0]),
        ("hmac(md5)", &[4, 64, 100]),
        ("hmac(sha1)", &[4, 64, 100]),
        ("hmac(sha256)", &[4, 64, 100]),
        ("hmac(sha512)", &[4, 128, 200]),
        ("sha3-224", &[0]),
        ("sha3-256", &[0]),
        ("sha3-384", &[0]),
        ("sha3-512", &[0]),
        ("hmac(sha3-256)", &[4, 136, 200]),
        ("blake2b-160", &[0]),
        ("blake2b-512", &[0, 7, 64]),
        ("blake2s-128", &[0]),
        ("blake2s-256", &[0, 7, 32]),
        ("cmac(aes)", &[16, 24, 32]),
        ("cmac(des3_ede)", &[24]),
        ("xcbc(aes)", &[16]),
        ("cbcmac(aes)", &[16, 32]),
        ("ghash", &[16]),
        ("polyval", &[16]),
        ("nhpoly1305", &[1088]),
        ("crc32", &[0, 4]),
        ("crc32c", &[0, 4]),
        ("digest_null", &[4]),
    ];
    let message: Vec<u8> = (0..2100u32).map(|i| (i * 7) as u8).collect();
    for (name, keys) in HASHES {
        for &key in keys {
            let Ok(mut tfm) = alloc_hash(name) else {
                return TestResult::Fail("a hash with a stream is not registered");
            };
            if key != 0 {
                if !tfm.info().key_sizes.contains(&0) {
                    kt_assert!(matches!(tfm.stream(), Err(CryptoError::NoKey)));
                }
                kt_assert_eq!(tfm.setkey(&message[..key]), Ok(()));
            }
            for len in [0usize, 1, 8, 15, 16, 17, 64, 111, 112, 128, 136, 700, 2100] {
                for step in [1usize, 16, 63, 1024] {
                    let Ok(mut stream) = tfm.stream() else {
                        return TestResult::Fail("no stream for a hash");
                    };
                    let mut branch = None;
                    for piece in message[..len].chunks(step) {
                        if branch.is_none() {
                            branch = Some(stream.clone());
                        }
                        stream.update(piece);
                    }
                    kt_assert_eq!(Some(stream.finish()), tfm.digest_sync(&message[..len]).ok());
                    if let Some(mut branch) = branch {
                        branch.update(b"other");
                        kt_assert_eq!(Some(branch.finish()), tfm.digest_sync(b"other").ok());
                    }
                }
            }
        }
    }
    // Nor is a hash that `testmgr` names without one.
    for name in testmgr::names() {
        let Ok(mut tfm) = alloc_hash(name) else {
            continue;
        };
        let key = tfm.info().key_sizes.first().copied().unwrap_or(4);
        if hash_keyed(tfm.info()) {
            kt_assert_eq!(tfm.setkey(&message[..key]), Ok(()));
        }
        kt_assert!(tfm.stream().is_ok());
    }
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_api_hash_stream);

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
    // AES-192 is a GCM key (Linux parity); 20 bytes is not.
    kt_assert_eq!(g.setkey(&[0; 20]), Err(CryptoError::BadKey));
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

/// Unregisters a smoke's driver when dropped, so a smoke that fails
/// part-way leaves no test driver selected for the smokes after it.
struct Unregister(&'static str);

impl Drop for Unregister {
    fn drop(&mut self) {
        unregister(self.0);
    }
}

fn smoke_crypto_api_offload_priority() -> TestResult {
    // What lookups pick now: a CPU driver (`sha256-ni`, `sha256-ce`,
    // above the offload priority) where the CPU has one, else
    // `sha256-generic`. The engine registers at its own priority or,
    // when that would not outrank the current pick, just above it.
    let Ok(prev) = alloc_hash("sha256") else {
        return TestResult::Fail("sha256 not found");
    };
    let prev_driver = prev.info().driver.clone();
    let priority = PRIORITY_OFFLOAD.max(prev.info().priority + 1);
    let polls = Arc::new(AtomicUsize::new(0));
    let imp = Imp::Hash(Arc::new(SlowSha256 {
        polls: polls.clone(),
    }));
    let _cleanup = Unregister("sha256-kt-offload");
    kt_assert_eq!(
        register(
            sha256_info("sha256-kt-offload", priority, true),
            imp.clone()
        ),
        Ok(())
    );
    // The self-test awaited the pending request.
    kt_assert!(polls.load(Ordering::Relaxed) >= 4);
    kt_assert_eq!(
        register(sha256_info("sha256-kt-offload", priority, true), imp),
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

    // Unregistering hands the name back to the driver it displaced; the
    // handle already allocated keeps working.
    kt_assert!(unregister("sha256-kt-offload"));
    kt_assert!(!unregister("sha256-kt-offload"));
    kt_assert_eq!(
        alloc_hash("sha256").map(|t| t.info().driver.clone()),
        Ok(prev_driver)
    );
    kt_assert!(h.digest_sync(b"abc").is_ok());
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_api_offload_priority);

fn smoke_crypto_api_selftest_gate() -> TestResult {
    // Registered above every tested `sha256`, the broken driver would
    // win the lookup if the self-test did not keep it out.
    let Ok(best) = alloc_hash("sha256") else {
        return TestResult::Fail("sha256 not found");
    };
    let best_driver = best.info().driver.clone();
    let above = best.info().priority + 1;
    let imp = Imp::Hash(Arc::new(BrokenSha256));
    kt_assert_eq!(
        register(sha256_info("sha256-kt-broken", above, true), imp.clone()),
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
        Ok(best_driver)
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

/// A SHA-256 that is right for short inputs only: it passes the
/// one-block "abc" vector and must still be refused, by the fuzz
/// comparison against `sha256-generic`.
struct ShortOnlySha256;

impl HashImpl for ShortOnlySha256 {
    fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
        if data.len() < 100 {
            ready(Ok(sha2::Sha256::digest(&data).to_vec()))
        } else {
            ready(Ok(vec![0u8; 32]))
        }
    }
}

fn smoke_crypto_api_fuzz_gate() -> TestResult {
    let imp = Imp::Hash(Arc::new(ShortOnlySha256));
    kt_assert_eq!(
        register(sha256_info("sha256-kt-short", PRIORITY_CPU + 2, false), imp),
        Err(CryptoError::SelfTest)
    );
    kt_assert_eq!(
        alloc_hash("sha256").map(|t| t.info().driver != "sha256-kt-short"),
        Ok(true)
    );
    kt_assert!(unregister("sha256-kt-short"));
    // A correct implementation passes both gates and the explicit
    // fuzz entry point agrees.
    let ok = Imp::Hash(Arc::new(SlowSha256 {
        polls: Arc::new(AtomicUsize::new(0)),
    }));
    kt_assert_eq!(
        register(sha256_info("sha256-kt-fuzzed", PRIORITY_CPU + 2, true), ok),
        Ok(())
    );
    kt_assert_eq!(fuzz_driver("sha256-kt-fuzzed", 64), Ok(true));
    kt_assert!(unregister("sha256-kt-fuzzed"));
    kt_assert_eq!(
        fuzz_driver("sha256-kt-fuzzed", 1),
        Err(CryptoError::NotFound)
    );
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_api_fuzz_gate);

fn smoke_crypto_api_sha3() -> TestResult {
    let Ok(h) = alloc_hash("sha3-256") else {
        return TestResult::Fail("sha3-256 not registered");
    };
    kt_assert_eq!(
        h.digest_sync(b"abc"),
        Ok(hex(
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        ))
    );
    kt_assert_eq!(
        h.digest_sync(&[0x5a; 1000])
            .map(|d| d == crate::sha3::sha3_256(&[0x5a; 1000]).to_vec()),
        Ok(true)
    );
    let Ok(mut m) = alloc_hash("hmac(sha3-512)") else {
        return TestResult::Fail("hmac(sha3-512) not instantiated");
    };
    kt_assert!(m.setkey(&[7u8; 200]).is_ok());
    kt_assert_eq!(m.digest_sync(b"x").map(|d| d.len()), Ok(64));
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_api_sha3);

fn smoke_crypto_api_sig_and_kpp() -> TestResult {
    // Ed25519: sign with a fresh handle, verify, reject a forgery.
    let Ok(mut s) = alloc_sig("ed25519") else {
        return TestResult::Fail("ed25519 not registered");
    };
    kt_assert!(s.set_priv_key(&[0x42; 32]).is_ok());
    kt_assert_eq!(s.public_key().map(|p| p.len()), Some(32));
    let Ok(sig) = s.sign_sync(b"narf") else {
        return TestResult::Fail("ed25519 sign failed");
    };
    kt_assert!(s.verify_sync(b"narf", &sig).is_ok());
    kt_assert_eq!(s.verify_sync(b"narF", &sig), Err(CryptoError::Auth));
    kt_assert_eq!(
        run_sync(s.sign_with(b"narf".to_vec(), b"ctx", &[])),
        Err(CryptoError::BadLength)
    );

    // ECDSA P-256: verify-only handle from a public key.
    let Ok(mut v) = alloc_sig("ecdsa-nist-p256") else {
        return TestResult::Fail("ecdsa-nist-p256 not registered");
    };
    v.set_pub_key(&hex(
        "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
         7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    ));
    let digest = hex("af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf");
    let sig = hex(
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
         f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
    );
    kt_assert!(v.verify_sync(&digest, &sig).is_ok());
    kt_assert_eq!(v.verify_sync(&digest, &sig[..63]), Err(CryptoError::Auth));

    // ECDH P-256: two parties agree.
    let (Ok(mut a), Ok(mut b)) = (alloc_kpp("ecdh-nist-p256"), alloc_kpp("ecdh-nist-p256")) else {
        return TestResult::Fail("ecdh-nist-p256 not registered");
    };
    a.set_secret(&[0x11; 32]);
    b.set_secret(&[0x22; 32]);
    let (Ok(pa), Ok(pb)) = (run_sync(a.public_key()), run_sync(b.public_key())) else {
        return TestResult::Fail("ecdh public key failed");
    };
    let (Ok(za), Ok(zb)) = (run_sync(a.shared_secret(pb)), run_sync(b.shared_secret(pa))) else {
        return TestResult::Fail("ecdh shared secret failed");
    };
    kt_assert_eq!(za.len(), 32);
    kt_assert_eq!(za, zb);
    kt_assert_eq!(
        run_sync(a.shared_secret(vec![0u8; 64])),
        Err(CryptoError::BadKey)
    );
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_api_sig_and_kpp);

fn smoke_crypto_api_kinds_in_list() -> TestResult {
    let all = list();
    for (name, kind) in [
        ("sha3-256", Kind::Hash),
        ("ed25519", Kind::Sig),
        ("ecdsa-nist-p256", Kind::Sig),
        ("ecdh-nist-p256", Kind::Kpp),
    ] {
        let rec = all.iter().find(|r| r.info.name == name && r.selected);
        kt_assert_eq!(
            rec.map(|r| (r.info.kind, r.state)),
            Some((kind, TestState::Passed))
        );
    }
    kt_assert_eq!(Kind::Sig.proc_name(), "sig");
    kt_assert_eq!(Kind::Hash.proc_name(), "ahash");
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_api_kinds_in_list);

#[cfg(target_arch = "x86_64")]
fn smoke_crypto_simd_wide_section() -> TestResult {
    let caps = crate::simd::caps();
    if !caps.avx2 {
        return TestResult::Skip("no AVX2");
    }
    // Inside the section a VEX instruction runs and its result is
    // read back; outside, the caller's state is the guard's to restore.
    let got = crate::simd::section_wide(false, || {
        let mut out = [0u64; 4];
        // SAFETY: inside a wide section on a CPU with AVX2 (checked);
        // `out` is 32 writable bytes.
        unsafe {
            core::arch::asm!(
                "vpcmpeqd ymm0, ymm0, ymm0",
                "vpsrlq ymm0, ymm0, 1",
                "vmovdqu [{o}], ymm0",
                o = in(reg) out.as_mut_ptr(),
                out("xmm0") _,
                options(nostack, preserves_flags),
            );
        }
        out
    });
    kt_assert_eq!(got, Some([u64::MAX >> 1; 4]));
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("crypto", smoke_crypto_simd_wide_section);
fn smoke_crypto_simd_ones_complement_sum() -> TestResult {
    // AVX-512BW / AVX2 on x86, NEON on aarch64 (#3616): skip
    // only where no vector path exists at all.
    if crate::simd::ones_complement_sum(&[0u8; 256]).is_none() {
        return TestResult::Skip("no vector checksum path");
    }
    // Scalar oracle: RFC 1071 definition over big-endian words.
    let oracle = |buf: &[u8]| -> u16 {
        let mut acc: u64 = 0;
        let mut chunks = buf.chunks_exact(2);
        for w in &mut chunks {
            acc += u64::from(u16::from_be_bytes([w[0], w[1]]));
        }
        if let [last] = chunks.remainder() {
            acc += u64::from(*last) << 8;
        }
        while acc >> 16 != 0 {
            acc = (acc & 0xFFFF) + (acc >> 16);
        }
        acc as u16
    };
    // The longest length below from the last start.
    let mut buf = [0u8; 19_999 + 3];
    let mut state = 0x1234_5678u32;
    for b in buf.iter_mut() {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *b = (state >> 24) as u8;
    }
    // Sizes across every vector/remainder boundary (16 NEON /
    // 32 AVX2 / 64 AVX-512), the 16 KiB section chunk, odd
    // lengths, and unaligned starts; all-ones stresses the
    // signed-lane bias correction.
    for len in [
        0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 257, 1500, 16_384, 16_385, 19_999,
    ] {
        for start in [0usize, 1, 3] {
            let slice = &buf[start..start + len];
            kt_assert_eq!(crate::simd::ones_complement_sum(slice), Some(oracle(slice)));
        }
    }
    let ones = [0xFFu8; 4097];
    kt_assert_eq!(crate::simd::ones_complement_sum(&ones), Some(oracle(&ones)));
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_simd_ones_complement_sum);

/// The first to ask for a template makes the instance that everybody uses
/// after it. A driver asks in its own domain; then a system call computes with
/// the instance (RFC 2202, HMAC-MD5 test case 1).
fn smoke_crypto_template_of_another_domain() -> TestResult {
    use narf_lib::id::DomainId;
    use narf_scheduler::domain_scope::BuiltinDomainScope;
    const DRIVER: &str = "hmac(md5-generic)";
    unregister(DRIVER);
    {
        let _driver = BuiltinDomainScope::enter(DomainId::DRIVER_2);
        if alloc_hash_driver(DRIVER).is_err() {
            return TestResult::Fail("the template was not instantiated");
        }
    }
    let _task = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
    let Ok(mut tfm) = alloc_hash_driver(DRIVER) else {
        return TestResult::Fail("the instance is not there");
    };
    if !narf_memory::is_shared(tfm.info().driver.as_str()) {
        return TestResult::Fail("the instance's name is the driver's own memory");
    }
    kt_assert_eq!(tfm.setkey(&[0x0b; 16]), Ok(()));
    let expected = [
        0x92, 0x94, 0x72, 0x7a, 0x36, 0x38, 0xbb, 0x1c, 0x13, 0xf4, 0x8e, 0xf8, 0x15, 0x8b, 0xfc,
        0x9d,
    ];
    let mac = tfm.digest_sync(b"Hi There");
    kt_assert!(mac.is_ok_and(|mac| mac == expected));
    TestResult::Pass
}
kernel_test_in!("crypto", smoke_crypto_template_of_another_domain);
