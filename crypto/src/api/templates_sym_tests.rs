// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/algapi.c, crypto/testmgr.c,
// crypto/ecb.c, crypto/cbc.c, crypto/ctr.c, crypto/xts.c, crypto/lrw.c,
// crypto/cts.c, crypto/essiv.c, crypto/cmac.c, crypto/xcbc.c,
// crypto/ccm.c, crypto/gcm.c, crypto/crypto_null.c.
// Linux kernel credits: see LICENSES.md.

//! Kernel tests of the block-cipher mode templates ([`super`]): known
//! answers of every template composed over the generic ciphers, random
//! cross-checks against the drivers that implement a mode themselves,
//! and instance selection and retirement.
//!
//! The RFC 3686 §6 test vectors 1 and 3 are restated here for `ctr(aes)`
//! (the counter block `nonce ‖ IV ‖ 1` as the IV); every other known
//! answer is [`super::super::testmgr`]'s.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use super::super::{
    alloc_aead, alloc_cipher, alloc_cipher_driver, alloc_hash, alloc_skcipher,
    alloc_skcipher_driver, by_driver, list, register, testmgr, unregister, AlgInfo, CryptoError,
    Imp, Kind, TestState, PRIORITY_GENERIC,
};
use super::pure;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or(0))
        .collect()
}

fn fail(msg: String) -> TestResult {
    TestResult::Fail(msg.leak())
}

/// Unregisters a test driver when dropped, so a failing test leaves no
/// test driver selected for the tests after it.
struct Unregister(&'static str);

impl Drop for Unregister {
    fn drop(&mut self) {
        unregister(self.0);
    }
}

/// Every template, composed over the generic ciphers and hashes, with
/// the names whose vectors check it.
const KAT_NAMES: &[(&str, Kind)] = &[
    ("ecb(aes)", Kind::Skcipher),
    ("cbc(aes)", Kind::Skcipher),
    ("ctr(aes)", Kind::Skcipher),
    ("xctr(aes)", Kind::Skcipher),
    ("cts(cbc(aes))", Kind::Skcipher),
    ("xts(aes)", Kind::Skcipher),
    ("lrw(aes)", Kind::Skcipher),
    ("essiv(cbc(aes),sha256)", Kind::Skcipher),
    ("ecb(des3_ede)", Kind::Skcipher),
    ("cbc(des3_ede)", Kind::Skcipher),
    ("ctr(des3_ede)", Kind::Skcipher),
    ("ecb(des)", Kind::Skcipher),
    ("cbc(des)", Kind::Skcipher),
    ("ctr(des)", Kind::Skcipher),
    ("ecb(cipher_null)", Kind::Skcipher),
    ("cmac(aes)", Kind::Hash),
    ("cmac(des3_ede)", Kind::Hash),
    ("xcbc(aes)", Kind::Hash),
    ("cbcmac(aes)", Kind::Hash),
    ("gcm(aes)", Kind::Aead),
    ("ccm(aes)", Kind::Aead),
    ("rfc4106(gcm(aes))", Kind::Aead),
    ("rfc4543(gcm(aes))", Kind::Aead),
    ("rfc4309(ccm(aes))", Kind::Aead),
];

/// Each template over the generic set passes the known answers of its
/// name: SP 800-38A (ECB, CBC, CTR), the HCTR2 XCTR vectors, RFC 3962
/// (CTS), IEEE 1619 (XTS), IEEE P1619 LRW, ESSIV, FIPS 81 and the TDEA
/// sets, SP 800-38B (CMAC, AES and TDEA), RFC 3566 (XCBC), SP 800-38C
/// (CCM, CBC-MAC), SP 800-38D (GCM), RFC 4106, 4543 and 4309 ESP; and
/// `ctr(aes)` RFC 3686 §6.
fn smoke_crypto_tmpl_known_answers() -> TestResult {
    for &(name, kind) in KAT_NAMES {
        let Some(e) = pure(name, kind) else {
            return fail(format!("{name}: no template instance over the generic set"));
        };
        if e.info.name != name || e.info.kind != kind {
            return fail(format!(
                "{name}: built as {} ({:?})",
                e.info.name, e.info.kind
            ));
        }
        // A template, not a generic driver's own mode.
        if !e.info.driver.contains('(') || !e.info.driver.contains("-generic") {
            return fail(format!("{name}: driver {}", e.info.driver));
        }
        if !testmgr::run(&e.info, &e.imp) {
            return fail(format!("{name} ({}): known answers", e.info.driver));
        }
    }
    // The composition Linux uses.
    let names = |n: &str, k: Kind| pure(n, k).map(|e| e.info.driver.clone());
    kt_assert_eq!(
        names("gcm(aes)", Kind::Aead).as_deref(),
        Some("gcm_base(ctr(aes-generic),ghash-generic)")
    );
    kt_assert_eq!(
        names("ccm(aes)", Kind::Aead).as_deref(),
        Some("ccm_base(ctr(aes-generic),cbcmac(aes-generic))")
    );
    kt_assert_eq!(
        names("xts(aes)", Kind::Skcipher).as_deref(),
        Some("xts(ecb(aes-generic))")
    );
    kt_assert_eq!(
        names("rfc4309(ccm(aes))", Kind::Aead).as_deref(),
        Some("rfc4309(ccm_base(ctr(aes-generic),cbcmac(aes-generic)))")
    );

    // RFC 3686 §6 vectors 1 and 3 through `ctr(aes)`.
    let Some(ctr) = pure("ctr(aes)", Kind::Skcipher) else {
        return TestResult::Fail("ctr(aes)");
    };
    let Imp::Skcipher(s) = &ctr.imp else {
        return TestResult::Fail("ctr(aes) kind");
    };
    for (key, iv, pt, ct) in [
        (
            "ae6852f8121067cc4bf7a5765577f39e",
            "00000030000000000000000000000001",
            "53696e676c6520626c6f636b206d7367",
            "e4095d4fb7a7b3792d6175a3261311b8",
        ),
        (
            "7691be035e5020a8ac6e618529f9a0dc",
            "00e0017b27777f3f4a1786f000000001",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223",
            "c1cf48a89f2ffdd9cf4652e9efdb72d74540a42bde6d7836d59a5ceaaef3105325b2072f",
        ),
    ] {
        let out =
            super::super::run_sync(s.crypt(&hex(key), &hex(iv), hex(pt), super::Dir::Encrypt));
        kt_assert_eq!(out, Ok(hex(ct)));
    }
    TestResult::Pass
}
kernel_test_in!("crypto/templates", smoke_crypto_tmpl_known_answers);

/// Names a generic or CPU driver implements as a whole mode: every
/// registered implementation of each agrees with the template
/// composition over the generic ciphers on random requests (Linux
/// testmgr's comparison with the `generic_driver`).
const DEDICATED: &[(&str, Kind)] = &[
    ("ecb(aes)", Kind::Skcipher),
    ("cbc(aes)", Kind::Skcipher),
    ("ctr(aes)", Kind::Skcipher),
    ("xctr(aes)", Kind::Skcipher),
    ("cts(cbc(aes))", Kind::Skcipher),
    ("xts(aes)", Kind::Skcipher),
    ("essiv(cbc(aes),sha256)", Kind::Skcipher),
    ("ecb(des3_ede)", Kind::Skcipher),
    ("cbc(des3_ede)", Kind::Skcipher),
    ("cmac(aes)", Kind::Hash),
    ("xcbc(aes)", Kind::Hash),
    ("cbcmac(aes)", Kind::Hash),
    ("gcm(aes)", Kind::Aead),
    ("ccm(aes)", Kind::Aead),
    ("rfc4106(gcm(aes))", Kind::Aead),
    ("rfc4543(gcm(aes))", Kind::Aead),
    ("rfc4309(ccm(aes))", Kind::Aead),
    ("aes", Kind::Cipher),
    ("des", Kind::Cipher),
    ("des3_ede", Kind::Cipher),
];

const CROSS_ITERS: usize = 64;

fn smoke_crypto_tmpl_cross_check() -> TestResult {
    let mut checked = 0usize;
    for &(name, kind) in DEDICATED {
        let Some(reference) = pure(name, kind) else {
            return fail(format!("{name}: no reference"));
        };
        let drivers: Vec<String> = list()
            .into_iter()
            .filter(|r| r.info.name == name && r.info.kind == kind && r.state == TestState::Passed)
            .map(|r| r.info.driver)
            .collect();
        if drivers.is_empty() {
            return fail(format!("{name}: nothing registered"));
        }
        for driver in drivers {
            let Some(e) = by_driver(&driver, kind) else {
                continue;
            };
            if !testmgr::fuzz(&e.info, &e.imp, &reference.imp, CROSS_ITERS) {
                return fail(format!("{driver} differs from {}", reference.info.driver));
            }
            checked += 1;
        }
    }
    kt_assert!(checked >= DEDICATED.len());
    // Instances over the best registered inners (CPU ciphers and modes
    // where the machine has them) against the same templates over the
    // generic set.
    for (name, kind) in [
        ("lrw(aes)", Kind::Skcipher),
        ("cbc(des)", Kind::Skcipher),
        ("ctr(des3_ede)", Kind::Skcipher),
        ("cmac(des3_ede)", Kind::Hash),
        ("ecb(cipher_null)", Kind::Skcipher),
    ] {
        let Ok(e) = super::super::lookup(name, kind) else {
            return fail(format!("{name}: not instantiated"));
        };
        let Some(reference) = pure(name, kind) else {
            return fail(format!("{name}: no reference"));
        };
        if !testmgr::fuzz(&e.info, &e.imp, &reference.imp, CROSS_ITERS) {
            return fail(format!(
                "{} differs from {}",
                e.info.driver, reference.info.driver
            ));
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/templates", smoke_crypto_tmpl_cross_check);

/// What a lookup resolves to: a dedicated driver where one exists, the
/// template instance (at its inner's priority) where none does, an
/// instance by its driver name, and nothing for a name Linux's larval
/// would not match either.
fn smoke_crypto_tmpl_lookup() -> TestResult {
    // cbc(des): only the template serves it.
    let Ok(mut t) = alloc_skcipher("cbc(des)") else {
        return TestResult::Fail("cbc(des) not instantiated");
    };
    kt_assert_eq!(t.info().driver.as_str(), "cbc(des-generic)");
    kt_assert_eq!(t.info().priority, PRIORITY_GENERIC);
    kt_assert_eq!(t.info().iv_size, 8);
    kt_assert!(t.setkey(&hex("0123456789abcdef")).is_ok());
    let msg = hex("4e6f77206973207468652074696d6520666f7220616c6c20");
    kt_assert_eq!(
        t.encrypt_sync(&hex("1234567890abcdef"), &msg),
        Ok(hex("e5c7cdde872bf27c43e934008c389c0f683788499a7c05f6"))
    );
    let rec = list()
        .into_iter()
        .find(|r| r.info.driver == "cbc(des-generic)");
    kt_assert!(rec.is_some_and(|r| r.selected && r.state == TestState::Passed));

    // Names a driver implements resolve to a driver, not an instance.
    for name in [
        "cbc(des3_ede)",
        "cbc(aes)",
        "xts(aes)",
        "gcm(aes)",
        "ccm(aes)",
    ] {
        let driver = match name {
            "gcm(aes)" | "ccm(aes)" => alloc_aead(name).map(|t| t.info().driver.clone()),
            _ => alloc_skcipher(name).map(|t| t.info().driver.clone()),
        };
        let Ok(driver) = driver else {
            return fail(format!("{name} not found"));
        };
        if driver.contains('(') {
            return fail(format!("{name}: instance {driver} won over the drivers"));
        }
    }

    // lrw(aes): over the best ecb(aes), at its priority.
    let ecb = alloc_skcipher("ecb(aes)").map(|t| t.info().clone());
    let lrw = alloc_skcipher("lrw(aes)").map(|t| t.info().clone());
    let (Ok(ecb), Ok(lrw)) = (ecb, lrw) else {
        return TestResult::Fail("lrw(aes) not instantiated");
    };
    kt_assert_eq!(lrw.driver, format!("lrw({})", ecb.driver));
    kt_assert_eq!(lrw.priority, ecb.priority);
    kt_assert_eq!(lrw.key_sizes, alloc::vec![32, 40, 48]);

    // A driver name instantiates over that driver, at its priority, and
    // does not displace the dedicated driver of a higher priority.
    let _cleanup = Unregister("cbc(aes-generic)");
    let Ok(by_name) = alloc_skcipher_driver("cbc(aes-generic)") else {
        return TestResult::Fail("cbc(aes-generic) not instantiated");
    };
    kt_assert_eq!(by_name.info().name.as_str(), "cbc(aes)");
    kt_assert_eq!(by_name.info().priority, PRIORITY_GENERIC);
    kt_assert!(unregister("cbc(aes-generic)"));

    // Ciphers.
    let Ok(mut c) = alloc_cipher("aes") else {
        return TestResult::Fail("aes cipher");
    };
    kt_assert!(c.setkey(&hex("000102030405060708090a0b0c0d0e0f")).is_ok());
    let mut b = hex("00112233445566778899aabbccddeeff");
    kt_assert!(c.encrypt_blocks(&mut b).is_ok());
    kt_assert_eq!(b, hex("69c4e0d86a7b0430d8cdb78070b4c55a"));
    kt_assert!(c.decrypt_blocks(&mut b).is_ok());
    kt_assert_eq!(b, hex("00112233445566778899aabbccddeeff"));
    kt_assert_eq!(c.encrypt_blocks(&mut b[..15]), Err(CryptoError::BadLength));
    kt_assert!(alloc_cipher_driver("des3_ede-generic").is_ok());
    kt_assert!(alloc_cipher("cbc(aes)").is_err());

    // cmac over TDEA (SP 800-38B D.4).
    let Ok(mut m) = alloc_hash("cmac(des3_ede)") else {
        return TestResult::Fail("cmac(des3_ede)");
    };
    kt_assert_eq!(m.info().out_size, 8);
    kt_assert!(m
        .setkey(&hex("8aa83bf8cbda10620bc1bf19fbb6cd58bc313d4a371ca8b5"))
        .is_ok());
    kt_assert_eq!(
        m.digest_sync(&hex("6bc1bee22e409f96")),
        Ok(hex("8e8f293136283797"))
    );

    // The null algorithms: no key needed for the cipher, any for the
    // digest.
    let Ok(n) = alloc_skcipher("ecb(cipher_null)") else {
        return TestResult::Fail("ecb(cipher_null)");
    };
    kt_assert_eq!(n.info().driver.as_str(), "ecb(cipher_null-generic)");
    kt_assert_eq!(n.encrypt_sync(&[], b"abc"), Ok(b"abc".to_vec()));
    let Ok(mut d) = alloc_hash("digest_null") else {
        return TestResult::Fail("digest_null");
    };
    kt_assert!(d.setkey(b"any key").is_ok());
    kt_assert_eq!(d.digest_sync(b"abc"), Ok(Vec::new()));

    // Names no instance carries, and templates whose checks fail.
    for name in [
        "gcm(aes-generic)",
        "ccm(des)",
        "gcm(des3_ede)",
        "rfc4106(ccm(aes))",
    ] {
        kt_assert_eq!(alloc_aead(name).map(|_| ()), Err(CryptoError::NotFound));
    }
    for name in [
        "ctr(cipher_null)",
        "xts(des)",
        "cts(ecb(aes))",
        "pcbc(aes)",
        "ecb(sha256)",
        "ecb(ecb(aes))",
    ] {
        kt_assert_eq!(alloc_skcipher(name).map(|_| ()), Err(CryptoError::NotFound));
    }
    // A composition without vectors is refused (FIPS-style self-test
    // gate): built, never registered.
    kt_assert_eq!(
        alloc_skcipher("cts(cbc(des))").map(|_| ()),
        Err(CryptoError::NotFound)
    );
    kt_assert!(!list()
        .iter()
        .any(|r| r.info.driver == "cts(cbc(des-generic))"));
    TestResult::Pass
}
kernel_test_in!("crypto/templates", smoke_crypto_tmpl_lookup);

fn cipher_imp(driver: &str) -> Option<(AlgInfo, Imp)> {
    let e = by_driver(driver, Kind::Cipher)?;
    Some((e.info.clone(), e.imp.clone()))
}

fn registered(driver: &str) -> bool {
    list().iter().any(|r| r.info.driver == driver)
}

/// A better inner retires the instances built on the one it displaces
/// (`crypto_alg_finish_registration`); unregistering an inner takes
/// down its instances and theirs (`crypto_remove_spawns`); handles
/// already allocated keep working.
fn smoke_crypto_tmpl_retirement() -> TestResult {
    // One level: cbc(des) over a `des` above the generic one.
    let Ok(old) = alloc_skcipher("cbc(des)") else {
        return TestResult::Fail("cbc(des)");
    };
    kt_assert_eq!(old.info().driver.as_str(), "cbc(des-generic)");
    let Some((mut info, imp)) = cipher_imp("des-generic") else {
        return TestResult::Fail("des-generic");
    };
    info.driver = String::from("des-kt");
    info.priority = super::super::PRIORITY_CPU + 5;
    let _des = Unregister("des-kt");
    kt_assert_eq!(register(info, imp), Ok(()));
    kt_assert!(!registered("cbc(des-generic)"));
    let Ok(mut fresh) = alloc_skcipher("cbc(des)") else {
        return TestResult::Fail("cbc(des) after des-kt");
    };
    kt_assert_eq!(fresh.info().driver.as_str(), "cbc(des-kt)");
    kt_assert_eq!(fresh.info().priority, super::super::PRIORITY_CPU + 5);
    let mut old = old;
    kt_assert!(old.setkey(&hex("0123456789abcdef")).is_ok());
    kt_assert!(fresh.setkey(&hex("0123456789abcdef")).is_ok());
    let iv = hex("1234567890abcdef");
    let msg = hex("4e6f77206973207468652074696d6520666f7220616c6c20");
    kt_assert_eq!(old.encrypt_sync(&iv, &msg), fresh.encrypt_sync(&iv, &msg));
    kt_assert!(unregister("des-kt"));
    kt_assert!(!registered("cbc(des-kt)"));
    kt_assert_eq!(
        alloc_skcipher("cbc(des)").map(|t| t.info().driver.clone()),
        Ok(String::from("cbc(des-generic)"))
    );
    kt_assert!(fresh.encrypt_sync(&iv, &msg).is_ok());

    // Two levels: an `aes` above every other, `ecb(aes-kt)` asked for by
    // driver name (and then the best `ecb(aes)`), `lrw(aes)` built on
    // it; unregistering `aes-kt` takes both down.
    let top = list()
        .iter()
        .filter(|r| r.info.name == "aes" || r.info.name == "ecb(aes)")
        .map(|r| r.info.priority)
        .max()
        .unwrap_or(PRIORITY_GENERIC);
    let Some((mut info, imp)) = cipher_imp("aes-generic") else {
        return TestResult::Fail("aes-generic");
    };
    info.driver = String::from("aes-kt");
    info.priority = top + 5;
    let _aes = Unregister("aes-kt");
    let _ecb = Unregister("ecb(aes-kt)");
    let _lrw = Unregister("lrw(ecb(aes-kt))");
    kt_assert_eq!(register(info, imp), Ok(()));
    let Ok(ecb) = alloc_skcipher_driver("ecb(aes-kt)") else {
        return TestResult::Fail("ecb(aes-kt)");
    };
    kt_assert_eq!(ecb.info().priority, top + 5);
    kt_assert_eq!(
        alloc_skcipher("ecb(aes)").map(|t| t.info().driver.clone()),
        Ok(String::from("ecb(aes-kt)"))
    );
    kt_assert_eq!(
        alloc_skcipher("lrw(aes)").map(|t| t.info().driver.clone()),
        Ok(String::from("lrw(ecb(aes-kt))"))
    );
    kt_assert!(unregister("aes-kt"));
    kt_assert!(!registered("ecb(aes-kt)"));
    kt_assert!(!registered("lrw(ecb(aes-kt))"));
    let Ok(lrw) = alloc_skcipher("lrw(aes)") else {
        return TestResult::Fail("lrw(aes) after aes-kt");
    };
    kt_assert!(lrw.info().driver != "lrw(ecb(aes-kt))");
    kt_assert_eq!(
        alloc_skcipher("ecb(aes)").map(|t| t.info().driver != "ecb(aes-kt)"),
        Ok(true)
    );
    TestResult::Pass
}
kernel_test_in!("crypto/templates", smoke_crypto_tmpl_retirement);
