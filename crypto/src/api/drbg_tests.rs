// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/drbg.c, crypto/testmgr.c.
// Linux kernel credits: see LICENSES.md.

//! Smokes for the DRBG `rng` algorithms (subsystem `crypto/rng`):
//! registration and `"stdrng"` selection, the CAVP vectors through
//! `alloc_rng`, the reseed interval, prediction resistance, request
//! splitting and fresh seeding.

use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use super::super::testmgr::RngVector;
use super::super::{alloc_rng, alloc_rng_driver, list, Kind, TestState};
use super::*;

fn unhex(s: &str) -> Vec<u8> {
    let d = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| (d(p[0]) << 4) | d(p[1]))
        .collect()
}

fn smoke_drbg_registered_and_stdrng_default() -> TestResult {
    let recs: Vec<_> = list()
        .into_iter()
        .filter(|r| r.info.kind == Kind::Rng && r.info.name == "stdrng")
        .collect();
    for (i, (driver, _, _)) in DRIVERS.iter().enumerate() {
        let Some(r) = recs.iter().find(|r| r.info.driver == *driver) else {
            return TestResult::Fail("a DRBG driver is not registered");
        };
        kt_assert_eq!(r.state, TestState::Passed);
        kt_assert_eq!(r.info.priority, PRIORITY_BASE + i as u32);
    }
    // Linux v7.3: drbg_nopr_hmac_sha512 at priority 201 is "stdrng".
    let tfm = match alloc_rng("stdrng") {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("stdrng did not resolve"),
    };
    kt_assert_eq!(tfm.info().driver, "drbg_nopr_hmac_sha512");
    kt_assert_eq!(tfm.info().priority, 201);
    // A driver name resolves through alloc_rng too
    // (crypto_alloc_rng("drbg_nopr_sha256")).
    match alloc_rng("drbg_nopr_sha256") {
        Ok(t) => kt_assert_eq!(t.info().driver, "drbg_nopr_sha256"),
        Err(_) => return TestResult::Fail("driver name did not resolve"),
    }
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_drbg_registered_and_stdrng_default);

/// One CAVP vector through the public handle: `reset` with the seed,
/// test entropy via `set_entropy`, explicit reseed, two generates.
fn tfm_vector(driver: &str, t: &RngVector) -> bool {
    let Ok(mut tfm) = alloc_rng_driver(driver) else {
        return false;
    };
    let out = unhex(t.out);
    if tfm.reset(&unhex(t.seed), &unhex(t.pers)).is_err() {
        return false;
    }
    if tfm.set_entropy(&unhex(t.entpr1)).is_err() {
        return false;
    }
    if !t.reseed.is_empty()
        && tfm
            .reseed(&unhex(t.reseed), &unhex(t.reseed_addtl))
            .is_err()
    {
        return false;
    }
    let mut buf = vec![0u8; out.len()];
    if tfm.generate(&unhex(t.addtl1), &mut buf).is_err() {
        return false;
    }
    if tfm.set_entropy(&unhex(t.entpr2)).is_err() {
        return false;
    }
    tfm.generate(&unhex(t.addtl2), &mut buf).is_ok() && buf == out
}

fn smoke_drbg_cavp_through_alloc_rng() -> TestResult {
    for (driver, _, _) in DRIVERS {
        let Some(vecs) = kat(driver) else {
            return TestResult::Fail("a DRBG driver has no vectors");
        };
        for t in vecs {
            if !tfm_vector(driver, t) {
                return TestResult::Fail("CAVP vector mismatch through alloc_rng_driver");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_drbg_cavp_through_alloc_rng);

fn smoke_drbg_reseed_interval() -> TestResult {
    // Test mode: the forced reseed after MAX_REQUESTS takes the test
    // entropy and the request's additional input; the request then
    // generates without it (SP 800-90A §9.3.1 step 7).
    let seed = [0x11u8; 48];
    let ent = [0x22u8; 32];
    let alg = DrbgAlg::new(Mech::HmacSha256, false);
    let Ok(mut st) = alg.instantiate(&seed, b"pers") else {
        return TestResult::Fail("instantiate");
    };
    st.set_entropy(&ent);
    let mut raw = crate::drbg::Drbg::instantiate(Mech::HmacSha256, &seed, b"pers");
    let (mut a, mut b) = ([0u8; 8], [0u8; 8]);
    for _ in 0..MAX_REQUESTS {
        kt_assert!(st.generate(&[], &mut a).is_ok());
        raw.generate(&[], &mut b);
    }
    kt_assert_eq!(a, b);
    kt_assert!(st.generate(b"addtl", &mut a).is_ok());
    raw.reseed(&ent, b"addtl");
    raw.generate(&[], &mut b);
    kt_assert_eq!(a, b);
    kt_assert_eq!(raw.reseed_counter(), 2);
    // Without test entropy the same instance must not reseed from
    // nothing: an empty test-entropy setting fails the forced reseed.
    let Ok(mut st) = alg.instantiate(&seed, &[]) else {
        return TestResult::Fail("instantiate");
    };
    st.set_entropy(&[]);
    for _ in 0..MAX_REQUESTS {
        kt_assert!(st.generate(&[], &mut a).is_ok());
    }
    kt_assert_eq!(st.generate(&[], &mut a), Err(CryptoError::Entropy));
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_drbg_reseed_interval);

fn smoke_drbg_prediction_resistance() -> TestResult {
    // drbg_pr_*: every request reseeds first, with its additional
    // input, and generates without it.
    let seed = [0x33u8; 48];
    for mech in [Mech::HmacSha512, Mech::HashSha384, Mech::CtrAes256] {
        let alg = DrbgAlg::new(mech, true);
        let Ok(mut st) = alg.instantiate(&seed, &[]) else {
            return TestResult::Fail("instantiate");
        };
        let mut raw = crate::drbg::Drbg::instantiate(mech, &seed, &[]);
        let (mut a, mut b) = ([0u8; 40], [0u8; 40]);
        for (i, ent) in [[0x44u8; 32], [0x55u8; 32]].iter().enumerate() {
            st.set_entropy(ent);
            let addtl = [i as u8; 5];
            kt_assert!(st.generate(&addtl, &mut a).is_ok());
            raw.reseed(ent, &addtl);
            raw.generate(&[], &mut b);
            kt_assert_eq!(a, b);
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_drbg_prediction_resistance);

fn smoke_drbg_request_splitting() -> TestResult {
    // A request above 64 KiB is two generates, each with the
    // additional input.
    let seed = [0x66u8; 48];
    let alg = DrbgAlg::new(Mech::HashSha256, false);
    let Ok(mut st) = alg.instantiate(&seed, &[]) else {
        return TestResult::Fail("instantiate");
    };
    st.set_entropy(&[]);
    let mut raw = crate::drbg::Drbg::instantiate(Mech::HashSha256, &seed, &[]);
    let mut a = vec![0u8; MAX_REQUEST_BYTES + 10];
    let mut b = vec![0u8; MAX_REQUEST_BYTES + 10];
    kt_assert!(st.generate(b"x", &mut a).is_ok());
    let (b1, b2) = b.split_at_mut(MAX_REQUEST_BYTES);
    raw.generate(b"x", b1);
    raw.generate(b"x", b2);
    kt_assert!(a == b);
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_drbg_request_splitting);

fn smoke_drbg_fresh_seeding() -> TestResult {
    let mut probe = [0u8; 1];
    if crate::try_fill_random_bytes(&mut probe).is_err() {
        return TestResult::Skip("no kernel entropy source");
    }
    // Self-seeded "stdrng" handles produce different streams.
    let (Ok(mut x), Ok(mut y)) = (alloc_rng("stdrng"), alloc_rng("stdrng")) else {
        return TestResult::Fail("stdrng did not resolve");
    };
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    kt_assert!(x.generate(&[], &mut a).is_ok());
    kt_assert!(y.generate(&[], &mut b).is_ok());
    kt_assert!(a != b);
    // Outside test mode, a nopr request mixes kernel randomness into
    // its additional input: two instances from one explicit seed
    // diverge (Linux v7.3 drbg_hmac_generate).
    let Ok(mut p) = alloc_rng_driver("drbg_nopr_hmac_sha512") else {
        return TestResult::Fail("drbg_nopr_hmac_sha512");
    };
    let Ok(mut q) = alloc_rng_driver("drbg_nopr_hmac_sha512") else {
        return TestResult::Fail("drbg_nopr_hmac_sha512");
    };
    kt_assert!(p.reset(&[9u8; 48], &[]).is_ok());
    kt_assert!(q.reset(&[9u8; 48], &[]).is_ok());
    kt_assert!(p.generate(&[], &mut a).is_ok());
    kt_assert!(q.generate(&[], &mut b).is_ok());
    kt_assert!(a != b);
    // A PR handle reseeds from kernel entropy on each request.
    let Ok(mut r) = alloc_rng_driver("drbg_pr_ctr_aes128") else {
        return TestResult::Fail("drbg_pr_ctr_aes128");
    };
    kt_assert!(r.generate(b"addtl", &mut a).is_ok());
    kt_assert!(r.reseed(&[], &[]).is_ok());
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_drbg_fresh_seeding);
