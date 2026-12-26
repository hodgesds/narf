// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel smokes for the post-quantum and X25519 algorithms through the
//! crypto API and the cap-gated `pq` surface (subsystem `crypto/pq`).
//! Known-answer coverage is the registry self-tests and the host ACVP
//! runs; these check the registered paths end to end on the target.

extern crate alloc;

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::api::{self, CryptoError};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or(0))
        .collect()
}

/// One keygen → encaps → decaps through `alloc_kem`.
struct KemRound {
    /// The handle, holding the decapsulation key.
    k: api::KemTfm,
    ek: Vec<u8>,
    ct: Vec<u8>,
    ss: Vec<u8>,
}

/// Run a [`KemRound`] for `name`, checking sizes and agreement.
fn kem_round(name: &str) -> Result<KemRound, &'static str> {
    let mut k = api::alloc_kem(name).map_err(|_| "alloc_kem failed")?;
    let sz = k.sizes().map_err(|_| "sizes")?;
    let ek = k.keygen().map_err(|_| "keygen failed")?;
    if ek.len() != sz.ek {
        return Err("encapsulation key has the wrong length");
    }
    let (ct, ss) = k.encaps(&ek).map_err(|_| "encaps failed")?;
    if ct.len() != sz.ct || ss.len() != sz.ss {
        return Err("ciphertext or secret has the wrong length");
    }
    let back = k.decaps(&ct).map_err(|_| "decaps failed")?;
    if back[..] != ss[..] {
        return Err("decapsulated secret differs");
    }
    Ok(KemRound {
        k,
        ek,
        ct,
        ss: ss.to_vec(),
    })
}

fn smoke_crypto_pq_mlkem_round_trip() -> TestResult {
    for name in ["mlkem512", "mlkem768", "mlkem1024"] {
        if let Err(e) = kem_round(name) {
            return TestResult::Fail(e);
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/pq", smoke_crypto_pq_mlkem_round_trip);

fn smoke_crypto_pq_mlkem_implicit_rejection() -> TestResult {
    let KemRound { k, mut ct, ss, .. } = match kem_round("mlkem768") {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    ct[5] ^= 0x10;
    // FIPS 203 §6.3: a modified ciphertext decapsulates without error
    // to J(z ‖ c), unrelated to the real secret and the same each time.
    let (Ok(a), Ok(b)) = (k.decaps(&ct), k.decaps(&ct)) else {
        return TestResult::Fail("decaps of a modified ciphertext errored");
    };
    if a[..] == ss[..] || a[..] != b[..] {
        return TestResult::Fail("implicit rejection secret wrong");
    }
    if k.decaps(&ct[1..]) != Err(CryptoError::BadLength) {
        return TestResult::Fail("short ciphertext accepted");
    }
    TestResult::Pass
}
kernel_test_in!("crypto/pq", smoke_crypto_pq_mlkem_implicit_rejection);

fn smoke_crypto_pq_mlkem_rejects_bad_ek() -> TestResult {
    let KemRound { k, mut ek, .. } = match kem_round("mlkem512") {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    // FIPS 203 §7.2: a coefficient ≥ q fails the modulus check.
    ek[0] = 0xff;
    ek[1] |= 0x0f;
    if k.encaps(&ek).map(|_| ()) != Err(CryptoError::BadKey) {
        return TestResult::Fail("encaps accepted a non-reduced key");
    }
    if k.encaps(&ek[1..]).is_ok() {
        return TestResult::Fail("encaps accepted a short key");
    }
    TestResult::Pass
}
kernel_test_in!("crypto/pq", smoke_crypto_pq_mlkem_rejects_bad_ek);

fn smoke_crypto_pq_hybrid_agreement() -> TestResult {
    for (name, ss_len) in [("x25519-mlkem768", 64), ("xwing", 32)] {
        match kem_round(name) {
            Ok(r) if r.ss.len() == ss_len => {}
            Ok(_) => return TestResult::Fail("hybrid secret has the wrong length"),
            Err(e) => return TestResult::Fail(e),
        }
    }
    // X25519MLKEM768 refuses a small-order X25519 share (draft §4.3).
    let KemRound { k, mut ek, .. } = match kem_round("x25519-mlkem768") {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    ek[1184..].fill(0);
    if k.encaps(&ek).map(|_| ()) != Err(CryptoError::BadKey) {
        return TestResult::Fail("x25519-mlkem768 accepted a zero X25519 share");
    }
    TestResult::Pass
}
kernel_test_in!("crypto/pq", smoke_crypto_pq_hybrid_agreement);

fn smoke_crypto_pq_x25519_kpp() -> TestResult {
    // RFC 7748 §6.1.
    let alice = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let alice_pub = unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let bob_pub = unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared = unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    for (secret, public, peer) in [(&alice, &alice_pub, &bob_pub), (&bob, &bob_pub, &alice_pub)] {
        let Ok(mut kpp) = api::alloc_kpp("curve25519") else {
            return TestResult::Fail("alloc_kpp(curve25519) failed");
        };
        kpp.set_secret(secret);
        match api::run_sync(kpp.public_key()) {
            Ok(p) if p == *public => {}
            _ => return TestResult::Fail("X25519 public key differs from RFC 7748"),
        }
        match api::run_sync(kpp.shared_secret(peer.clone())) {
            Ok(k) if k == shared => {}
            _ => return TestResult::Fail("X25519 shared secret differs from RFC 7748"),
        }
        // u = 0 and u = 1 have small order: all-zero result, refused.
        for low in [[0u8; 32], {
            let mut one = [0u8; 32];
            one[0] = 1;
            one
        }] {
            if api::run_sync(kpp.shared_secret(low.to_vec())) != Err(CryptoError::BadKey) {
                return TestResult::Fail("X25519 accepted a small-order peer value");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/pq", smoke_crypto_pq_x25519_kpp);

fn smoke_crypto_pq_slhdsa_fast_sets() -> TestResult {
    // One fast set per hash family (each sign is ~10⁵ hashes; the first
    // lookup also runs the registration self-test).
    for (name, n) in [("slhdsa-shake-128f", 16), ("slhdsa-sha2-128f", 16)] {
        let Ok(mut s) = api::alloc_sig(name) else {
            return TestResult::Fail("alloc_sig(slhdsa) failed");
        };
        let seeds: Vec<u8> = (0..3 * n as u8).collect();
        if s.set_priv_key(&seeds).is_err() || s.public_key().map(<[u8]>::len) != Some(2 * n) {
            return TestResult::Fail("SLH-DSA key from seeds refused");
        }
        let msg = b"narf slh-dsa smoke".to_vec();
        let Ok(sig) = api::run_sync(s.sign_with(msg.clone(), b"ctx", &[7u8; 16])) else {
            return TestResult::Fail("SLH-DSA sign failed");
        };
        if api::run_sync(s.verify_ctx(msg.clone(), b"ctx", sig.clone())).is_err() {
            return TestResult::Fail("SLH-DSA signature did not verify");
        }
        if api::run_sync(s.verify_ctx(msg.clone(), b"ctX", sig.clone())) != Err(CryptoError::Auth) {
            return TestResult::Fail("SLH-DSA verified under another context");
        }
        let mut bad = sig;
        bad[100] ^= 1;
        if api::run_sync(s.verify_ctx(msg, b"ctx", bad)) != Err(CryptoError::Auth) {
            return TestResult::Fail("SLH-DSA verified a modified signature");
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/pq", smoke_crypto_pq_slhdsa_fast_sets);

fn smoke_crypto_pq_cap_gated() -> TestResult {
    use crate::pq::{
        fips_allowed, kem_decapsulate, kem_encapsulate, kem_keypair, slhdsa_sign, slhdsa_verify,
        HybridMode, Kem, MlKem768, PqAlg, SlhDsaShake128f, XWing,
    };
    use crate::Key;
    use narf_capabilities::{Cap, Grant, Read};

    fn kem<A: Kem>() -> Result<(), &'static str> {
        let grant = Cap::<Key<A>, Grant>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
        let read = Cap::<Key<A>, Read>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
        let (ek, dk) = kem_keypair(&grant).map_err(|_| "kem_keypair failed")?;
        let (ct, ss) = kem_encapsulate(&read, &ek).map_err(|_| "kem_encapsulate failed")?;
        let back = kem_decapsulate(&grant, &dk, &ct).map_err(|_| "kem_decapsulate failed")?;
        if back[..] != ss[..] {
            return Err("cap-gated KEM secrets differ");
        }
        Ok(())
    }
    if let Err(e) = kem::<MlKem768>().and_then(|_| kem::<XWing>()) {
        return TestResult::Fail(e);
    }

    let grant = Cap::<Key<SlhDsaShake128f>, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let read = Cap::<Key<SlhDsaShake128f>, Read>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let seeds = [3u8; 48];
    let Ok(sig) = slhdsa_sign(&grant, &seeds, b"m", b"") else {
        return TestResult::Fail("slhdsa_sign failed");
    };
    let Ok(pk) = api::alloc_sig("slhdsa-shake-128f").and_then(|mut s| {
        s.set_priv_key(&seeds)?;
        s.public_key().map(<[u8]>::to_vec).ok_or(CryptoError::NoKey)
    }) else {
        return TestResult::Fail("SLH-DSA public key unavailable");
    };
    if slhdsa_verify(&read, &pk, b"m", b"", &sig).is_err()
        || slhdsa_verify(&read, &pk, b"n", b"", &sig).is_ok()
    {
        return TestResult::Fail("cap-gated SLH-DSA verify wrong");
    }

    if !HybridMode::Hybrid.admits(XWing::MODE)
        || HybridMode::Hybrid.admits(PqAlg::X25519.mode())
        || HybridMode::PqOnly.admits(HybridMode::Hybrid)
        || !fips_allowed(PqAlg::X25519MlKem768)
    {
        return TestResult::Fail("HybridMode policy wrong");
    }
    TestResult::Pass
}
kernel_test_in!("crypto/pq", smoke_crypto_pq_cap_gated);
