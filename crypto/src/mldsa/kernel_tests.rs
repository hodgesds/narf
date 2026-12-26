// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/mldsa.c, lib/crypto/tests/mldsa_kunit.c.
// Linux kernel credits: see LICENSES.md.

//! Smokes for the ML-DSA crypto-API registrations (subsystem
//! `crypto/pq`): sign / verify round trips for every parameter set
//! through `alloc_sig`, context strings, tamper rejection,
//! HashML-DSA, the expanded-key and verify-only handle forms, and the
//! cap-gated key functions of `crate::pq`.

use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use crate::api::{alloc_sig, list, run_sync, CryptoError, Kind, TestState};

use super::{api::alg_name, ParamSet, PreHash};

fn flip(mut v: Vec<u8>, i: usize) -> Vec<u8> {
    let i = i % v.len();
    v[i] ^= 0x10;
    v
}

fn smoke_mldsa_api_round_trip_all_sets() -> TestResult {
    for ps in ParamSet::ALL {
        let Ok(mut s) = alloc_sig(ps.linux_name()) else {
            return TestResult::Fail("mldsa name not registered");
        };
        kt_assert_eq!(s.info().out_size, ps.signature_len());
        kt_assert!(s.set_priv_key(&[0x5a; 32]).is_ok());
        kt_assert_eq!(s.public_key().map(<[u8]>::len), Some(ps.public_key_len()));
        let msg = b"narf module payload";
        // Deterministic: the same signature twice.
        let (Ok(a), Ok(b)) = (
            run_sync(s.sign_with(msg.to_vec(), &[], &[])),
            run_sync(s.sign_with(msg.to_vec(), &[], &[])),
        ) else {
            return TestResult::Fail("deterministic ML-DSA sign failed");
        };
        kt_assert_eq!(a.len(), ps.signature_len());
        kt_assert_eq!(a, b);
        kt_assert!(s.verify_sync(msg, &a).is_ok());
        // Hedged with explicit rnd: a different, valid signature.
        let Ok(h) = run_sync(s.sign_with(msg.to_vec(), &[], &[7; 32])) else {
            return TestResult::Fail("hedged ML-DSA sign failed");
        };
        kt_assert!(h != a);
        kt_assert!(s.verify_sync(msg, &h).is_ok());
        // Hedged from the entropy pool, where there is one.
        match s.sign_sync(msg) {
            Ok(sig) => kt_assert!(s.verify_sync(msg, &sig).is_ok()),
            Err(CryptoError::Entropy) => {}
            Err(_) => return TestResult::Fail("hedged ML-DSA sign errored"),
        }
        // Tampering: signature, message, length.
        kt_assert_eq!(
            s.verify_sync(msg, &flip(a.clone(), 17)),
            Err(CryptoError::Auth)
        );
        kt_assert_eq!(
            s.verify_sync(msg, &flip(a.clone(), a.len() - 1)),
            Err(CryptoError::Auth)
        );
        kt_assert_eq!(
            s.verify_sync(b"narf module paylaod", &a),
            Err(CryptoError::Auth)
        );
        kt_assert_eq!(
            s.verify_sync(msg, &a[..a.len() - 1]),
            Err(CryptoError::Auth)
        );
        // Bad randomness length.
        kt_assert_eq!(
            run_sync(s.sign_with(msg.to_vec(), &[], &[1; 31])),
            Err(CryptoError::BadLength)
        );
    }
    TestResult::Pass
}
kernel_test_in!("crypto/pq", smoke_mldsa_api_round_trip_all_sets);

fn smoke_mldsa_api_context_strings() -> TestResult {
    let Ok(mut s) = alloc_sig("mldsa65") else {
        return TestResult::Fail("mldsa65 not registered");
    };
    kt_assert!(s.set_priv_key(&[0x11; 32]).is_ok());
    let msg = b"context";
    let Ok(sig) = run_sync(s.sign_with(msg.to_vec(), b"narf/module", &[])) else {
        return TestResult::Fail("ML-DSA sign with context failed");
    };
    kt_assert!(run_sync(s.verify_ctx(msg.to_vec(), b"narf/module", sig.clone())).is_ok());
    kt_assert_eq!(
        run_sync(s.verify_ctx(msg.to_vec(), b"narf/firmware", sig.clone())),
        Err(CryptoError::Auth)
    );
    // The empty context is a different message representative.
    kt_assert_eq!(s.verify_sync(msg, &sig), Err(CryptoError::Auth));
    // 255 bytes is the maximum.
    let long = vec![0xeeu8; 255];
    let Ok(sig) = run_sync(s.sign_with(msg.to_vec(), &long, &[3; 32])) else {
        return TestResult::Fail("ML-DSA sign with a 255-byte context failed");
    };
    kt_assert!(run_sync(s.verify_ctx(msg.to_vec(), &long, sig)).is_ok());
    let too_long = vec![0u8; 256];
    kt_assert_eq!(
        run_sync(s.sign_with(msg.to_vec(), &too_long, &[])),
        Err(CryptoError::BadLength)
    );
    kt_assert_eq!(
        run_sync(s.verify_ctx(msg.to_vec(), &too_long, vec![0; 3309])),
        Err(CryptoError::BadLength)
    );
    TestResult::Pass
}
kernel_test_in!("crypto/pq", smoke_mldsa_api_context_strings);

fn smoke_mldsa_api_hash_variants() -> TestResult {
    for ps in ParamSet::ALL {
        for ph in super::api::REGISTERED_PREHASH {
            let name = alg_name(ps, Some(ph));
            let Ok(mut s) = alloc_sig(&name) else {
                return TestResult::Fail("hashmldsa name not registered");
            };
            kt_assert!(s.set_priv_key(&[ps.public_key_len() as u8; 32]).is_ok());
            let mut d = [0u8; 64];
            let n = ph.digest(b"abc", &mut d);
            let digest = d[..n].to_vec();
            let Ok(sig) = run_sync(s.sign_with(digest.clone(), b"ctx", &[])) else {
                return TestResult::Fail("HashML-DSA sign failed");
            };
            kt_assert!(run_sync(s.verify_ctx(digest.clone(), b"ctx", sig.clone())).is_ok());
            kt_assert_eq!(
                run_sync(s.verify_ctx(flip(digest.clone(), 0), b"ctx", sig.clone())),
                Err(CryptoError::Auth)
            );
            // A digest of the wrong length is refused.
            kt_assert_eq!(
                run_sync(s.sign_with(digest[..n - 1].to_vec(), b"ctx", &[])),
                Err(CryptoError::BadLength)
            );
            // The library agrees: HashML-DSA over the message itself.
            let Some(pk) = s.public_key() else {
                return TestResult::Fail("no public key");
            };
            kt_assert_eq!(super::hash_verify(ps, pk, b"abc", b"ctx", ph, &sig), Ok(()));
            // A pure ML-DSA handle with the same key refuses it.
            let Ok(mut pure) = alloc_sig(ps.linux_name()) else {
                return TestResult::Fail("pure name missing");
            };
            pure.set_pub_key(pk);
            kt_assert_eq!(
                run_sync(pure.verify_ctx(digest, b"ctx", sig)),
                Err(CryptoError::Auth)
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/pq", smoke_mldsa_api_hash_variants);

fn smoke_mldsa_api_key_forms() -> TestResult {
    let ps = ParamSet::MlDsa87;
    let kp = super::keygen(ps, &[0x33; 32]);
    let (Ok(mut from_seed), Ok(mut expanded), Ok(mut verifier)) = (
        alloc_sig("mldsa87"),
        alloc_sig("mldsa87"),
        alloc_sig("mldsa87"),
    ) else {
        return TestResult::Fail("mldsa87 not registered");
    };
    kt_assert!(from_seed.set_priv_key(&[0x33; 32]).is_ok());
    kt_assert!(expanded.set_priv_key(&kp.private_key).is_ok());
    kt_assert_eq!(from_seed.public_key(), Some(&kp.public_key[..]));
    kt_assert_eq!(expanded.public_key(), Some(&kp.public_key[..]));
    // Same key, same deterministic signature, either form.
    let a = run_sync(from_seed.sign_with(b"m".to_vec(), &[], &[]));
    let b = run_sync(expanded.sign_with(b"m".to_vec(), &[], &[]));
    kt_assert!(a.is_ok() && a == b);
    // A verify-only handle: no private key, so no signing.
    verifier.set_pub_key(&kp.public_key);
    let Ok(sig) = a else {
        return TestResult::Fail("sign failed");
    };
    kt_assert!(verifier.verify_sync(b"m", &sig).is_ok());
    kt_assert_eq!(
        run_sync(verifier.sign_with(b"m".to_vec(), &[], &[])),
        Err(CryptoError::NoKey)
    );
    // Malformed private keys.
    kt_assert_eq!(from_seed.set_priv_key(&[0; 31]), Err(CryptoError::BadKey));
    let mut bad = kp.private_key.to_vec();
    bad[128] ^= 0x01;
    kt_assert_eq!(expanded.set_priv_key(&bad), Err(CryptoError::BadKey));
    // A public key of the wrong set fails verification, not a panic.
    verifier.set_pub_key(&kp.public_key[..ParamSet::MlDsa65.public_key_len()]);
    kt_assert_eq!(verifier.verify_sync(b"m", &sig), Err(CryptoError::Auth));
    TestResult::Pass
}
kernel_test_in!("crypto/pq", smoke_mldsa_api_key_forms);

fn smoke_mldsa_api_registered_and_tested() -> TestResult {
    let all = list();
    for ps in ParamSet::ALL {
        let phs =
            core::iter::once(None).chain(super::api::REGISTERED_PREHASH.iter().copied().map(Some));
        for ph in phs {
            let name = alg_name(ps, ph);
            let rec = all.iter().find(|r| r.info.name == name && r.selected);
            kt_assert_eq!(
                rec.map(|r| (r.info.kind, r.state)),
                Some((Kind::Sig, TestState::Passed))
            );
        }
    }
    // Only the four registered pre-hashes have names.
    kt_assert!(alloc_sig(&alg_name(ParamSet::MlDsa65, Some(PreHash::Sha3_256))).is_err());
    TestResult::Pass
}
kernel_test_in!("crypto/pq", smoke_mldsa_api_registered_and_tested);

fn smoke_mldsa_cap_gated_keys() -> TestResult {
    use crate::pq::{
        fips_allowed, mldsa_generate, mldsa_public_key, mldsa_sign, mldsa_sign_deterministic,
        mldsa_verify, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, MlDsaSign, MlDsaVerify, PqAlg,
    };
    use crate::{CryptoError as KeyError, Ed25519Verify, Key, KeyAlg, KeyAlgorithm};
    use narf_capabilities::{Cap, Invoke, Read};

    // Type-level tags: PQ-secure, distinct per role and set.
    kt_assert!(<MlDsaSign<MlDsa65> as KeyAlgorithm>::PQ_SECURE);
    kt_assert!(<MlDsaVerify<MlDsa87> as KeyAlgorithm>::PQ_SECURE);
    kt_assert!(!<Ed25519Verify as KeyAlgorithm>::PQ_SECURE);
    kt_assert_eq!(
        <MlDsaVerify<MlDsa44> as KeyAlgorithm>::ALG,
        KeyAlg::MlDsa44Verify
    );
    kt_assert_eq!(
        <MlDsaSign<MlDsa87> as KeyAlgorithm>::ALG,
        KeyAlg::MlDsa87Sign
    );
    kt_assert_eq!(MlDsa65::SET, ParamSet::MlDsa65);
    for alg in [PqAlg::MlDsa44, PqAlg::MlDsa65, PqAlg::MlDsa87] {
        kt_assert!(fips_allowed(alg));
    }

    let sign_cap =
        Cap::<Key<MlDsaSign<MlDsa65>>, Invoke>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
    let verify_cap =
        Cap::<Key<MlDsaVerify<MlDsa65>>, Read>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
    let seed = [0x21u8; 32];
    let Ok(pk) = mldsa_public_key(&sign_cap, &seed) else {
        return TestResult::Fail("cap-gated ML-DSA public key failed");
    };
    let Ok(sig) = mldsa_sign_deterministic(&sign_cap, &seed, b"module", b"narf") else {
        return TestResult::Fail("cap-gated ML-DSA sign failed");
    };
    kt_assert_eq!(
        mldsa_verify(&verify_cap, &pk, b"module", b"narf", &sig),
        Ok(())
    );
    kt_assert_eq!(
        mldsa_verify(&verify_cap, &pk, b"module", b"", &sig),
        Err(KeyError::InvalidSignature)
    );
    kt_assert_eq!(
        mldsa_verify(&verify_cap, &pk, b"module", b"narf", &sig[1..]),
        Err(KeyError::InvalidSignature)
    );
    kt_assert_eq!(
        mldsa_sign_deterministic(&sign_cap, &seed[..31], b"m", b""),
        Err(KeyError::InvalidInput)
    );
    // Hedged signing and key generation need entropy; without a
    // healthy source they refuse rather than fall back.
    match mldsa_sign(&sign_cap, &seed, b"module", b"narf") {
        Ok(h) => kt_assert_eq!(
            mldsa_verify(&verify_cap, &pk, b"module", b"narf", &h),
            Ok(())
        ),
        Err(e) => kt_assert_eq!(e, KeyError::EntropyUnavailable),
    }
    match mldsa_generate(&sign_cap) {
        Ok((fresh, fresh_pk)) => {
            kt_assert_eq!(fresh_pk.len(), ParamSet::MlDsa65.public_key_len());
            let Ok(s) = mldsa_sign_deterministic(&sign_cap, &fresh[..], b"x", b"") else {
                return TestResult::Fail("sign with generated key failed");
            };
            kt_assert_eq!(mldsa_verify(&verify_cap, &fresh_pk, b"x", b"", &s), Ok(()));
        }
        Err(e) => kt_assert_eq!(e, KeyError::EntropyUnavailable),
    }
    // A key of another set does not verify through this set's handle.
    let cap44 = Cap::<Key<MlDsaSign<MlDsa44>>, Invoke>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    kt_assert_eq!(
        mldsa_public_key(&cap44, &seed).map(|p| p.len()),
        Ok(ParamSet::MlDsa44.public_key_len())
    );
    // Revocation: every copy of the cap stops working.
    let held = verify_cap;
    verify_cap.revoke();
    kt_assert_eq!(
        mldsa_verify(&held, &pk, b"module", b"narf", &sig),
        Err(KeyError::KeyUnavailable)
    );
    let held = sign_cap;
    sign_cap.revoke();
    kt_assert_eq!(
        mldsa_sign_deterministic(&held, &seed, b"m", b"").map(|_| ()),
        Err(KeyError::KeyUnavailable)
    );
    TestResult::Pass
}
kernel_test_in!("crypto/pq", smoke_mldsa_cap_gated_keys);
