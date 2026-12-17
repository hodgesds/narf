// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/testmgr.c, crypto/rsa.c,
// crypto/ecdsa.c, crypto/ecdsa-x962.c, crypto/ecdh.c.
// Linux kernel credits: see LICENSES.md.

//! Smokes for the asymmetric algorithms through the registry
//! (subsystem `crypto/akcipher`): known answers at several key sizes,
//! range checks and malformed keys, the PKCS #1 v1.5 templates and
//! their re-instantiation over a better inner `rsa`, ECDSA P-384/P-521,
//! ECDH P-384 and the `x962(...)` / `p1363(...)` encodings. Big-number work is on the heap
//! inside the implementations; these functions hold only handles and
//! byte vectors.

use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use super::super::asym_kat::*;
use super::super::*;
use crate::rsa::{der_seq, der_uint, parse_private_der, parse_public_der};

fn hex(s: &str) -> Vec<u8> {
    let d = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    };
    let b: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    b.chunks(2).map(|p| (d(p[0]) << 4) | d(p[1])).collect()
}

/// Big-endian `x + d` for a small signed `d` (no length change).
fn be_add(x: &[u8], d: i16) -> Vec<u8> {
    let mut out = x.to_vec();
    let mut carry = i32::from(d);
    for b in out.iter_mut().rev() {
        let v = i32::from(*b) + carry;
        *b = v.rem_euclid(256) as u8;
        carry = v.div_euclid(256);
        if carry == 0 {
            break;
        }
    }
    out
}

fn rsa_tfm(pk: &[u8], sk: &[u8]) -> Option<AkcipherTfm> {
    let mut t = alloc_akcipher("rsa").ok()?;
    t.set_pub_key(pk);
    t.set_priv_key(sk);
    Some(t)
}

/// `RSAPublicKey` from raw components.
fn pub_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    der_uint(&mut body, n);
    der_uint(&mut body, e);
    der_seq(&body)
}

/// `RSAPrivateKey` from raw components (version first).
fn priv_der(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        der_uint(&mut body, p);
    }
    der_seq(&body)
}

fn smoke_akcipher_rsa_known_answers() -> TestResult {
    for (sk, pk, m, c) in [
        (RSA1024_SK, RSA1024_PK, RSA1024_RAW_M, RSA1024_RAW_C),
        (RSA4096_SK, RSA4096_PK, RSA4096_RAW_M, RSA4096_RAW_C),
    ] {
        let Some(t) = rsa_tfm(&hex(pk), &hex(sk)) else {
            return TestResult::Fail("rsa not registered");
        };
        let (m, c) = (hex(m), hex(c));
        kt_assert_eq!(run_sync(t.encrypt(m.clone())), Ok(c.clone()));
        kt_assert_eq!(run_sync(t.decrypt(c)), Ok(m));
    }
    let rec = list().into_iter().find(|r| r.info.driver == "rsa-generic");
    kt_assert_eq!(
        rec.map(|r| (r.info.kind, r.state)),
        Some((Kind::Akcipher, TestState::Passed))
    );
    TestResult::Pass
}
kernel_test_in!("crypto/akcipher", smoke_akcipher_rsa_known_answers);

fn smoke_akcipher_rsa_round_trip() -> TestResult {
    let Some(t) = rsa_tfm(&hex(RSA2048_PK), &hex(RSA2048_SK)) else {
        return TestResult::Fail("rsa not registered");
    };
    // Decrypt-then-encrypt and encrypt-then-decrypt on a few values,
    // including the smallest and largest the range check admits.
    let n = parse_public_der(&hex(RSA2048_PK)).map(|p| p.n.to_vec());
    let Ok(n) = n else {
        return TestResult::Fail("KAT key does not parse");
    };
    for x in [vec![2u8], vec![0x5a; 200], be_add(&n, -2)] {
        let Ok(y) = run_sync(t.decrypt(x.clone())) else {
            return TestResult::Fail("rsa decrypt failed");
        };
        kt_assert_eq!(y.len(), 256);
        let back = run_sync(t.encrypt(y));
        let mut want = vec![0u8; 256 - x.len()];
        want.extend_from_slice(&x);
        kt_assert_eq!(back, Ok(want));
    }
    // Leading zero bytes beyond the modulus length are only padding.
    let mut padded = vec![0u8; 300];
    padded[299] = 7;
    kt_assert!(run_sync(t.encrypt(padded)).is_ok());
    TestResult::Pass
}
kernel_test_in!("crypto/akcipher", smoke_akcipher_rsa_round_trip);

fn smoke_akcipher_rsa_range_checks() -> TestResult {
    let Some(t) = rsa_tfm(&hex(RSA2048_PK), &hex(RSA2048_SK)) else {
        return TestResult::Fail("rsa not registered");
    };
    let Ok(n) = parse_public_der(&hex(RSA2048_PK)).map(|p| p.n.to_vec()) else {
        return TestResult::Fail("KAT key does not parse");
    };
    let (nm1, np1) = (be_add(&n, -1), be_add(&n, 1));
    let mut long = vec![1u8];
    long.extend_from_slice(&[0u8; 256]);
    // SP 800-56B §7.1.1: 1 < x < n − 1, as Linux rsa_check_payload.
    for bad in [vec![], vec![0u8], vec![1u8], nm1, n, np1, long] {
        kt_assert_eq!(
            run_sync(t.encrypt(bad.clone())),
            Err(CryptoError::BadLength)
        );
        kt_assert_eq!(run_sync(t.decrypt(bad)), Err(CryptoError::BadLength));
    }
    let empty = alloc_akcipher("rsa");
    kt_assert!(empty.is_ok());
    if let Ok(e) = empty {
        kt_assert_eq!(run_sync(e.encrypt(vec![2])), Err(CryptoError::NoKey));
        kt_assert_eq!(run_sync(e.decrypt(vec![2])), Err(CryptoError::NoKey));
    }
    TestResult::Pass
}
kernel_test_in!("crypto/akcipher", smoke_akcipher_rsa_range_checks);

fn smoke_akcipher_rsa_malformed_keys() -> TestResult {
    let pk = hex(RSA2048_PK);
    let sk = hex(RSA2048_SK);
    let (Ok(pp), Ok(sp)) = (parse_public_der(&pk), parse_private_der(&sk)) else {
        return TestResult::Fail("KAT keys do not parse");
    };
    let msg = vec![0x42u8; 32];
    let mut bad_pub: Vec<Vec<u8>> = Vec::new();
    bad_pub.push(pk[..pk.len() - 1].to_vec()); // truncated
    let mut trailing = pk.clone();
    trailing.push(0);
    bad_pub.push(trailing); // data after the SEQUENCE
    let mut tag = pk.clone();
    tag[0] = 0x31;
    bad_pub.push(tag); // SET, not SEQUENCE
    let mut long_len = vec![0x30, 0x83, 0x00, 0x01, 0x0a];
    long_len.extend_from_slice(&pk[4..]);
    bad_pub.push(long_len); // non-minimal length form
                            // pk[8] is n's sign byte (00) and pk[9] its first magnitude byte.
    let mut neg = pk.clone();
    neg[8] = 0x80;
    bad_pub.push(neg); // negative n
    let mut nonmin = pk.clone();
    nonmin[9] = 0x37;
    bad_pub.push(nonmin); // a sign byte the value does not need
    let mut even = pp.n.to_vec();
    even[255] &= 0xfe;
    bad_pub.push(pub_der(&even, pp.e));
    bad_pub.push(pub_der(&pp.n[..96], pp.e)); // 768-bit modulus
    bad_pub.push(pub_der(pp.n, &[1])); // e = 1
    bad_pub.push(pub_der(pp.n, &[0x01, 0x00, 0x00])); // even e
    bad_pub.push(pub_der(pp.n, pp.n)); // e = n
    for k in &bad_pub {
        let Ok(mut t) = alloc_akcipher("rsa") else {
            return TestResult::Fail("rsa not registered");
        };
        t.set_pub_key(k);
        kt_assert_eq!(run_sync(t.encrypt(msg.clone())), Err(CryptoError::BadKey));
    }

    let mut flipped_q = sp.q.to_vec();
    flipped_q[10] ^= 1;
    let (v0, v1): (&[u8], &[u8]) = (&[], &[1]);
    let bad_priv = [
        priv_der(&[v1, sp.n, sp.e, sp.d, sp.p, sp.q, sp.dp, sp.dq, sp.qinv]),
        priv_der(&[
            v0, sp.n, sp.e, sp.d, sp.p, &flipped_q, sp.dp, sp.dq, sp.qinv,
        ]),
        priv_der(&[v0, sp.n, sp.e, sp.d, sp.p, sp.q, sp.p, sp.dq, sp.qinv]),
        priv_der(&[v0, sp.n, sp.e, sp.d, sp.p, sp.q, sp.dp, sp.dq, v0]),
        priv_der(&[v0, sp.n, sp.e, sp.d, sp.p, sp.q, sp.dp, sp.dq]),
        priv_der(&[v0, sp.n, sp.e, sp.d, sp.p, sp.q, sp.dp, sp.dq, sp.qinv, v1]),
    ];
    for k in &bad_priv {
        let Ok(mut t) = alloc_akcipher("rsa") else {
            return TestResult::Fail("rsa not registered");
        };
        t.set_priv_key(k);
        kt_assert_eq!(run_sync(t.decrypt(msg.clone())), Err(CryptoError::BadKey));
    }
    // A key whose CRT exponent disagrees with e parses, but the result
    // fails its public-exponent check and is withheld.
    let mut wrong_dq = sp.dq.to_vec();
    wrong_dq[20] ^= 4;
    let Ok(mut t) = alloc_akcipher("rsa") else {
        return TestResult::Fail("rsa not registered");
    };
    t.set_priv_key(&priv_der(&[
        v0, sp.n, sp.e, sp.d, sp.p, sp.q, sp.dp, &wrong_dq, sp.qinv,
    ]));
    kt_assert_eq!(run_sync(t.decrypt(msg)), Err(CryptoError::Hardware));
    TestResult::Pass
}
kernel_test_in!("crypto/akcipher", smoke_akcipher_rsa_malformed_keys);

/// The `pkcs1pad(rsa)` vector (OpenSSL ciphertext).
fn pad_vector() -> Option<&'static testmgr::AkVector> {
    ak_kat("pkcs1pad(rsa)")?.first()
}

fn pkcs1pad_tfm() -> Option<AkcipherTfm> {
    let mut t = alloc_akcipher("pkcs1pad(rsa)").ok()?;
    t.set_pub_key(&hex(RSA2048_PK));
    t.set_priv_key(&hex(RSA2048_SK));
    Some(t)
}

fn smoke_akcipher_pkcs1pad_round_trip() -> TestResult {
    let Some(t) = pkcs1pad_tfm() else {
        return TestResult::Fail("pkcs1pad(rsa) not instantiated");
    };
    kt_assert!(t.info().driver.starts_with("pkcs1pad("));
    kt_assert_eq!(t.info().kind, Kind::Akcipher);
    let k = 256;
    for len in [0usize, 1, 17, k - 11] {
        let m: Vec<u8> = (0..len).map(|i| (i as u8) ^ 0xa5).collect();
        let (Ok(c1), Ok(c2)) = (
            run_sync(t.encrypt(m.clone())),
            run_sync(t.encrypt(m.clone())),
        ) else {
            return TestResult::Fail("pkcs1pad encrypt failed");
        };
        kt_assert_eq!(c1.len(), k);
        // Fresh random padding: two encryptions differ.
        kt_assert!(c1 != c2);
        kt_assert_eq!(run_sync(t.decrypt(c1)), Ok(m.clone()));
        kt_assert_eq!(run_sync(t.decrypt(c2)), Ok(m));
    }
    // The OpenSSL ciphertext of the vector decrypts.
    let Some(v) = pad_vector() else {
        return TestResult::Fail("no pkcs1pad(rsa) vector");
    };
    kt_assert_eq!(run_sync(t.decrypt(hex(v.ct))), Ok(hex(v.msg)));
    TestResult::Pass
}
kernel_test_in!("crypto/akcipher", smoke_akcipher_pkcs1pad_round_trip);

fn smoke_akcipher_pkcs1pad_rejects() -> TestResult {
    let (Some(t), Some(raw), Some(v)) = (
        pkcs1pad_tfm(),
        rsa_tfm(&hex(RSA2048_PK), &hex(RSA2048_SK)),
        pad_vector(),
    ) else {
        return TestResult::Fail("pkcs1pad(rsa) not instantiated");
    };
    let k = 256;
    // More than k − 11 bytes of message.
    kt_assert_eq!(
        run_sync(t.encrypt(vec![1; k - 10])),
        Err(CryptoError::BadLength)
    );
    // Decryption takes exactly k bytes.
    kt_assert_eq!(
        run_sync(t.decrypt(vec![1; k - 1])),
        Err(CryptoError::BadLength)
    );
    kt_assert_eq!(
        run_sync(t.decrypt(vec![1; k + 1])),
        Err(CryptoError::BadLength)
    );
    // A ciphertext not below n.
    kt_assert_eq!(
        run_sync(t.decrypt(vec![0xff; k])),
        Err(CryptoError::BadLength)
    );
    // A corrupted ciphertext decrypts to garbage, refused.
    let mut c = hex(v.ct);
    c[k / 2] ^= 1;
    kt_assert_eq!(run_sync(t.decrypt(c)), Err(CryptoError::Auth));
    // Hand-built blocks through raw RSA: only `00 02 PS(≥ 8) 00 M` decodes.
    let block = |head: [u8; 2], ps: usize, sep: bool| -> Vec<u8> {
        let mut em = vec![0x42u8; k];
        em[..2].copy_from_slice(&head);
        if sep {
            em[2 + ps] = 0;
        }
        em
    };
    for (em, ok) in [
        (block([0, 2], 8, true), true),
        (block([0, 2], 200, true), true),
        (block([0, 2], 7, true), false),
        (block([0, 2], 0, true), false),
        (block([0, 2], 0, false), false),
        (block([0, 1], 8, true), false),
        (block([1, 2], 8, true), false),
    ] {
        let Ok(c) = run_sync(raw.encrypt(em.clone())) else {
            return TestResult::Fail("raw encrypt failed");
        };
        let r = run_sync(t.decrypt(c));
        if ok {
            let sep = em.iter().skip(2).position(|&b| b == 0).unwrap_or(0) + 2;
            kt_assert_eq!(r, Ok(em[sep + 1..].to_vec()));
        } else {
            kt_assert_eq!(r, Err(CryptoError::Auth));
        }
    }
    // A message ending in its own zero bytes keeps them.
    let Ok(c) = run_sync(t.encrypt(vec![0, 0])) else {
        return TestResult::Fail("encrypt of zeros failed");
    };
    kt_assert_eq!(run_sync(t.decrypt(c)), Ok(vec![0, 0]));
    // No keys.
    let Ok(bare) = alloc_akcipher("pkcs1pad(rsa)") else {
        return TestResult::Fail("pkcs1pad(rsa) lookup");
    };
    kt_assert_eq!(run_sync(bare.encrypt(vec![1])), Err(CryptoError::NoKey));
    kt_assert_eq!(run_sync(bare.decrypt(vec![1; k])), Err(CryptoError::NoKey));
    // A malformed key is refused before any padding is drawn.
    let mut bad = alloc_akcipher("pkcs1pad(rsa)").ok();
    if let Some(b) = bad.as_mut() {
        b.set_pub_key(&hex(RSA2048_PK)[..100]);
        kt_assert_eq!(run_sync(b.encrypt(vec![1])), Err(CryptoError::BadKey));
    }
    // Not a template this registry knows, or an inner without one.
    kt_assert!(alloc_akcipher("pkcs1pad(sha256)").is_err());
    kt_assert!(alloc_akcipher("pkcs1pad(rsa").is_err());
    TestResult::Pass
}
kernel_test_in!("crypto/akcipher", smoke_akcipher_pkcs1pad_rejects);

/// Every hash Linux's `rsassa-pkcs1` names, with its digest length.
const PKCS1_HASHES: &[(&str, usize)] = &[
    ("md5", 16),
    ("sha1", 20),
    ("rmd160", 20),
    ("sha224", 28),
    ("sha256", 32),
    ("sha384", 48),
    ("sha512", 64),
    ("sha3-256", 32),
    ("sha3-384", 48),
    ("sha3-512", 64),
];

fn pkcs1_tfm(hash: &str) -> Option<SigTfm> {
    let mut s = alloc_sig(&alloc::format!("pkcs1(rsa,{hash})")).ok()?;
    s.set_priv_key(&hex(RSA2048_SK)).ok()?;
    Some(s)
}

fn smoke_sig_pkcs1_rsa_sign_verify() -> TestResult {
    let k = 256;
    for &(hash, dlen) in PKCS1_HASHES {
        let Some(s) = pkcs1_tfm(hash) else {
            return TestResult::Fail("pkcs1(rsa,<hash>) not instantiated");
        };
        kt_assert_eq!(s.public_key(), Some(&hex(RSA2048_PK)[..]));
        let d: Vec<u8> = (0..dlen).map(|i| i as u8 * 7 + 1).collect();
        let Ok(sig) = s.sign_sync(&d) else {
            return TestResult::Fail("pkcs1 sign failed");
        };
        kt_assert_eq!(sig.len(), k);
        // Deterministic.
        kt_assert_eq!(s.sign_sync(&d), Ok(sig.clone()));
        kt_assert_eq!(s.verify_sync(&d, &sig), Ok(()));
        // Verification needs only the public key.
        let Ok(mut v) = alloc_sig(&alloc::format!("pkcs1(rsa,{hash})")) else {
            return TestResult::Fail("pkcs1 lookup");
        };
        v.set_pub_key(&hex(RSA2048_PK));
        kt_assert_eq!(v.verify_sync(&d, &sig), Ok(()));
        let mut t = sig.clone();
        t[k - 1] ^= 0x80;
        kt_assert_eq!(v.verify_sync(&d, &t), Err(CryptoError::Auth));
        let mut e = d.clone();
        e[0] ^= 1;
        kt_assert_eq!(v.verify_sync(&e, &sig), Err(CryptoError::Auth));
        // The digest must have the hash's length; the signature k bytes.
        kt_assert_eq!(s.sign_sync(&d[1..]), Err(CryptoError::BadLength));
        kt_assert_eq!(v.verify_sync(&d[1..], &sig), Err(CryptoError::BadLength));
        kt_assert_eq!(v.verify_sync(&d, &sig[1..]), Err(CryptoError::BadLength));
    }
    TestResult::Pass
}
kernel_test_in!("crypto/akcipher", smoke_sig_pkcs1_rsa_sign_verify);

fn smoke_sig_pkcs1_rsa_rejects() -> TestResult {
    let k = 256;
    let (Some(s256), Some(s3), Some(none)) = (
        pkcs1_tfm("sha256"),
        pkcs1_tfm("sha3-256"),
        pkcs1_tfm("none"),
    ) else {
        return TestResult::Fail("pkcs1 templates not instantiated");
    };
    let d = vec![0x11u8; 32];
    let Ok(sig) = s256.sign_sync(&d) else {
        return TestResult::Fail("pkcs1 sign failed");
    };
    // The DigestInfo binds the hash: same digest, other hash.
    kt_assert_eq!(s3.verify_sync(&d, &sig), Err(CryptoError::Auth));
    // `none`: any digest that fits k − 11, no DigestInfo.
    let Ok(raw) = none.sign_sync(&d) else {
        return TestResult::Fail("pkcs1 none sign failed");
    };
    kt_assert!(raw != sig);
    kt_assert_eq!(none.verify_sync(&d, &raw), Ok(()));
    kt_assert_eq!(none.verify_sync(&d, &sig), Err(CryptoError::Auth));
    kt_assert!(none.sign_sync(&vec![3u8; k - 11]).is_ok());
    kt_assert_eq!(
        none.sign_sync(&vec![3u8; k - 10]),
        Err(CryptoError::BadLength)
    );
    // A signature value not below n.
    kt_assert_eq!(s256.verify_sync(&d, &vec![0xff; k]), Err(CryptoError::Auth));
    // Contexts are refused.
    kt_assert_eq!(
        run_sync(s256.sign_with(d.clone(), b"ctx", &[])),
        Err(CryptoError::BadLength)
    );
    kt_assert_eq!(
        run_sync(s256.verify_ctx(d.clone(), b"ctx", sig.clone())),
        Err(CryptoError::BadLength)
    );
    // Malformed private keys fail at set_priv_key.
    let Ok(mut b) = alloc_sig("pkcs1(rsa,sha256)") else {
        return TestResult::Fail("pkcs1 lookup");
    };
    kt_assert_eq!(b.set_priv_key(&hex(RSA2048_PK)), Err(CryptoError::BadKey));
    kt_assert_eq!(
        b.set_priv_key(&hex(RSA2048_SK)[..200]),
        Err(CryptoError::BadKey)
    );
    // Names with no such hash or inner.
    for name in [
        "pkcs1(rsa,sha1024)",
        "pkcs1(rsa)",
        "pkcs1(rsa,)",
        "pkcs1(sha256,sha256)",
        "pkcs1(rsa,sha256",
    ] {
        kt_assert!(alloc_sig(name).is_err());
    }
    TestResult::Pass
}
kernel_test_in!("crypto/akcipher", smoke_sig_pkcs1_rsa_rejects);

/// Counts operations, delegating to the generic `rsa`.
struct CountingRsa;

static COUNTED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

impl AkcipherImpl for CountingRsa {
    fn encrypt(&self, pk: &[u8], data: Vec<u8>) -> CryptoFuture {
        COUNTED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        super::RsaGeneric.encrypt(pk, data)
    }

    fn decrypt(&self, sk: &[u8], data: Vec<u8>) -> CryptoFuture {
        COUNTED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        super::RsaGeneric.decrypt(sk, data)
    }
}

fn smoke_akcipher_templates_follow_best_rsa() -> TestResult {
    const DRIVER: &str = "rsa-kt-counting";
    let info = AlgInfo {
        name: alloc::string::String::from("rsa"),
        driver: alloc::string::String::from(DRIVER),
        priority: 1000,
        kind: Kind::Akcipher,
        block_size: 0,
        out_size: 0,
        iv_size: 0,
        key_sizes: Vec::new(),
        offload: true,
    };
    kt_assert_eq!(
        register(info, Imp::Akcipher(alloc::sync::Arc::new(CountingRsa))),
        Ok(())
    );
    let result = (|| {
        let Some(t) = pkcs1pad_tfm() else {
            return TestResult::Fail("pkcs1pad(rsa) over the new rsa");
        };
        kt_assert_eq!(t.info().driver.as_str(), "pkcs1pad(rsa-kt-counting)");
        kt_assert_eq!(t.info().priority, 1000);
        let Some(s) = pkcs1_tfm("sha256") else {
            return TestResult::Fail("pkcs1(rsa,sha256) over the new rsa");
        };
        kt_assert_eq!(s.info().driver.as_str(), "pkcs1(rsa-kt-counting,sha256)");
        let before = COUNTED.load(core::sync::atomic::Ordering::Relaxed);
        let Ok(c) = run_sync(t.encrypt(b"via the counting rsa".to_vec())) else {
            return TestResult::Fail("encrypt over the new rsa");
        };
        kt_assert_eq!(run_sync(t.decrypt(c)), Ok(b"via the counting rsa".to_vec()));
        kt_assert!(COUNTED.load(core::sync::atomic::Ordering::Relaxed) >= before + 2);
        kt_assert!(unregister(DRIVER));
        // The instances over it go with it; lookups fall back.
        let Some(t2) = pkcs1pad_tfm() else {
            return TestResult::Fail("pkcs1pad(rsa) after unregister");
        };
        kt_assert!(t2.info().driver != "pkcs1pad(rsa-kt-counting)");
        kt_assert!(by_driver("pkcs1pad(rsa-kt-counting)", Kind::Akcipher).is_none());
        let Some(s2) = pkcs1_tfm("sha256") else {
            return TestResult::Fail("pkcs1(rsa,sha256) after unregister");
        };
        kt_assert!(s2.info().driver != "pkcs1(rsa-kt-counting,sha256)");
        kt_assert!(by_driver("pkcs1(rsa-kt-counting,sha256)", Kind::Sig).is_none());
        // A handle taken before keeps working.
        kt_assert_eq!(run_sync(t.encrypt(vec![7; 3])).map(|c| c.len()), Ok(256));
        TestResult::Pass
    })();
    unregister(DRIVER);
    result
}
kernel_test_in!("crypto/akcipher", smoke_akcipher_templates_follow_best_rsa);

/// The ECDSA signature vector of `name` (the first).
fn ecdsa_vector(name: &str) -> Option<&'static testmgr::SigVector> {
    sig_kat(name)?.first()
}

/// Big-endian order `n` of a generic curve.
fn order<const N: usize>(c: &crate::ecc::Curve<N>) -> Vec<u8> {
    let mut n = vec![0u8; c.len];
    crate::ecc::limbs_to_be(&c.n.m, &mut n);
    n
}

fn smoke_sig_ecdsa_nist_p384_p521() -> TestResult {
    let all = list();
    for (name, l, n) in [
        ("ecdsa-nist-p384", 48usize, order(&crate::ecc::P384)),
        ("ecdsa-nist-p521", 66, order(&crate::ecc::P521)),
    ] {
        let rec = all
            .iter()
            .find(|r| r.info.name == name && r.info.priority == PRIORITY_GENERIC);
        kt_assert_eq!(rec.map(|r| r.state), Some(TestState::Passed));
        let (Ok(mut s), Some(v)) = (alloc_sig(name), ecdsa_vector(name)) else {
            return TestResult::Fail("ecdsa-nist-p384/p521 not registered");
        };
        let (sk, pk, d, sig) = (hex(v.sk), hex(v.pk), hex(v.msg), hex(v.sig));
        kt_assert_eq!(s.set_priv_key(&sk), Ok(()));
        kt_assert_eq!(s.public_key(), Some(&pk[..]));
        kt_assert_eq!(s.verify_sync(&d, &sig), Ok(()));
        match s.sign_sync(&d) {
            Ok(mine) => kt_assert_eq!(mine, sig.clone()),
            Err(CryptoError::NotFound) => {}
            Err(_) => return TestResult::Fail("ecdsa sign failed"),
        }
        // Digests shorter and longer than the curve (SHA-256, SHA-512
        // sized) sign and verify when signing is built in.
        for dl in [20usize, 32, 64, 80] {
            let e: Vec<u8> = (0..dl).map(|i| i as u8 ^ 0x3c).collect();
            if let Ok(t) = s.sign_sync(&e) {
                kt_assert_eq!(t.len(), 2 * l);
                kt_assert_eq!(s.verify_sync(&e, &t), Ok(()));
                kt_assert_eq!(s.verify_sync(&d, &t), Err(CryptoError::Auth));
            }
        }
        // Tampering: a bit of r, of s, of the digest.
        for i in [0usize, l - 1, l, 2 * l - 1] {
            let mut t = sig.clone();
            t[i] ^= 0x04;
            kt_assert_eq!(s.verify_sync(&d, &t), Err(CryptoError::Auth));
        }
        let mut e = d.clone();
        e[3] ^= 1;
        kt_assert_eq!(s.verify_sync(&e, &sig), Err(CryptoError::Auth));
        // r = 0, s = n, r = n + small: out of range.
        let mut t = sig.clone();
        t[..l].fill(0);
        kt_assert_eq!(s.verify_sync(&d, &t), Err(CryptoError::Auth));
        let mut t = sig.clone();
        t[l..].copy_from_slice(&n);
        kt_assert_eq!(s.verify_sync(&d, &t), Err(CryptoError::Auth));
        let mut t = sig.clone();
        t[..l].copy_from_slice(&be_add(&n, 1));
        kt_assert_eq!(s.verify_sync(&d, &t), Err(CryptoError::Auth));
        kt_assert_eq!(s.verify_sync(&d, &sig[1..]), Err(CryptoError::Auth));
        // Public keys: compressed tag, a point off the curve, X ≥ p.
        let Ok(mut v2) = alloc_sig(name) else {
            return TestResult::Fail("ecdsa lookup");
        };
        let mut bad = pk.clone();
        bad[0] = 0x02;
        v2.set_pub_key(&bad);
        kt_assert_eq!(v2.verify_sync(&d, &sig), Err(CryptoError::Auth));
        let mut bad = pk.clone();
        bad[2 * l] ^= 1;
        v2.set_pub_key(&bad);
        kt_assert_eq!(v2.verify_sync(&d, &sig), Err(CryptoError::Auth));
        let mut bad = pk.clone();
        bad[1..=l].fill(0xff);
        v2.set_pub_key(&bad);
        kt_assert_eq!(v2.verify_sync(&d, &sig), Err(CryptoError::Auth));
        // Another key's signature does not verify.
        let mut sk2 = sk.clone();
        sk2[l - 1] ^= 1;
        kt_assert_eq!(v2.set_priv_key(&sk2), Ok(()));
        kt_assert_eq!(v2.verify_sync(&d, &sig), Err(CryptoError::Auth));
        // Private keys: zero, n, n − 1 (valid), wrong length.
        kt_assert_eq!(v2.set_priv_key(&vec![0u8; l]), Err(CryptoError::BadKey));
        kt_assert_eq!(v2.set_priv_key(&n), Err(CryptoError::BadKey));
        kt_assert_eq!(v2.set_priv_key(&be_add(&n, -1)), Ok(()));
        kt_assert_eq!(v2.set_priv_key(&sk[1..]), Err(CryptoError::BadKey));
        // Contexts are refused.
        kt_assert_eq!(
            run_sync(s.verify_ctx(d.clone(), b"ctx", sig.clone())),
            Err(CryptoError::BadLength)
        );
    }
    TestResult::Pass
}
kernel_test_in!("crypto/akcipher", smoke_sig_ecdsa_nist_p384_p521);

fn smoke_kpp_ecdh_nist_p384() -> TestResult {
    let (Ok(mut a), Ok(mut b), Some(v)) = (
        alloc_kpp("ecdh-nist-p384"),
        alloc_kpp("ecdh-nist-p384"),
        kpp_kat("ecdh-nist-p384").and_then(|v| v.first()),
    ) else {
        return TestResult::Fail("ecdh-nist-p384 not registered");
    };
    a.set_secret(&hex(v.secret));
    kt_assert_eq!(run_sync(a.public_key()), Ok(hex(v.public)));
    kt_assert_eq!(run_sync(a.shared_secret(hex(v.peer))), Ok(hex(v.shared)));
    // Two parties agree.
    b.set_secret(&[0x5a; 48]);
    let (Ok(pa), Ok(pb)) = (run_sync(a.public_key()), run_sync(b.public_key())) else {
        return TestResult::Fail("ecdh public key failed");
    };
    kt_assert_eq!(pb.len(), 96);
    let (Ok(za), Ok(zb)) = (
        run_sync(a.shared_secret(pb.clone())),
        run_sync(b.shared_secret(pa)),
    ) else {
        return TestResult::Fail("ecdh shared secret failed");
    };
    kt_assert_eq!(za.len(), 48);
    kt_assert_eq!(za, zb);
    // Invalid peers: off the curve, short, all zero, X ≥ p.
    let mut off = pb.clone();
    off[95] ^= 1;
    for peer in [off, pb[1..].to_vec(), vec![0u8; 96], vec![0xff; 96]] {
        kt_assert_eq!(run_sync(a.shared_secret(peer)), Err(CryptoError::BadKey));
    }
    // Invalid secrets: zero, n, wrong length.
    for secret in [vec![0u8; 48], order(&crate::ecc::P384), vec![1u8; 47]] {
        b.set_secret(&secret);
        kt_assert_eq!(run_sync(b.public_key()), Err(CryptoError::BadKey));
        kt_assert_eq!(
            run_sync(b.shared_secret(pb.clone())),
            Err(CryptoError::BadKey)
        );
    }
    // Linux 7.3 registers no P-521 ECDH; neither does NARF.
    kt_assert_eq!(
        alloc_kpp("ecdh-nist-p521").err(),
        Some(CryptoError::NotFound)
    );
    TestResult::Pass
}
kernel_test_in!("crypto/akcipher", smoke_kpp_ecdh_nist_p384);

/// `tag ‖ minimal length ‖ body`.
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        l @ 0..=0x7f => out.push(l as u8),
        l => out.extend_from_slice(&[0x81, l as u8]),
    }
    out.extend_from_slice(body);
    out
}

fn smoke_sig_ecdsa_x962_p1363() -> TestResult {
    for (inner, l) in [
        ("ecdsa-nist-p256", 32usize),
        ("ecdsa-nist-p384", 48),
        ("ecdsa-nist-p521", 66),
    ] {
        let xname = alloc::format!("x962({inner})");
        let pname = alloc::format!("p1363({inner})");
        let (Ok(mut x), Ok(mut p), Some(v)) =
            (alloc_sig(&xname), alloc_sig(&pname), ecdsa_vector(&xname))
        else {
            return TestResult::Fail("x962/p1363 not instantiated");
        };
        kt_assert!(x.info().driver.starts_with("x962(ecdsa-nist-p"));
        kt_assert!(p.info().driver.starts_with("p1363(ecdsa-nist-p"));
        let (sk, pk, d, der) = (hex(v.sk), hex(v.pk), hex(v.msg), hex(v.sig));
        kt_assert_eq!(x.set_priv_key(&sk), Ok(()));
        kt_assert_eq!(p.set_priv_key(&sk), Ok(()));
        kt_assert_eq!(x.public_key(), Some(&pk[..]));
        kt_assert_eq!(x.verify_sync(&d, &der), Ok(()));
        let Some(raw) = super::super::asym_tmpl::x962_decode(&der, l) else {
            return TestResult::Fail("vector DER does not decode");
        };
        kt_assert_eq!(p.verify_sync(&d, &raw), Ok(()));
        match (x.sign_sync(&d), p.sign_sync(&d)) {
            (Ok(xs), Ok(ps)) => {
                kt_assert_eq!(xs, der.clone());
                kt_assert_eq!(ps, raw.clone());
            }
            (Err(CryptoError::NotFound), Err(CryptoError::NotFound)) => {}
            _ => return TestResult::Fail("x962/p1363 sign failed"),
        }
        // A SHA-384-sized digest works on every curve (P-256 included).
        let e = vec![0x77u8; 48];
        if let Ok(t) = x.sign_sync(&e) {
            kt_assert_eq!(x.verify_sync(&e, &t), Ok(()));
        }
        // P1363 takes exactly 2·len bytes.
        kt_assert_eq!(p.verify_sync(&d, &raw[1..]), Err(CryptoError::BadLength));
        kt_assert_eq!(
            p.verify_sync(&d, &[&raw[..], &[0]].concat()),
            Err(CryptoError::BadLength)
        );
        // DER that is not strict, or not this curve's: refused.
        let (r, s) = (&raw[..l], &raw[l..]);
        let int = |v: &[u8]| {
            let mut out = Vec::new();
            crate::rsa::der_uint(&mut out, v);
            out
        };
        let strip = |v: &[u8]| v[v.iter().position(|&b| b != 0).unwrap_or(v.len())..].to_vec();
        let (ri, si) = (int(r), int(s));
        kt_assert_eq!(tlv(0x30, &[&ri[..], &si[..]].concat()), der.clone());
        let neg = {
            let mut m = strip(r);
            m[0] |= 0x80;
            tlv(0x02, &m)
        };
        let padded = tlv(0x02, &[&[0u8, 0][..], &strip(r)].concat());
        let long = tlv(0x02, &[&[1u8][..], &vec![0u8; l]].concat());
        let body = [&ri[..], &si[..]].concat();
        let mut long_len = vec![0x30, 0x82, 0x00, body.len() as u8];
        long_len.extend_from_slice(&body);
        for bad in [
            Vec::new(),
            [&der[..], &[0u8][..]].concat(),
            der[..der.len() - 1].to_vec(),
            tlv(0x31, &body),
            tlv(0x30, &ri),
            tlv(0x30, &[&ri[..], &si[..], &si[..]].concat()),
            tlv(0x30, &[&neg[..], &si[..]].concat()),
            tlv(0x30, &[&padded[..], &si[..]].concat()),
            tlv(0x30, &[&long[..], &si[..]].concat()),
            tlv(0x30, &[&int(&[0])[..], &si[..]].concat()),
            long_len,
            raw.clone(),
        ] {
            kt_assert_eq!(x.verify_sync(&d, &bad), Err(CryptoError::Auth));
        }
    }
    // Only the ECDSA curves have these encodings.
    for name in [
        "x962(ed25519)",
        "p1363(rsa)",
        "x962(ecdsa-nist-p192)",
        "x962(ecdsa-nist-p384",
    ] {
        kt_assert!(alloc_sig(name).is_err());
    }
    TestResult::Pass
}
kernel_test_in!("crypto/akcipher", smoke_sig_ecdsa_x962_p1363);
