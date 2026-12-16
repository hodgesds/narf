// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/testmgr.c, crypto/rsa.c.
// Linux kernel credits: see LICENSES.md.

//! Smokes for the asymmetric algorithms through the registry
//! (subsystem `crypto/akcipher`): known answers at several key sizes,
//! range checks and malformed keys. Big-number work is on the heap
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
