// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/asymmetric_keys/x509_cert_parser.c,
// crypto/asymmetric_keys/public_key.c, crypto/rsassa-pkcs1.c, crypto/rsa.c,
// crypto/ecdsa.c.
// Linux kernel credits: see LICENSES.md.

//! The TLS client's RSA and NIST-curve signature checks on the crypto
//! API (group `net/tls`).
//!
//! RSASSA-PKCS1-v1_5 is the API's `pkcs1(rsa,<hash>)` (the names Linux
//! `public_key.c` asks for), RSASSA-PSS is RSAVP1 on the API's `rsa`
//! with the encoding checked in `tls_crypto`, and ECDSA on P-384 and
//! P-521 is `ecdsa-nist-p384` / `-p521`. The fixtures in
//! `net/src/tls_fixtures/` were made by OpenSSL
//! (`tls_fixtures/api_certs.sh`), so every acceptance below is of a
//! signature an independent implementation produced:
//!
//! - an RSA-3072 root self-signed with RSASSA-PSS (SHA-384, MGF1-SHA-384,
//!   salt 48), and an RSA-2048 leaf it issued three times
//!   (`sha384WithRSAEncryption`, `sha512WithRSAEncryption`, RSASSA-PSS
//!   SHA-256 / salt 32), plus `rsa_pss_rsae_sha384` / `_sha512`
//!   signatures by the leaf key;
//! - a P-521 root (ecdsa-with-SHA512) and a P-384 leaf it issued, plus
//!   an `ecdsa_secp384r1_sha384` signature by the leaf key.
//!
//! The negative cases edit those bytes: a flipped signature bit, RSASSA-PSS
//! parameters naming a different MGF1 hash or an unknown hash, a
//! signature one octet short, and an RSA modulus size the API's `rsa`
//! does not take. One test puts a counting `rsa` above every other
//! implementation and checks the chain and PSS checks run on it, the
//! way an offload engine would be picked up.
//!
//! The fixture clock is 2027-01-01; the certificates are valid
//! 2026-12-16 to 2041-12-16. References: RFC 8017 §8.1–§9.2, RFC 4055
//! §3.1 / §5, RFC 5480, RFC 5758 §3.2, RFC 8446 §4.2.3.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_crypto::api::{
    alloc_akcipher_driver, alloc_sig, ready, register, unregister, AkcipherImpl, AlgInfo,
    CryptoFuture, Imp, Kind,
};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use crate::tls_crypto::{self, Curve, PubKey, SigAlgorithm, SigError, SigHash};
use crate::tls_x509::{parse_certificate, RootStore, SigAlg, Spki, X509Error};

/// 2027-01-01T00:00:00Z.
const NOW: u64 = 1_798_761_600;

static RSA_ROOT: &[u8] = include_bytes!("tls_fixtures/rsa3072_pss_root.der");
static RSA_LEAF_SHA384: &[u8] = include_bytes!("tls_fixtures/rsa_leaf_sha384.der");
static RSA_LEAF_SHA512: &[u8] = include_bytes!("tls_fixtures/rsa_leaf_sha512.der");
static RSA_LEAF_PSS256: &[u8] = include_bytes!("tls_fixtures/rsa_leaf_pss256.der");
static RSA_PSS384_SIG: &[u8] = include_bytes!("tls_fixtures/rsa_leaf_pss384.sig");
static RSA_PSS512_SIG: &[u8] = include_bytes!("tls_fixtures/rsa_leaf_pss512.sig");
const RSA_PSS_MSG: &[u8] = b"NARF TLS rsa_pss_rsae signature";

static EC521_ROOT: &[u8] = include_bytes!("tls_fixtures/ec521_root.der");
static EC384_LEAF: &[u8] = include_bytes!("tls_fixtures/ec384_leaf.der");
static EC384_SIG: &[u8] = include_bytes!("tls_fixtures/ec384_leaf.sig");
const EC_MSG: &[u8] = b"NARF TLS ecdsa signature";

/// The DER of `sha384` (2.16.840.1.101.3.4.2.2) as an OID TLV.
const OID_SHA384_TLV: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
];

fn store(root: &'static [u8]) -> RootStore<'static> {
    let mut store = RootStore::new();
    // An unparsable root leaves the store empty: the chain checks then
    // fail with UnknownIssuer and the test reports it.
    let _ = store.add_root_der(root);
    store
}

fn verify_leaf(root: &'static [u8], leaf: &[u8]) -> Result<(), X509Error> {
    let store = store(root);
    let cert = parse_certificate(leaf)?;
    store.verify_chain(&[cert], Some("example.com"), NOW)
}

/// Byte offset of the `n`th (0-based) occurrence of `needle`.
fn find_nth(haystack: &[u8], needle: &[u8], n: usize) -> Option<usize> {
    haystack
        .windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle)
        .nth(n)
        .map(|(i, _)| i)
}

/// `sha384WithRSAEncryption`, `sha512WithRSAEncryption` and RSASSA-PSS
/// leaves under an RSASSA-PSS root: each verifies through the API, and
/// a flipped signature bit or a truncated signature does not.
fn tls_rsa_chains_on_api() -> TestResult {
    let Ok(root) = parse_certificate(RSA_ROOT) else {
        return TestResult::Fail("RSA-PSS root parses");
    };
    kt_assert_eq!(
        root.signature_alg,
        SigAlg::RsaPss {
            hash: SigHash::Sha384,
            salt_len: 48
        }
    );
    kt_assert!(matches!(root.spki, Spki::Rsa { n, e: 65537, .. } if n.len() == 384));
    for (der, alg) in [
        (RSA_LEAF_SHA384, SigAlg::RsaPkcs1(SigHash::Sha384)),
        (RSA_LEAF_SHA512, SigAlg::RsaPkcs1(SigHash::Sha512)),
        (
            RSA_LEAF_PSS256,
            SigAlg::RsaPss {
                hash: SigHash::Sha256,
                salt_len: 32,
            },
        ),
    ] {
        let Ok(leaf) = parse_certificate(der) else {
            return TestResult::Fail("RSA leaf parses");
        };
        kt_assert_eq!(leaf.signature_alg, alg);
        kt_assert_eq!(verify_leaf(RSA_ROOT, der), Ok(()));
        // The last octet of the DER is the signature's.
        let mut bad = der.to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        kt_assert_eq!(
            verify_leaf(RSA_ROOT, &bad),
            Err(X509Error::InvalidSignature)
        );
        // RFC 8017 §8.1.2 / §8.2.2 step 1: a signature that is not k
        // octets is invalid (here one octet short).
        let Spki::Rsa { der: key, .. } = root.spki else {
            return TestResult::Fail("RSA root key");
        };
        let short = &leaf.signature[1..];
        let r = tls_crypto::verify(
            match alg {
                SigAlg::RsaPkcs1(h) => SigAlgorithm::RsaPkcs1(h),
                _ => SigAlgorithm::RsaPss {
                    hash: SigHash::Sha256,
                    salt_len: 32,
                },
            },
            &PubKey::Rsa(key),
            leaf.tbs,
            short,
        );
        kt_assert_eq!(r, Err(SigError::Invalid));
    }
    // The root's own PSS self-signature: the chain ends there.
    let Ok(leaf) = parse_certificate(RSA_LEAF_SHA384) else {
        return TestResult::Fail("RSA leaf parses");
    };
    kt_assert!(crate::tls_x509::verify_cert_signature(&root, &root));
    kt_assert!(crate::tls_x509::verify_cert_signature(&root, &leaf));
    // The leaf's key did not sign the leaf.
    kt_assert!(!crate::tls_x509::verify_cert_signature(&leaf, &leaf));
    TestResult::Pass
}
kernel_test_in!("net/tls", tls_rsa_chains_on_api);

/// RSASSA-PSS parameters are read, not assumed: MGF1 over a different
/// hash than the message hash, or an unknown hash, is unsupported and
/// the certificate does not verify.
fn tls_rsa_pss_params_checked() -> TestResult {
    // In the root's tbsCertificate the sha384 OID appears as the
    // hashAlgorithm (0) and as MGF1's hash (1).
    for (nth, to) in [(1usize, 0x01u8), (0, 0x05)] {
        let Some(at) = find_nth(RSA_ROOT, &OID_SHA384_TLV, nth) else {
            return TestResult::Fail("PSS parameters in the fixture");
        };
        let mut der = RSA_ROOT.to_vec();
        der[at + OID_SHA384_TLV.len() - 1] = to;
        let Ok(cert) = parse_certificate(&der) else {
            return TestResult::Fail("edited root still parses");
        };
        kt_assert_eq!(cert.signature_alg, SigAlg::Unsupported);
        kt_assert!(!crate::tls_x509::verify_cert_signature(&cert, &cert));
    }
    TestResult::Pass
}
kernel_test_in!("net/tls", tls_rsa_pss_params_checked);

/// `rsa_pss_rsae_sha384` / `_sha512` (RFC 8446 §4.2.3, salt = digest
/// length) over an OpenSSL signature, through the API's `rsa`.
fn tls_rsa_pss_sha384_sha512_on_api() -> TestResult {
    let Ok(leaf) = parse_certificate(RSA_LEAF_SHA384) else {
        return TestResult::Fail("RSA leaf parses");
    };
    let key = leaf.spki.key();
    for (scheme, hash, sig) in [
        (0x0805u16, SigHash::Sha384, RSA_PSS384_SIG),
        (0x0806, SigHash::Sha512, RSA_PSS512_SIG),
    ] {
        let alg = SigAlgorithm::RsaPss {
            hash,
            salt_len: hash.digest_len(),
        };
        kt_assert_eq!(tls_crypto::tls_scheme(scheme, &key), Some(alg));
        kt_assert_eq!(tls_crypto::verify(alg, &key, RSA_PSS_MSG, sig), Ok(()));
        let mut bad = sig.to_vec();
        bad[100] ^= 0x80;
        kt_assert_eq!(
            tls_crypto::verify(alg, &key, RSA_PSS_MSG, &bad),
            Err(SigError::Invalid)
        );
        kt_assert_eq!(
            tls_crypto::verify(alg, &key, b"another message", sig),
            Err(SigError::Invalid)
        );
    }
    // Each signature only under its own hash.
    let swapped = SigAlgorithm::RsaPss {
        hash: SigHash::Sha512,
        salt_len: 64,
    };
    kt_assert_eq!(
        tls_crypto::verify(swapped, &key, RSA_PSS_MSG, RSA_PSS384_SIG),
        Err(SigError::Invalid)
    );
    TestResult::Pass
}
kernel_test_in!("net/tls", tls_rsa_pss_sha384_sha512_on_api);

/// A DER `RSAPublicKey` with a 1048-bit modulus (17 limbs, not a size
/// Linux's `rsa_check_key_length` takes) and `e` = 65537.
fn odd_size_key() -> Vec<u8> {
    let mut n = alloc::vec![0x5au8; 131];
    n[0] = 0xc1;
    n[130] = 0x01;
    let mut body = alloc::vec![0x02, 0x81, 0x84, 0x00];
    body.extend_from_slice(&n);
    body.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
    let mut der = alloc::vec![0x30, 0x81, body.len() as u8];
    der.extend_from_slice(&body);
    der
}

/// A modulus size the API's `rsa` refuses fails closed as unsupported,
/// for PKCS #1 v1.5 and PSS alike.
fn tls_rsa_odd_modulus_unsupported() -> TestResult {
    let der = odd_size_key();
    let key = PubKey::Rsa(&der);
    let sig = alloc::vec![0x11u8; 131];
    kt_assert_eq!(
        tls_crypto::verify(SigAlgorithm::RsaPkcs1(SigHash::Sha256), &key, b"m", &sig),
        Err(SigError::Unsupported)
    );
    kt_assert_eq!(
        tls_crypto::verify(
            SigAlgorithm::RsaPss {
                hash: SigHash::Sha256,
                salt_len: 32
            },
            &key,
            b"m",
            &sig
        ),
        Err(SigError::Unsupported)
    );
    // An RSA scheme does not fit an EC key, nor ECDSA an RSA key.
    kt_assert_eq!(tls_crypto::tls_scheme(0x0403, &key), None);
    TestResult::Pass
}
kernel_test_in!("net/tls", tls_rsa_odd_modulus_unsupported);

/// Counts the RSA operations it serves, delegating to `rsa-generic`.
struct CountingRsa;

static COUNTED: AtomicUsize = AtomicUsize::new(0);

impl AkcipherImpl for CountingRsa {
    fn encrypt(&self, pk: &[u8], data: Vec<u8>) -> CryptoFuture {
        COUNTED.fetch_add(1, Ordering::Relaxed);
        match alloc_akcipher_driver("rsa-generic") {
            Ok(mut t) => {
                t.set_pub_key(pk);
                t.encrypt(data)
            }
            Err(e) => ready(Err(e)),
        }
    }

    fn decrypt(&self, sk: &[u8], data: Vec<u8>) -> CryptoFuture {
        COUNTED.fetch_add(1, Ordering::Relaxed);
        match alloc_akcipher_driver("rsa-generic") {
            Ok(mut t) => {
                t.set_priv_key(sk);
                t.decrypt(data)
            }
            Err(e) => ready(Err(e)),
        }
    }
}

const COUNTING_DRIVER: &str = "rsa-kt-tls-counting";

/// With a better `rsa` registered (as an offload engine would be), the
/// chain's PKCS #1 v1.5 and PSS checks and a PSS CertificateVerify run
/// on it; once it is gone they run on the generic one again.
fn tls_rsa_follows_best_rsa() -> TestResult {
    let info = AlgInfo {
        name: String::from("rsa"),
        driver: String::from(COUNTING_DRIVER),
        priority: 1000,
        kind: Kind::Akcipher,
        block_size: 0,
        out_size: 0,
        iv_size: 0,
        key_sizes: Vec::new(),
        offload: true,
    };
    if register(info, Imp::Akcipher(alloc::sync::Arc::new(CountingRsa))).is_err() {
        unregister(COUNTING_DRIVER);
        return TestResult::Fail("register the counting rsa");
    }
    let result = (|| {
        let Ok(s) = alloc_sig("pkcs1(rsa,sha384)") else {
            return TestResult::Fail("pkcs1(rsa,sha384)");
        };
        kt_assert_eq!(
            s.info().driver.as_str(),
            "pkcs1(rsa-kt-tls-counting,sha384)"
        );
        for leaf in [RSA_LEAF_SHA384, RSA_LEAF_PSS256] {
            let before = COUNTED.load(Ordering::Relaxed);
            kt_assert_eq!(verify_leaf(RSA_ROOT, leaf), Ok(()));
            // The root's PSS self-signature and the leaf's signature.
            kt_assert!(COUNTED.load(Ordering::Relaxed) >= before + 2);
        }
        let Ok(leaf) = parse_certificate(RSA_LEAF_SHA384) else {
            return TestResult::Fail("RSA leaf parses");
        };
        let alg = SigAlgorithm::RsaPss {
            hash: SigHash::Sha384,
            salt_len: 48,
        };
        let before = COUNTED.load(Ordering::Relaxed);
        kt_assert_eq!(
            tls_crypto::verify(alg, &leaf.spki.key(), RSA_PSS_MSG, RSA_PSS384_SIG),
            Ok(())
        );
        kt_assert!(COUNTED.load(Ordering::Relaxed) > before);
        kt_assert!(unregister(COUNTING_DRIVER));
        let before = COUNTED.load(Ordering::Relaxed);
        kt_assert_eq!(verify_leaf(RSA_ROOT, RSA_LEAF_SHA512), Ok(()));
        kt_assert_eq!(COUNTED.load(Ordering::Relaxed), before);
        let Ok(s) = alloc_sig("pkcs1(rsa,sha384)") else {
            return TestResult::Fail("pkcs1(rsa,sha384) after unregister");
        };
        kt_assert!(s.info().driver != "pkcs1(rsa-kt-tls-counting,sha384)");
        TestResult::Pass
    })();
    unregister(COUNTING_DRIVER);
    result
}
kernel_test_in!("net/tls", tls_rsa_follows_best_rsa);

/// A P-384 leaf (ecdsa-with-SHA512) under a P-521 root, and an
/// `ecdsa_secp384r1_sha384` signature by the leaf key, through the
/// API's `ecdsa-nist-p521` / `-p384`.
fn tls_ecdsa_p521_p384_on_api() -> TestResult {
    let (Ok(root), Ok(leaf)) = (parse_certificate(EC521_ROOT), parse_certificate(EC384_LEAF))
    else {
        return TestResult::Fail("EC fixtures parse");
    };
    kt_assert!(matches!(root.spki, Spki::EcP521 { .. }));
    kt_assert!(matches!(leaf.spki, Spki::EcP384 { .. }));
    kt_assert_eq!(root.signature_alg, SigAlg::Ecdsa(SigHash::Sha512));
    kt_assert_eq!(leaf.signature_alg, SigAlg::Ecdsa(SigHash::Sha512));
    kt_assert_eq!(verify_leaf(EC521_ROOT, EC384_LEAF), Ok(()));
    let mut bad = EC384_LEAF.to_vec();
    let at = bad.len() - 3;
    bad[at] ^= 0x01;
    kt_assert_eq!(
        verify_leaf(EC521_ROOT, &bad),
        Err(X509Error::InvalidSignature)
    );
    let key = leaf.spki.key();
    let alg = SigAlgorithm::Ecdsa(SigHash::Sha384);
    kt_assert_eq!(tls_crypto::tls_scheme(0x0503, &key), Some(alg));
    kt_assert_eq!(tls_crypto::tls_scheme(0x0603, &key), None);
    kt_assert_eq!(tls_crypto::verify(alg, &key, EC_MSG, EC384_SIG), Ok(()));
    kt_assert_eq!(
        tls_crypto::verify(alg, &key, b"another message", EC384_SIG),
        Err(SigError::Invalid)
    );
    let root_key = root.spki.key();
    kt_assert!(matches!(
        root_key,
        PubKey::Ec {
            curve: Curve::P521,
            ..
        }
    ));
    kt_assert_eq!(
        tls_crypto::tls_scheme(0x0603, &root_key),
        Some(SigAlgorithm::Ecdsa(SigHash::Sha512))
    );
    TestResult::Pass
}
kernel_test_in!("net/tls", tls_ecdsa_p521_p384_on_api);
