// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/asymmetric_keys/x509_cert_parser.c,
// crypto/asymmetric_keys/public_key.c, crypto/mldsa.c,
// include/linux/oid_registry.h.
// Linux kernel credits: see LICENSES.md.

//! ML-DSA certificates (RFC 9881) and ML-DSA CertificateVerify
//! (draft-ietf-tls-mldsa) in the TLS client (group `net/tls`).
//!
//! - An OpenSSL chain (`tls_fixtures/mldsa_certs.sh`, OpenSSL 3.5's
//!   ML-DSA): an ML-DSA-87 root, an ML-DSA-65 intermediate and an
//!   ML-DSA-44 leaf, made from fixed FIPS 204 seeds. Its acceptance
//!   anchors the OIDs and encodings to an independent implementation,
//!   and NARF's key generation from the leaf's seed must give the key
//!   OpenSSL put in the certificate.
//! - Certificates built here, one self-signed per parameter set and a
//!   CA-to-leaf chain, signed deterministically through the crypto
//!   API's `mldsa44` / `mldsa65` / `mldsa87` from fixed seeds, and
//!   edited into the negative cases: parameters present (NULL) in the
//!   key, in the signature algorithm or only in the outer one, a key one
//!   octet short, a signature one octet short or with a flipped bit,
//!   and a signature OID naming another parameter set than the key.
//! - TLS 1.3 handshakes against a server built in this file: it reads
//!   the client's ClientHello (which must offer the ML-DSA scheme),
//!   answers with an X25519 ServerHello, and sends EncryptedExtensions,
//!   the certificate chain, an ML-DSA CertificateVerify signed with the
//!   leaf's seed and Finished, split over several records. The client
//!   must finish the handshake for each parameter set and for the
//!   OpenSSL chain, and refuse a tampered or truncated CertificateVerify
//!   and a scheme that does not match the key.
//! - RFC 8446 §4.4.3 on the same server: a CertificateVerify under a
//!   scheme the client did not offer, or under `rsa_pkcs1_*` (RSA
//!   CertificateVerify is PSS only), is refused before any signature
//!   check; an RSA leaf from `tls_sig_api_tests.rs` stands in, with a
//!   junk signature whose PSS check fails as the control.
//!
//! The fixture clock is 2027-01-01; every certificate is valid
//! 2026-12-16 to 2041-12-16. References: FIPS 204, RFC 9881,
//! draft-ietf-tls-mldsa, RFC 8446 §4.4.

use alloc::vec;
use alloc::vec::Vec;

use narf_crypto::api::{alloc_sig, run_sync, SigTfm};
use narf_crypto::mldsa::ParamSet;
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use crate::tls::{
    GROUP_X25519, SIG_ECDSA_SECP256R1_SHA256, SIG_MLDSA44, SIG_MLDSA65, SIG_MLDSA87,
    SIG_RSA_PKCS1_SHA256, SIG_RSA_PSS_RSAE_SHA256,
};
use crate::tls_client::{
    aead_seal, derive_handshake_secrets, hkdf_expand_label, Cipher, ClientConfig, TlsClient,
    TlsError, Transport,
};
use crate::tls_crypto::SuiteHash;
use crate::tls_x25519::{x25519, x25519_public};
use crate::tls_x509::{
    parse_certificate, verify_cert_signature, RootStore, SigAlg, Spki, X509Error,
};

/// 2027-01-01T00:00:00Z.
const NOW: u64 = 1_798_761_600;
const HOST: &str = "narf.test";

static ROOT87: &[u8] = include_bytes!("tls_fixtures/mldsa87_root.der");
static INT65: &[u8] = include_bytes!("tls_fixtures/mldsa65_int.der");
static LEAF44: &[u8] = include_bytes!("tls_fixtures/mldsa44_leaf.der");
/// RSA-3072 root and RSA-2048 `example.com` leaf (`api_certs.sh`).
static RSA_ROOT: &[u8] = include_bytes!("tls_fixtures/rsa3072_pss_root.der");
static RSA_LEAF: &[u8] = include_bytes!("tls_fixtures/rsa_leaf_sha384.der");

/// `mldsa_certs.sh`'s seeds: 32 bytes `first, first + 1, …`.
fn seed(first: u8) -> [u8; 32] {
    core::array::from_fn(|i| first.wrapping_add(i as u8))
}

const SETS: [(ParamSet, u16); 3] = [
    (ParamSet::MlDsa44, SIG_MLDSA44),
    (ParamSet::MlDsa65, SIG_MLDSA65),
    (ParamSet::MlDsa87, SIG_MLDSA87),
];

// ── DER building ────────────────────────────────────────────────────

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let mut out = vec![tag];
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// `id-ml-dsa-44/65/87` (2.16.840.1.101.3.4.3.17/18/19), contents.
fn mldsa_oid(set: ParamSet) -> [u8; 9] {
    let last = match set {
        ParamSet::MlDsa44 => 0x11,
        ParamSet::MlDsa65 => 0x12,
        ParamSet::MlDsa87 => 0x13,
    };
    [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last]
}

/// An ML-DSA AlgorithmIdentifier, parameters absent (RFC 9881) or,
/// for the negative cases, NULL.
fn alg_id(set: ParamSet, null: bool) -> Vec<u8> {
    let oid = tlv(0x06, &mldsa_oid(set));
    if null {
        seq(&[&oid, &[0x05, 0x00]])
    } else {
        seq(&[&oid])
    }
}

/// `Name ::= SEQUENCE { SET { SEQUENCE { commonName, UTF8String } } }`.
fn name(cn: &str) -> Vec<u8> {
    let atv = seq(&[&tlv(0x06, &[0x55, 0x04, 0x03]), &tlv(0x0c, cn.as_bytes())]);
    seq(&[&tlv(0x31, &atv)])
}

/// A signing key: the API transform holding the seed, and its public
/// key.
struct Key {
    set: ParamSet,
    tfm: SigTfm,
    pk: Vec<u8>,
}

fn key(set: ParamSet, first: u8) -> Option<Key> {
    let mut tfm = alloc_sig(set.linux_name()).ok()?;
    tfm.set_priv_key(&seed(first)).ok()?;
    let pk = tfm.public_key()?.to_vec();
    Some(Key { set, tfm, pk })
}

/// Deterministic pure ML-DSA (empty context, no randomness).
fn sign(k: &Key, msg: &[u8]) -> Option<Vec<u8>> {
    run_sync(k.tfm.sign_with(msg.to_vec(), &[], &[])).ok()
}

/// Edits for the negative cases.
#[derive(Debug, Default, Clone, Copy)]
struct Edits {
    /// NULL parameters in the subject key's AlgorithmIdentifier.
    spki_null: bool,
    /// NULL parameters in tbsCertificate.signature (and the outer one).
    tbs_sig_null: bool,
    /// NULL parameters in the outer signatureAlgorithm only.
    outer_sig_null: bool,
    /// The subject public key one octet short.
    key_trim: bool,
    /// The signature one octet short.
    sig_trim: bool,
    /// Name this set in both signature OIDs instead of the issuer's.
    sig_set: Option<ParamSet>,
}

/// A v3 certificate for `subject` issued (signed) by `issuer`, with
/// basicConstraints and, for a leaf, a `narf.test` dNSName.
fn make_cert(
    subject: &Key,
    subject_cn: &str,
    issuer: &Key,
    issuer_cn: &str,
    ca: bool,
    edits: Edits,
) -> Option<Vec<u8>> {
    let sig_set = edits.sig_set.unwrap_or(issuer.set);
    let mut pk_bits = vec![0u8];
    pk_bits.extend_from_slice(&subject.pk);
    if edits.key_trim {
        pk_bits.pop();
    }
    let spki = seq(&[&alg_id(subject.set, edits.spki_null), &tlv(0x03, &pk_bits)]);
    let validity = seq(&[&tlv(0x17, b"261216000000Z"), &tlv(0x17, b"411216000000Z")]);
    let bc_value = if ca {
        seq(&[&[0x01, 0x01, 0xff]])
    } else {
        seq(&[])
    };
    let basic = seq(&[
        &tlv(0x06, &[0x55, 0x1d, 0x13]),
        &[0x01, 0x01, 0xff],
        &tlv(0x04, &bc_value),
    ]);
    let mut exts = basic;
    if !ca {
        let san = seq(&[&tlv(0x82, HOST.as_bytes())]);
        exts.extend_from_slice(&seq(&[&tlv(0x06, &[0x55, 0x1d, 0x11]), &tlv(0x04, &san)]));
    }
    let tbs = seq(&[
        &tlv(0xa0, &[0x02, 0x01, 0x02]),
        &[0x02, 0x02, 0x4e, ca as u8 + 1],
        &alg_id(sig_set, edits.tbs_sig_null),
        &name(issuer_cn),
        &validity,
        &name(subject_cn),
        &spki,
        &tlv(0xa3, &seq(&[&exts])),
    ]);
    let mut sig = sign(issuer, &tbs)?;
    if edits.sig_trim {
        sig.pop();
    }
    let mut sig_bits = vec![0u8];
    sig_bits.extend_from_slice(&sig);
    let outer = alg_id(sig_set, edits.tbs_sig_null || edits.outer_sig_null);
    Some(seq(&[&tbs, &outer, &tlv(0x03, &sig_bits)]))
}

/// A self-signed leaf (CA:FALSE, SAN `narf.test`) for `k`.
fn self_signed(k: &Key, edits: Edits) -> Option<Vec<u8>> {
    make_cert(k, HOST, k, HOST, false, edits)
}

fn pinned(der: &'static [u8]) -> RootStore<'static> {
    let mut store = RootStore::new();
    // An unparsable root leaves the store empty: the checks then fail
    // with UnknownIssuer and the test reports it.
    let _ = store.add_root_der(der);
    store
}

fn leak(v: Vec<u8>) -> &'static [u8] {
    alloc::boxed::Box::leak(v.into_boxed_slice())
}

// ── certificates ───────────────────────────────────────────────────

/// The OpenSSL chain (ML-DSA-87 → 65 → 44) verifies under the pinned
/// root, and NARF's key generation from the leaf's seed reproduces the
/// leaf's key.
fn tls_mldsa_openssl_chain() -> TestResult {
    let (Ok(root), Ok(int), Ok(leaf)) = (
        parse_certificate(ROOT87),
        parse_certificate(INT65),
        parse_certificate(LEAF44),
    ) else {
        return TestResult::Fail("OpenSSL ML-DSA certificates parse");
    };
    kt_assert_eq!(root.signature_alg, SigAlg::MlDsa(ParamSet::MlDsa87));
    kt_assert_eq!(int.signature_alg, SigAlg::MlDsa(ParamSet::MlDsa87));
    kt_assert_eq!(leaf.signature_alg, SigAlg::MlDsa(ParamSet::MlDsa65));
    kt_assert!(
        matches!(root.spki, Spki::MlDsa { set: ParamSet::MlDsa87, key } if key.len() == 2592)
    );
    kt_assert!(
        matches!(int.spki, Spki::MlDsa { set: ParamSet::MlDsa65, key } if key.len() == 1952)
    );
    let Spki::MlDsa {
        set: ParamSet::MlDsa44,
        key: leaf_pk,
    } = leaf.spki
    else {
        return TestResult::Fail("ML-DSA-44 leaf key");
    };
    let Some(k) = key(ParamSet::MlDsa44, 0x44) else {
        return TestResult::Fail("mldsa44 from the leaf's seed");
    };
    kt_assert_eq!(k.pk.as_slice(), leaf_pk);
    kt_assert!(root.is_ca && int.is_ca && !leaf.is_ca);

    let store = pinned(ROOT87);
    let chain = [leaf.clone(), int.clone()];
    kt_assert_eq!(store.verify_chain(&chain, Some(HOST), NOW), Ok(()));
    kt_assert_eq!(
        store.verify_chain(&chain, Some("other.test"), NOW),
        Err(X509Error::HostnameMismatch)
    );
    kt_assert_eq!(
        store.verify_chain(&[leaf], Some(HOST), NOW),
        Err(X509Error::UnknownIssuer)
    );
    // A flipped bit in the leaf's ML-DSA-65 signature.
    let mut bad = LEAF44.to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    let Ok(bad_leaf) = parse_certificate(&bad) else {
        return TestResult::Fail("edited leaf parses");
    };
    kt_assert_eq!(
        store.verify_chain(&[bad_leaf, int], Some(HOST), NOW),
        Err(X509Error::InvalidSignature)
    );
    TestResult::Pass
}
kernel_test_in!("net/tls", tls_mldsa_openssl_chain);

/// A self-signed certificate per parameter set, and an ML-DSA-87 CA
/// issuing an ML-DSA-44 leaf, built and signed here.
fn tls_mldsa_generated_certs() -> TestResult {
    for (i, (set, _)) in SETS.iter().enumerate() {
        let Some(k) = key(*set, 0x10 + i as u8) else {
            return TestResult::Fail("ML-DSA key from seed");
        };
        let Some(der) = self_signed(&k, Edits::default()) else {
            return TestResult::Fail("sign the certificate");
        };
        let der = leak(der);
        let Ok(cert) = parse_certificate(der) else {
            return TestResult::Fail("generated certificate parses");
        };
        kt_assert_eq!(cert.signature_alg, SigAlg::MlDsa(*set));
        kt_assert!(
            matches!(cert.spki, Spki::MlDsa { set: s, key } if s == *set && key == k.pk.as_slice())
        );
        kt_assert!(verify_cert_signature(&cert, &cert));
        kt_assert_eq!(
            pinned(der).verify_chain(core::slice::from_ref(&cert), Some(HOST), NOW),
            Ok(())
        );
        // Not pinned: no trust anchor.
        kt_assert_eq!(
            RootStore::new().verify_chain(&[cert], Some(HOST), NOW),
            Err(X509Error::UnknownIssuer)
        );
    }
    let (Some(ca), Some(leaf_key)) = (key(ParamSet::MlDsa87, 0xc0), key(ParamSet::MlDsa44, 0xd0))
    else {
        return TestResult::Fail("ML-DSA keys from seeds");
    };
    let ca_cn = "NARF ML-DSA built CA";
    let (Some(ca_der), Some(leaf_der)) = (
        make_cert(&ca, ca_cn, &ca, ca_cn, true, Edits::default()),
        make_cert(&leaf_key, HOST, &ca, ca_cn, false, Edits::default()),
    ) else {
        return TestResult::Fail("sign the chain");
    };
    let store = pinned(leak(ca_der));
    let Ok(leaf) = parse_certificate(&leaf_der) else {
        return TestResult::Fail("built leaf parses");
    };
    kt_assert_eq!(leaf.signature_alg, SigAlg::MlDsa(ParamSet::MlDsa87));
    kt_assert_eq!(store.verify_chain(&[leaf], Some(HOST), NOW), Ok(()));
    TestResult::Pass
}
kernel_test_in!("net/tls", tls_mldsa_generated_certs);

/// RFC 9881's rules fail closed: parameters present, a wrong-length
/// key, a damaged signature, and a signature OID that is not the key's
/// parameter set.
fn tls_mldsa_cert_negatives() -> TestResult {
    let (Some(k44), Some(k65)) = (key(ParamSet::MlDsa44, 0x20), key(ParamSet::MlDsa65, 0x21))
    else {
        return TestResult::Fail("ML-DSA keys from seeds");
    };
    let malformed = [
        Edits {
            spki_null: true,
            ..Edits::default()
        },
        Edits {
            tbs_sig_null: true,
            ..Edits::default()
        },
        Edits {
            outer_sig_null: true,
            ..Edits::default()
        },
        Edits {
            key_trim: true,
            ..Edits::default()
        },
    ];
    for edits in malformed {
        let Some(der) = self_signed(&k44, edits) else {
            return TestResult::Fail("sign the edited certificate");
        };
        if parse_certificate(&der).err() != Some(X509Error::Malformed) {
            narf_console::klog!("tls mldsa: {:?} was not malformed", edits);
            return TestResult::Fail("an RFC 9881 violation parsed");
        }
    }
    // An ML-DSA-65-sized key under the ML-DSA-44 OID.
    let Some(signer) = key(ParamSet::MlDsa44, 0x20) else {
        return TestResult::Fail("ML-DSA-44 key from seed");
    };
    let mislabelled = Key {
        set: ParamSet::MlDsa44,
        tfm: signer.tfm,
        pk: k65.pk.clone(),
    };
    let Some(der) = self_signed(&mislabelled, Edits::default()) else {
        return TestResult::Fail("sign the mislabelled certificate");
    };
    kt_assert_eq!(parse_certificate(&der).err(), Some(X509Error::Malformed));

    // Well-formed, but the self-signature must not verify: one octet
    // short; or a valid ML-DSA-65 signature (by another key), labelled
    // ML-DSA-65, on a certificate whose own key is ML-DSA-44.
    let invalid = [
        (
            &k44,
            Edits {
                sig_trim: true,
                ..Edits::default()
            },
        ),
        (
            &k65,
            Edits {
                sig_set: Some(ParamSet::MlDsa65),
                ..Edits::default()
            },
        ),
    ];
    for (signer, edits) in invalid {
        let Some(der) = make_cert(&k44, HOST, signer, HOST, false, edits) else {
            return TestResult::Fail("sign the edited certificate");
        };
        let der = leak(der);
        let Ok(cert) = parse_certificate(der) else {
            return TestResult::Fail("edited certificate parses");
        };
        kt_assert!(!verify_cert_signature(&cert, &cert));
        kt_assert_eq!(
            pinned(der).verify_chain(&[cert], Some(HOST), NOW),
            Err(X509Error::InvalidSignature)
        );
    }
    // A flipped bit in the signature.
    let Some(mut der) = self_signed(&k44, Edits::default()) else {
        return TestResult::Fail("sign the certificate");
    };
    let last = der.len() - 1;
    der[last] ^= 0x40;
    let der = leak(der);
    let Ok(cert) = parse_certificate(der) else {
        return TestResult::Fail("tampered certificate parses");
    };
    kt_assert_eq!(
        pinned(der).verify_chain(&[cert], Some(HOST), NOW),
        Err(X509Error::InvalidSignature)
    );
    TestResult::Pass
}
kernel_test_in!("net/tls", tls_mldsa_cert_negatives);

// ── a TLS 1.3 server for the handshake tests ──────────────────────

/// What the server does to its CertificateVerify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cv {
    Good,
    FlipBit,
    Truncate,
    /// This many 0x5a octets instead of a signature.
    Junk(usize),
}

/// A TLS 1.3 server over one connection, built from the client's own
/// key schedule pieces: it answers the ClientHello the client writes
/// and queues its whole flight for the client to read.
struct Server {
    chain: Vec<&'static [u8]>,
    /// The leaf's ML-DSA signing key; `None` with [`Cv::Junk`].
    signer: Option<Key>,
    scheme: u16,
    cv: Cv,
    /// Refuse (as a transport failure) a ClientHello that does not
    /// offer `scheme`.
    require_offer: bool,
    written: Vec<u8>,
    out: Vec<u8>,
    pos: usize,
    answered: bool,
}

fn hs_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let mut m = vec![msg_type, (n >> 16) as u8, (n >> 8) as u8, n as u8];
    m.extend_from_slice(body);
    m
}

fn be16(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([
        *b.get(at)?,
        *b.get(at + 1)?,
    ])))
}

/// The X25519 share and the signature_algorithms list of a ClientHello
/// handshake message.
fn hello_fields(msg: &[u8]) -> Option<([u8; 32], Vec<u16>)> {
    let body = msg.get(4..)?;
    let mut p = 34;
    p += 1 + usize::from(*body.get(p)?);
    p += 2 + be16(body, p)?;
    p += 1 + usize::from(*body.get(p)?);
    let end = p + 2 + be16(body, p)?;
    p += 2;
    let (mut share, mut algs) = (None, Vec::new());
    while p + 4 <= end {
        let (ty, len) = (be16(body, p)?, be16(body, p + 2)?);
        let data = body.get(p + 4..p + 4 + len)?;
        p += 4 + len;
        match ty {
            51 => {
                let mut q = 2;
                while q + 4 <= data.len() {
                    let (group, klen) = (be16(data, q)?, be16(data, q + 2)?);
                    let k = data.get(q + 4..q + 4 + klen)?;
                    if group == usize::from(GROUP_X25519) {
                        share = <[u8; 32]>::try_from(k).ok();
                    }
                    q += 4 + klen;
                }
            }
            13 => {
                for c in data.get(2..)?.chunks_exact(2) {
                    algs.push(u16::from_be_bytes([c[0], c[1]]));
                }
            }
            _ => {}
        }
    }
    Some((share?, algs))
}

impl Server {
    fn new(chain: Vec<&'static [u8]>, signer: Option<Key>, scheme: u16) -> Self {
        Self {
            chain,
            signer,
            scheme,
            cv: Cv::Good,
            require_offer: true,
            written: Vec::new(),
            out: Vec::new(),
            pos: 0,
            answered: false,
        }
    }

    /// Answer `hello` (the ClientHello handshake message).
    fn answer(&mut self, hello: &[u8]) -> Option<()> {
        let (client_share, algs) = hello_fields(hello)?;
        if self.require_offer && !algs.contains(&self.scheme) {
            return None;
        }
        let secret = [0x77u8; 32];
        let server_pub = x25519_public(&secret)?;
        let shared = x25519(&secret, &client_share)?;

        let mut sh = vec![0x03, 0x03];
        sh.extend_from_slice(&[0x5a; 32]);
        sh.extend_from_slice(&[0x00, 0x13, 0x01, 0x00]);
        let mut ext = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        ext.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
        ext.extend_from_slice(&server_pub);
        sh.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        sh.extend_from_slice(&ext);
        let sh = hs_msg(2, &sh);
        self.out.extend_from_slice(&[0x16, 0x03, 0x03]);
        self.out.extend_from_slice(&(sh.len() as u16).to_be_bytes());
        self.out.extend_from_slice(&sh);

        let mut transcript = hello.to_vec();
        transcript.extend_from_slice(&sh);
        let cipher = Cipher::Aes128Gcm;
        let (_, keys, _, s_hs, _) = derive_handshake_secrets(cipher, &shared, &transcript).ok()?;
        let mut flight = hs_msg(8, &[0, 0]);
        let mut list = Vec::new();
        for der in &self.chain {
            let n = der.len();
            list.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
            list.extend_from_slice(der);
            list.extend_from_slice(&[0, 0]);
        }
        let n = list.len();
        let mut body = vec![0, (n >> 16) as u8, (n >> 8) as u8, n as u8];
        body.extend_from_slice(&list);
        flight.extend_from_slice(&hs_msg(11, &body));
        transcript.extend_from_slice(&flight);

        let h = SuiteHash::Sha256;
        let mut content = vec![0x20u8; 64];
        content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        content.extend_from_slice(&h.digest(&transcript).ok()?);
        let mut sig = match (self.cv, &self.signer) {
            (Cv::Junk(n), _) => vec![0x5a; n],
            (_, Some(k)) => sign(k, &content)?,
            (_, None) => return None,
        };
        match self.cv {
            Cv::Good | Cv::Junk(_) => {}
            Cv::FlipBit => sig[100] ^= 0x01,
            Cv::Truncate => {
                sig.pop();
            }
        }
        let mut cv = self.scheme.to_be_bytes().to_vec();
        cv.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        cv.extend_from_slice(&sig);
        let cv = hs_msg(15, &cv);
        transcript.extend_from_slice(&cv);
        flight.extend_from_slice(&cv);

        let finished_key = hkdf_expand_label(h, &s_hs, "finished", b"", 32).ok()?;
        let verify_data = h.hmac(&finished_key, &h.digest(&transcript).ok()?).ok()?;
        flight.extend_from_slice(&hs_msg(20, &verify_data));

        // Several records, so messages span record boundaries.
        for (seq, chunk) in flight.chunks(5000).enumerate() {
            let mut inner = chunk.to_vec();
            inner.push(0x16);
            let len = inner.len() + 16;
            let header = [0x17, 0x03, 0x03, (len >> 8) as u8, len as u8];
            let tag = aead_seal(&keys, seq as u64, &header, &mut inner).ok()?;
            self.out.extend_from_slice(&header);
            self.out.extend_from_slice(&inner);
            self.out.extend_from_slice(&tag);
        }
        Some(())
    }
}

impl Transport for Server {
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), TlsError> {
        let end = self.pos + buf.len();
        if end > self.out.len() {
            return Err(TlsError::Transport);
        }
        buf.copy_from_slice(&self.out[self.pos..end]);
        self.pos = end;
        Ok(())
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), TlsError> {
        self.written.extend_from_slice(buf);
        if !self.answered && self.written.len() >= 5 {
            let len = usize::from(u16::from_be_bytes([self.written[3], self.written[4]]));
            if self.written.len() >= 5 + len {
                self.answered = true;
                let hello = self.written[5..5 + len].to_vec();
                if self.answer(&hello).is_none() {
                    return Err(TlsError::Transport);
                }
            }
        }
        Ok(())
    }
}

/// The client's configuration for `host`: default signature schemes
/// (which offer ML-DSA) unless `sig_algs` names others, an X25519-only
/// key share, fixed randomness.
fn client_config<'a>(
    store: &'a RootStore<'a>,
    host: &'a str,
    sig_algs: Option<&'a [u16]>,
) -> ClientConfig<'a> {
    let mut config = ClientConfig::new(store, NOW);
    config.server_name = Some(host);
    if let Some(algs) = sig_algs {
        config.offered_sig_algs = algs;
    }
    config.client_random = Some([0x31; 32]);
    config.ephemeral_private = Some([0x42; 32]);
    config.offered_groups = &[GROUP_X25519];
    config.key_share_groups = &[GROUP_X25519];
    config
}

fn handshake(store: &RootStore<'_>, server: Server) -> Result<(), TlsError> {
    handshake_with(client_config(store, HOST, None), server)
}

fn handshake_with(config: ClientConfig<'_>, server: Server) -> Result<(), TlsError> {
    let client = TlsClient::connect(server, config)?;
    // The handshake completed on the suite the server picked.
    if client.negotiated_cipher() != Some(Cipher::Aes128Gcm) {
        return Err(TlsError::Internal);
    }
    Ok(())
}

/// A full handshake per parameter set: a self-signed ML-DSA
/// certificate and an `mldsa44` / `mldsa65` / `mldsa87`
/// CertificateVerify.
fn tls_mldsa_handshake_each_set() -> TestResult {
    for (i, &(set, scheme)) in SETS.iter().enumerate() {
        let (Some(k), Some(signer)) = (key(set, 0x30 + i as u8), key(set, 0x30 + i as u8)) else {
            return TestResult::Fail("ML-DSA key from seed");
        };
        let Some(der) = self_signed(&k, Edits::default()) else {
            return TestResult::Fail("sign the certificate");
        };
        let der = leak(der);
        let store = pinned(der);
        if let Err(e) = handshake(&store, Server::new(vec![der], Some(signer), scheme)) {
            narf_console::klog!("tls mldsa {}: handshake {:?}", set.name(), e);
            return TestResult::Fail("ML-DSA handshake");
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/tls", tls_mldsa_handshake_each_set);

/// A handshake with the OpenSSL chain: the server sends the ML-DSA-44
/// leaf and the ML-DSA-65 intermediate, the client trusts the ML-DSA-87
/// root, and the CertificateVerify is signed with the leaf's seed.
fn tls_mldsa_handshake_openssl_chain() -> TestResult {
    let Some(signer) = key(ParamSet::MlDsa44, 0x44) else {
        return TestResult::Fail("mldsa44 from the leaf's seed");
    };
    let store = pinned(ROOT87);
    let server = Server::new(vec![LEAF44, INT65], Some(signer), SIG_MLDSA44);
    match handshake(&store, server) {
        Ok(()) => TestResult::Pass,
        Err(e) => {
            narf_console::klog!("tls mldsa chain: handshake {:?}", e);
            TestResult::Fail("handshake with the OpenSSL ML-DSA chain")
        }
    }
}
kernel_test_in!("net/tls", tls_mldsa_handshake_openssl_chain);

/// The client refuses a CertificateVerify with a flipped bit, one
/// octet short, or under a scheme of another parameter set than the
/// leaf key's.
fn tls_mldsa_handshake_negatives() -> TestResult {
    let Some(k) = key(ParamSet::MlDsa44, 0x50) else {
        return TestResult::Fail("ML-DSA-44 key from seed");
    };
    let Some(der) = self_signed(&k, Edits::default()) else {
        return TestResult::Fail("sign the certificate");
    };
    let der = leak(der);
    let store = pinned(der);
    let cases = [
        (
            Cv::FlipBit,
            SIG_MLDSA44,
            TlsError::CertError(X509Error::InvalidSignature),
        ),
        (Cv::Truncate, SIG_MLDSA44, TlsError::DecodeError),
        (Cv::Good, SIG_MLDSA65, TlsError::DecodeError),
    ];
    for (cv, scheme, want) in cases {
        let Some(signer) = key(ParamSet::MlDsa44, 0x50) else {
            return TestResult::Fail("ML-DSA-44 key from seed");
        };
        let mut server = Server::new(vec![der], Some(signer), scheme);
        server.cv = cv;
        let got = handshake(&store, server).err();
        if got != Some(want) {
            narf_console::klog!("tls mldsa {:?}/{:04x}: got {:?}", cv, scheme, got);
            return TestResult::Fail("a bad ML-DSA CertificateVerify was not refused");
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/tls", tls_mldsa_handshake_negatives);

/// RFC 8446 §4.4.3: the client refuses a valid ML-DSA CertificateVerify
/// under a scheme it did not offer, and an RSA CertificateVerify under
/// `rsa_pkcs1_sha256` (offered, for certificates) without checking the
/// signature — the same junk under `rsa_pss_rsae_sha256` reaches the
/// PSS check and fails there.
fn tls_cv_scheme_rules() -> TestResult {
    let Some(k) = key(ParamSet::MlDsa44, 0x60) else {
        return TestResult::Fail("ML-DSA-44 key from seed");
    };
    let Some(der) = self_signed(&k, Edits::default()) else {
        return TestResult::Fail("sign the certificate");
    };
    let der = leak(der);
    let store = pinned(der);
    const NO_MLDSA: &[u16] = &[SIG_RSA_PSS_RSAE_SHA256, SIG_ECDSA_SECP256R1_SHA256];
    // The control: the same server completes when ML-DSA is offered.
    let (Some(signer), Some(signer2)) =
        (key(ParamSet::MlDsa44, 0x60), key(ParamSet::MlDsa44, 0x60))
    else {
        return TestResult::Fail("ML-DSA-44 key from seed");
    };
    kt_assert_eq!(
        handshake(&store, Server::new(vec![der], Some(signer), SIG_MLDSA44)),
        Ok(())
    );
    let mut server = Server::new(vec![der], Some(signer2), SIG_MLDSA44);
    server.require_offer = false;
    kt_assert_eq!(
        handshake_with(client_config(&store, HOST, Some(NO_MLDSA)), server),
        Err(TlsError::DecodeError)
    );

    // An RSA-2048 leaf: 256-octet junk signatures.
    let rsa_store = pinned(RSA_ROOT);
    let cases = [
        (
            SIG_RSA_PSS_RSAE_SHA256,
            TlsError::CertError(X509Error::InvalidSignature),
        ),
        (SIG_RSA_PKCS1_SHA256, TlsError::DecodeError),
    ];
    for (scheme, want) in cases {
        let mut server = Server::new(vec![RSA_LEAF], None, scheme);
        server.cv = Cv::Junk(256);
        let got = handshake_with(client_config(&rsa_store, "example.com", None), server).err();
        if got != Some(want) {
            narf_console::klog!("tls cv scheme {:04x}: got {:?}", scheme, got);
            return TestResult::Fail("CertificateVerify scheme rule");
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/tls", tls_cv_scheme_rules);
