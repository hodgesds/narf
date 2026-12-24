// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Host tests for SLH-DSA: the NIST ACVP vectors and the API edges.
//!
//! `testdata/acvp-subset.txt` is a subset of the ACVP-Server
//! `SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205` `internalProjection.json`
//! files (see the file's header for the revision and the format). Set
//! `NARF_SLHDSA_ACVP` to a file in the same format built from the
//! complete JSON to run every vector (use `--release`: the `s` sets sign
//! slowly).

extern crate std;

use alloc::string::String;
use alloc::vec::Vec;

use super::*;

const SUBSET: &str = include_str!("testdata/acvp-subset.txt");

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn sha3(b: &[u8]) -> String {
    crate::sha3::sha3_256(b)
        .iter()
        .map(|x| std::format!("{x:02x}"))
        .collect()
}

fn set(name: &str) -> Params {
    params::by_name(name).unwrap_or_else(|| panic!("parameter set {name}"))
}

fn prehash(name: &str) -> PreHash {
    match name {
        "SHA2-224" => PreHash::Sha224,
        "SHA2-256" => PreHash::Sha256,
        "SHA2-384" => PreHash::Sha384,
        "SHA2-512" => PreHash::Sha512,
        "SHA2-512/224" => PreHash::Sha512_224,
        "SHA2-512/256" => PreHash::Sha512_256,
        "SHA3-224" => PreHash::Sha3_224,
        "SHA3-256" => PreHash::Sha3_256,
        "SHA3-384" => PreHash::Sha3_384,
        "SHA3-512" => PreHash::Sha3_512,
        "SHAKE-128" => PreHash::Shake128,
        "SHAKE-256" => PreHash::Shake256,
        _ => panic!("hash {name}"),
    }
}

fn do_sign(
    p: &Params,
    iface: &str,
    sk: &[u8],
    m: &[u8],
    ctx: &[u8],
    rnd: Option<&[u8]>,
) -> Vec<u8> {
    match iface {
        "int" => sign_internal(p, m, sk, rnd),
        "pure" => sign(p, m, ctx, sk, rnd),
        ph => hash_sign(p, m, ctx, prehash(ph), sk, rnd),
    }
    .expect("sign")
}

fn do_verify(p: &Params, iface: &str, pk: &[u8], m: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    match iface {
        "int" => verify_internal(p, m, sig, pk),
        "pure" => verify(p, m, ctx, sig, pk),
        ph => hash_verify(p, m, ctx, prehash(ph), sig, pk),
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
struct Counts {
    keygen: usize,
    siggen: usize,
    sigver: usize,
}

fn run_vectors(text: &str) -> Counts {
    let mut c = Counts::default();
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let f: Vec<&str> = line.split(' ').collect();
        let p = set(f[1]);
        match f[0] {
            "kg" => {
                let (sk, pk) =
                    keygen_internal(&p, &unhex(f[2]), &unhex(f[3]), &unhex(f[4])).expect("keygen");
                assert_eq!(pk, unhex(f[5]), "{line:.60}");
                assert_eq!(&sk[2 * p.n..], &pk[..]);
                c.keygen += 1;
            }
            "sg" => {
                let (sk, m, ctx) = (unhex(f[4]), unhex(f[5]), unhex(f[6]));
                let rnd = unhex(f[7]);
                let rnd = (f[3] == "h").then_some(&rnd[..]);
                let sig = do_sign(&p, f[2], &sk, &m, &ctx, rnd);
                assert_eq!(sig.len(), p.sig_len());
                assert_eq!(sha3(&sig), f[8], "{line:.60}");
                assert!(do_verify(&p, f[2], &sk[2 * p.n..], &m, &ctx, &sig));
                c.siggen += 1;
            }
            "sv" => {
                let (pk, m, ctx, sig) = (unhex(f[4]), unhex(f[5]), unhex(f[6]), unhex(f[7]));
                let ok = do_verify(&p, f[2], &pk, &m, &ctx, &sig);
                assert_eq!(ok, f[3] == "1", "{line:.60}");
                if ok {
                    // Any one-byte change is rejected.
                    for at in [0, p.n, p.n + p.fors_len(), sig.len() - 1] {
                        let mut bad = sig.clone();
                        bad[at] ^= 0x40;
                        assert!(!do_verify(&p, f[2], &pk, &m, &ctx, &bad));
                    }
                }
                c.sigver += 1;
            }
            other => panic!("unknown line kind {other}"),
        }
    }
    c
}

#[test]
fn acvp_subset() {
    let c = run_vectors(SUBSET);
    assert_eq!(
        c,
        Counts {
            keygen: 24,
            siggen: 38,
            sigver: 2
        }
    );
}

#[test]
fn acvp_full_if_present() {
    let Ok(path) = std::env::var("NARF_SLHDSA_ACVP") else {
        return;
    };
    let c = run_vectors(&std::fs::read_to_string(&path).expect("NARF_SLHDSA_ACVP"));
    std::println!("SLH-DSA ACVP {path}: {c:?} passed");
}

#[test]
fn context_and_length_rules() {
    let p = params::SHAKE_128F;
    let (sk, pk) = keygen_internal(&p, &[1; 16], &[2; 16], &[3; 16]).expect("keygen");
    let sig = sign(&p, b"msg", b"ctx", &sk, None).expect("sign");
    assert!(verify(&p, b"msg", b"ctx", &sig, &pk));
    assert!(!verify(&p, b"msg", b"ctX", &sig, &pk));
    assert!(!verify(&p, b"msh", b"ctx", &sig, &pk));
    assert!(!verify(&p, b"msg", b"ctx", &sig[1..], &pk));
    assert!(!verify(&p, b"msg", b"ctx", &sig, &pk[1..]));
    // Pure and pre-hash domains are separated.
    assert!(!hash_verify(&p, b"msg", b"ctx", PreHash::Sha256, &sig, &pk));
    // A hedged signature differs but verifies.
    let hedged = sign(&p, b"msg", b"ctx", &sk, Some(&[9; 16])).expect("sign");
    assert_ne!(hedged, sig);
    assert!(verify(&p, b"msg", b"ctx", &hedged, &pk));

    let long = [0u8; 256];
    assert_eq!(
        sign(&p, b"m", &long, &sk, None).map(|_| ()),
        Err(Error::Length)
    );
    assert!(!verify(&p, b"m", &long, &sig, &pk));
    assert_eq!(
        sign(&p, b"m", b"", &sk, Some(&[0; 15])).map(|_| ()),
        Err(Error::Length)
    );
    assert_eq!(
        sign(&p, b"m", b"", &sk[1..], None).map(|_| ()),
        Err(Error::Key)
    );
    assert_eq!(
        keygen_internal(&p, &[1; 15], &[2; 16], &[3; 16]).map(|_| ()),
        Err(Error::Key)
    );
}

#[test]
fn every_set_round_trips_on_the_fast_path() {
    // Verification of a deterministic signature, for each fast set (the
    // slow sets are covered by the ACVP keyGen and sigVer vectors).
    for p in params::ALL.iter().filter(|p| p.name.ends_with('f')) {
        let n = p.n;
        let (sk, pk) =
            keygen_internal(p, &[7; 32][..n], &[8; 32][..n], &[9; 32][..n]).expect("keygen");
        let sig = sign(p, b"", b"", &sk, None).expect("sign");
        assert!(verify(p, b"", b"", &sig, &pk), "{}", p.name);
        let mut bad = sig.clone();
        bad[sig.len() / 2] ^= 1;
        assert!(!verify(p, b"", b"", &bad, &pk), "{}", p.name);
    }
}
