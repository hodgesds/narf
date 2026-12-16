// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Host tests for ML-KEM: the NIST ACVP vectors and the arithmetic
//! edge cases.
//!
//! `testdata/acvp-subset.txt` is a subset of the ACVP-Server
//! `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`
//! `internalProjection.json` files (see the file's header for the
//! revision and the format). Set `NARF_MLKEM_ACVP` to a file in the same
//! format built from the complete JSON to run every vector; `ke` lines
//! (seeded key generation and fixed-`m` encapsulation from another
//! implementation, e.g. OpenSSL 3.5's `hexseed` / `hexikme`) are accepted
//! there too.

extern crate std;

use alloc::string::String;
use alloc::vec::Vec;

use super::*;

const SUBSET: &str = include_str!("testdata/acvp-subset.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn arr32(s: &str) -> [u8; 32] {
    unhex(s).try_into().expect("32 bytes")
}

fn params(ps: &str) -> Params {
    match ps {
        "512" => ML_KEM_512,
        "768" => ML_KEM_768,
        "1024" => ML_KEM_1024,
        _ => panic!("parameter set {ps}"),
    }
}

fn sha3(b: &[u8]) -> String {
    crate::sha3::sha3_256(b)
        .iter()
        .map(|x| std::format!("{x:02x}"))
        .collect()
}

#[derive(Default, Debug)]
struct Counts {
    keygen: usize,
    encaps: usize,
    decaps: usize,
    ek_check: usize,
    dk_check: usize,
    cross: usize,
}

fn run_vectors(text: &str) -> Counts {
    let mut n = Counts::default();
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = line.split(' ').collect();
        let p = params(f[1]);
        let tc = f[2];
        match f[0] {
            "kg" => {
                let (ek, dk) = keygen_internal(&p, &arr32(f[3]), &arr32(f[4]));
                assert_eq!(sha3(&ek), f[5], "keyGen tcId {tc}: ek");
                assert_eq!(sha3(&dk), f[6], "keyGen tcId {tc}: dk");
                assert!(check_encaps_key(&p, &ek) && check_decaps_key(&p, &dk));
                n.keygen += 1;
            }
            "en" => {
                let (c, k) = encaps_internal(&p, &unhex(f[3]), &arr32(f[4]))
                    .unwrap_or_else(|e| panic!("encapsulation tcId {tc}: {e:?}"));
                assert_eq!(sha3(&c), f[5], "encapsulation tcId {tc}: c");
                assert_eq!(&k[..], &unhex(f[6])[..], "encapsulation tcId {tc}: k");
                n.encaps += 1;
            }
            "de" => {
                let k = decaps_internal(&p, &unhex(f[3]), &unhex(f[4]))
                    .unwrap_or_else(|e| panic!("decapsulation tcId {tc}: {e:?}"));
                assert_eq!(&k[..], &unhex(f[5])[..], "decapsulation tcId {tc}");
                n.decaps += 1;
            }
            "ekc" => {
                let ek = unhex(f[3]);
                assert_eq!(check_encaps_key(&p, &ek), f[4] == "1", "ek check tcId {tc}");
                if f[4] == "0" {
                    assert_eq!(
                        encaps_internal(&p, &ek, &[0; 32]).map(|_| ()),
                        Err(Error::EncapsKey)
                    );
                }
                n.ek_check += 1;
            }
            "dkc" => {
                let dk = unhex(f[3]);
                assert_eq!(check_decaps_key(&p, &dk), f[4] == "1", "dk check tcId {tc}");
                if f[4] == "0" {
                    let c = alloc::vec![0u8; p.ct_len()];
                    assert_eq!(
                        decaps_internal(&p, &dk, &c).map(|_| ()),
                        Err(Error::DecapsKey)
                    );
                }
                n.dk_check += 1;
            }
            // Seeded key generation and fixed-`m` encapsulation from
            // another implementation: `d ‖ z`, `m`, digests of ek and c, K.
            "ke" => {
                let seed = unhex(f[3]);
                let d: [u8; 32] = seed[..32].try_into().expect("d");
                let z: [u8; 32] = seed[32..].try_into().expect("z");
                let (ek, dk) = keygen_internal(&p, &d, &z);
                assert_eq!(sha3(&ek), f[5], "cross-check {line}: ek");
                let (c, k) = encaps_internal(&p, &ek, &arr32(f[4])).expect("encaps");
                assert_eq!(sha3(&c), f[6], "cross-check {line}: c");
                assert_eq!(&k[..], &unhex(f[7])[..], "cross-check {line}: k");
                assert_eq!(decaps_internal(&p, &dk, &c).expect("decaps"), k);
                n.cross += 1;
            }
            other => panic!("unknown vector kind {other}"),
        }
    }
    n
}

#[test]
fn acvp_subset() {
    let n = run_vectors(SUBSET);
    assert_eq!(n.keygen, 75);
    assert_eq!((n.encaps, n.decaps, n.ek_check, n.dk_check), (12, 12, 6, 6));
}

/// Every vector of a full conversion, when `NARF_MLKEM_ACVP` names one.
#[test]
fn acvp_full_if_present() {
    let Ok(path) = std::env::var("NARF_MLKEM_ACVP") else {
        return;
    };
    let text = std::fs::read_to_string(&path).expect("NARF_MLKEM_ACVP");
    let n = run_vectors(&text);
    std::println!("ML-KEM ACVP {path}: {n:?}");
}

#[test]
fn compress_is_exact() {
    for d in [1u32, 4, 5, 10, 11] {
        for x in 0..Q as u16 {
            // ⌈(2^d/q)·x⌋ = ⌊(2^(d+1)·x + q) / 2q⌋, exactly.
            let want = (((2u64 << d) * x as u64 + Q as u64) / (2 * Q as u64)) % (1 << d);
            assert_eq!(compress(d, x) as u64, want, "Compress_{d}({x})");
        }
        for y in 0..(1u16 << d) {
            let want = ((2 * Q as u64 * y as u64 + (1 << d)) / (2u64 << d)) as u16;
            assert_eq!(decompress(d, y), want, "Decompress_{d}({y})");
        }
    }
}

#[test]
fn encode_decode_roundtrip() {
    let mut f = [0u16; N];
    for d in [1u32, 4, 5, 10, 11] {
        for (i, c) in f.iter_mut().enumerate() {
            *c = ((i as u32).wrapping_mul(2_654_435_761) >> 7) as u16 & ((1u16 << d) - 1);
        }
        let mut b = alloc::vec![0u8; 32 * d as usize];
        byte_encode(d, &f, &mut b);
        let mut g = [0u16; N];
        byte_decode(d, &b, &mut g);
        assert_eq!(f, g, "d = {d}");
    }
}

#[test]
fn roundtrip_and_implicit_rejection() {
    for p in [ML_KEM_512, ML_KEM_768, ML_KEM_1024] {
        let (ek, dk) = keygen_internal(&p, &[7; 32], &[9; 32]);
        assert_eq!((ek.len(), dk.len()), (p.ek_len(), p.dk_len()));
        let (c, k) = encaps_internal(&p, &ek, &[3; 32]).expect("encaps");
        assert_eq!(c.len(), p.ct_len());
        assert_eq!(decaps_internal(&p, &dk, &c).expect("decaps"), k);

        // A corrupted ciphertext decapsulates to J(z ‖ c′), not to K.
        let mut bad = c.clone();
        bad[p.ct_len() / 2] ^= 1;
        let got = decaps_internal(&p, &dk, &bad).expect("decaps");
        assert_ne!(*got, *k);
        assert_eq!(*got, *hash_j(&[9; 32], &bad));

        // Length checks.
        assert_eq!(
            decaps_internal(&p, &dk, &c[1..]).map(|_| ()),
            Err(Error::Ciphertext)
        );
        assert_eq!(
            encaps_internal(&p, &ek[1..], &[3; 32]).map(|_| ()),
            Err(Error::EncapsKey)
        );

        // A coefficient of q (0xd01) in the first slot fails §7.2.
        let mut over = ek.clone();
        over[0] = 0x01;
        over[1] = (over[1] & 0xf0) | 0x0d;
        assert!(!check_encaps_key(&p, &over));

        // Flipping a bit of z changes only the rejection key.
        let mut dk2 = dk.clone();
        let last = dk2.len() - 1;
        dk2[last] ^= 0x80;
        assert_eq!(decaps_internal(&p, &dk2, &c).expect("decaps"), k);
        assert_ne!(decaps_internal(&p, &dk2, &bad).expect("decaps"), got);
    }
}
