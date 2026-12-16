// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/tests/mldsa_kunit.c (the
// malformed-signature cases: z range, hint encoding, length and mutation).
// Linux kernel credits: see LICENSES.md.

//! Host tests: the NIST ACVP subset in `testdata/acvp-subset.txt`, the
//! OpenSSL-derived KATs, and the rejection cases Linux's KUnit suite
//! checks. Set `NARF_MLDSA_ACVP=<file>` to also run a full ACVP
//! conversion in the same line format.

extern crate std;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::*;

fn unhex(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    s.chunks(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

fn b64(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    let val = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("bad base64"),
        }
    };
    let mut out = Vec::new();
    for chunk in s.as_bytes().chunks(4) {
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        let mut n = 0u32;
        for &c in chunk {
            n = (n << 6) | if c == b'=' { 0 } else { val(c) };
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..3 - pad]);
    }
    out
}

fn set(s: &str) -> ParamSet {
    match s {
        "44" => ParamSet::MlDsa44,
        "65" => ParamSet::MlDsa65,
        "87" => ParamSet::MlDsa87,
        _ => panic!("bad set {s}"),
    }
}

fn prehash(name: &str) -> PreHash {
    *PreHash::ALL
        .iter()
        .find(|p| p.name() == name)
        .unwrap_or_else(|| panic!("unknown pre-hash {name}"))
}

fn sha3(b: &[u8]) -> String {
    crate::sha3::sha3_256(b)
        .iter()
        .map(|x| alloc::format!("{x:02x}"))
        .collect()
}

#[derive(Default, Debug)]
struct Counts {
    keygen: usize,
    siggen: usize,
    sigver_accept: usize,
    sigver_reject: usize,
}

fn run_line(line: &str, n: &mut Counts) {
    let f: Vec<&str> = line.split(' ').collect();
    match f[0] {
        "keygen" => {
            let ps = set(f[1]);
            let seed: [u8; 32] = unhex(f[2]).try_into().unwrap();
            let kp = keygen(ps, &seed);
            assert_eq!(sha3(&kp.public_key), f[3], "keygen pk {line:.80}");
            assert_eq!(sha3(&kp.private_key), f[4], "keygen sk {line:.80}");
            // The expanded key implies the same public key.
            assert_eq!(public_key(ps, &kp.private_key).unwrap(), kp.public_key);
            n.keygen += 1;
        }
        "siggen" => {
            let ps = set(f[1]);
            let rnd: [u8; 32] = if f[2] == "det" {
                DETERMINISTIC
            } else {
                b64(f[2]).try_into().unwrap()
            };
            let sk = b64(f[4]);
            let msg = b64(f[5]);
            let ctx = b64(f[6]);
            let sig = match f[3] {
                "pure" => sign(ps, &sk, &msg, &ctx, &rnd),
                "internal" => sign_internal(ps, &sk, &msg, &rnd),
                "mu" => sign_mu(ps, &sk, &msg.as_slice().try_into().unwrap(), &rnd),
                h => hash_sign(ps, &sk, &msg, &ctx, prehash(&h["prehash:".len()..]), &rnd),
            }
            .unwrap();
            assert_eq!(sha3(&sig), f[7], "siggen {} {} {}", f[1], f[2], f[3]);
            // And it verifies under the key the expanded sk implies.
            let pk = public_key(ps, &sk).unwrap();
            let ok = match f[3] {
                "pure" => verify(ps, &pk, &msg, &ctx, &sig),
                "internal" => verify_internal(ps, &pk, &msg, &sig),
                "mu" => verify_mu(ps, &pk, &msg.as_slice().try_into().unwrap(), &sig),
                h => hash_verify(ps, &pk, &msg, &ctx, prehash(&h["prehash:".len()..]), &sig),
            };
            assert_eq!(ok, Ok(()));
            n.siggen += 1;
        }
        "sigver" => {
            let ps = set(f[1]);
            let pk = b64(f[4]);
            let msg = b64(f[5]);
            let ctx = b64(f[6]);
            let sig = b64(f[7]);
            let got = match f[2] {
                "pure" => verify(ps, &pk, &msg, &ctx, &sig),
                "internal" => verify_internal(ps, &pk, &msg, &sig),
                "mu" => verify_mu(ps, &pk, &msg.as_slice().try_into().unwrap(), &sig),
                h => hash_verify(ps, &pk, &msg, &ctx, prehash(&h["prehash:".len()..]), &sig),
            };
            if f[3] == "accept" {
                assert_eq!(got, Ok(()), "sigver accept {} {}", f[1], f[2]);
                n.sigver_accept += 1;
            } else {
                assert!(got.is_err(), "sigver reject {} {}", f[1], f[2]);
                n.sigver_reject += 1;
            }
        }
        k => panic!("unknown record {k}"),
    }
}

fn run_file(text: &str) -> Counts {
    let mut n = Counts::default();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        run_line(line, &mut n);
    }
    n
}

#[test]
fn acvp_subset() {
    let n = run_file(include_str!("testdata/acvp-subset.txt"));
    std::eprintln!("ML-DSA ACVP subset: {n:?}");
    assert_eq!(n.keygen, 75);
    assert!(n.siggen >= 24 && n.sigver_reject >= 12 && n.sigver_accept >= 4);
}

/// The full ACVP set, converted to the subset's line format, when
/// `NARF_MLDSA_ACVP` names it (not shipped: about 5.5 MB).
#[test]
fn acvp_full_from_env() {
    let Some(path) = std::env::var_os("NARF_MLDSA_ACVP") else {
        return;
    };
    let text = std::fs::read_to_string(path).unwrap();
    let n = run_file(&text);
    std::eprintln!("ML-DSA ACVP full: {n:?}");
}

#[test]
fn openssl_kats() {
    for k in kat::KATS.iter() {
        let (ps, ph) = if let Some(rest) = k.name.strip_prefix("hashmldsa") {
            let ps = set(&rest[..2]);
            (ps, Some(prehash(&rest[3..rest.len() - 1])))
        } else {
            (set(&k.name["mldsa".len()..]), None)
        };
        let seed = unhex(k.sk);
        let pk = public_key(ps, &seed).unwrap();
        assert_eq!(alloc::format!("sha3-256:{}", sha3(&pk)), k.pk, "{}", k.name);
        let rnd: [u8; 32] = if k.rnd.is_empty() {
            DETERMINISTIC
        } else {
            unhex(k.rnd).try_into().unwrap()
        };
        let (msg, ctx) = (unhex(k.msg), unhex(k.ctx));
        let sig = match ph {
            None => sign(ps, &seed, &msg, &ctx, &rnd),
            Some(ph) => hash_sign_digest(ps, &seed, &msg, &ctx, ph, &rnd),
        }
        .unwrap();
        assert_eq!(
            alloc::format!("sha3-256:{}", sha3(&sig)),
            k.sig,
            "{}",
            k.name
        );
        // Signing from the expanded key gives the same signature.
        let kp = keygen(ps, &seed.as_slice().try_into().unwrap());
        let again = match ph {
            None => sign(ps, &kp.private_key, &msg, &ctx, &rnd),
            Some(ph) => hash_sign_digest(ps, &kp.private_key, &msg, &ctx, ph, &rnd),
        };
        assert_eq!(again.as_ref(), Ok(&sig));
    }
}

#[test]
fn round_trips_contexts_and_prehash() {
    for ps in ParamSet::ALL {
        let kp = keygen(ps, &[ps.signature_len() as u8; 32]);
        let pk = &kp.public_key;
        let sk = &kp.private_key;
        let msg = b"the quick brown fox";
        let ctx255 = [0xc7u8; 255];
        for ctx in [&b""[..], b"ctx", &ctx255[..]] {
            let sig = sign(ps, sk, msg, ctx, &[3; 32]).unwrap();
            assert_eq!(sig.len(), ps.signature_len());
            assert_eq!(verify(ps, pk, msg, ctx, &sig), Ok(()));
            assert_eq!(
                verify(ps, pk, msg, b"other", &sig),
                Err(Error::InvalidSignature)
            );
            assert_eq!(
                verify(ps, pk, b"the quick brown fix", ctx, &sig),
                Err(Error::InvalidSignature)
            );
            // Hedged and deterministic signatures differ; both verify.
            let det = sign(ps, sk, msg, ctx, &DETERMINISTIC).unwrap();
            assert_ne!(det, sig);
            assert_eq!(verify(ps, pk, msg, ctx, &det), Ok(()));
            assert_eq!(sign(ps, sk, msg, ctx, &DETERMINISTIC).unwrap(), det);
        }
        let ctx256 = [0u8; 256];
        assert_eq!(
            sign(ps, sk, msg, &ctx256, &DETERMINISTIC),
            Err(Error::ContextTooLong)
        );
        assert_eq!(
            verify(ps, pk, msg, &ctx256, &[0; 10]),
            Err(Error::ContextTooLong)
        );
        // External μ is the same signature as pure ML-DSA.
        let mu = external_mu(ps, pk, msg, b"ctx").unwrap();
        assert_eq!(
            sign_mu(ps, sk, &mu, &DETERMINISTIC),
            sign(ps, sk, msg, b"ctx", &DETERMINISTIC)
        );
        // HashML-DSA with every pre-hash; a pure signature is not a
        // HashML-DSA one and vice versa.
        for ph in PreHash::ALL {
            let sig = hash_sign(ps, sk, msg, b"c", ph, &[9; 32]).unwrap();
            assert_eq!(hash_verify(ps, pk, msg, b"c", ph, &sig), Ok(()));
            let mut d = [0u8; 64];
            let n = ph.digest(msg, &mut d);
            assert_eq!(hash_verify_digest(ps, pk, &d[..n], b"c", ph, &sig), Ok(()));
            assert_eq!(
                hash_verify_digest(ps, pk, &d[..n - 1], b"c", ph, &sig),
                Err(Error::BadDigest)
            );
            assert_eq!(
                verify(ps, pk, msg, b"c", &sig),
                Err(Error::InvalidSignature)
            );
            let other = if ph == PreHash::Sha256 {
                PreHash::Sha512
            } else {
                PreHash::Sha256
            };
            assert_eq!(
                hash_verify(ps, pk, msg, b"c", other, &sig),
                Err(Error::InvalidSignature)
            );
        }
    }
}

#[test]
fn private_key_forms() {
    let ps = ParamSet::MlDsa65;
    let seed = [0x42u8; 32];
    let kp = keygen(ps, &seed);
    assert_eq!(public_key(ps, &seed).unwrap(), kp.public_key);
    assert_eq!(public_key(ps, &kp.private_key).unwrap(), kp.public_key);
    assert_eq!(public_key(ps, &seed[..31]), Err(Error::BadPrivateKey));
    assert_eq!(
        public_key(ps, &kp.private_key[1..]),
        Err(Error::BadPrivateKey)
    );
    // A seed is not a key of another parameter set's expanded length.
    assert_eq!(
        public_key(ParamSet::MlDsa44, &kp.private_key),
        Err(Error::BadPrivateKey)
    );
    // s1's first coefficient field set to 15 (> 2η = 8): out of range.
    let mut bad = kp.private_key.to_vec();
    bad[128] |= 0x0f;
    assert_eq!(
        sign(ps, &bad, b"m", b"", &DETERMINISTIC),
        Err(Error::BadPrivateKey)
    );
    // In range but inconsistent with t0 / tr: public_key refuses it.
    let mut bad = kp.private_key.to_vec();
    bad[128] ^= 0x01;
    assert_eq!(public_key(ps, &bad), Err(Error::BadPrivateKey));
    // A tampered tr changes μ: the signature no longer verifies.
    let mut bad = kp.private_key.to_vec();
    bad[64] ^= 1;
    let sig = sign(ps, &bad, b"m", b"", &DETERMINISTIC).unwrap();
    assert_eq!(
        verify(ps, &kp.public_key, b"m", b"", &sig),
        Err(Error::InvalidSignature)
    );
}

fn layout(ps: ParamSet) -> (usize, usize, usize, usize) {
    let p = ps.params();
    let zb = 32 * p.z_bits() as usize;
    (p.ctilde_len, p.l * zb, p.omega, p.k)
}

/// Linux `test_mldsa_z_range`: an out-of-range `z` coefficient is a
/// malformed signature, an in-range change an invalid one.
#[test]
fn z_range_boundaries() {
    for ps in ParamSet::ALL {
        let p = ps.params();
        let kp = keygen(ps, &[1; 32]);
        let sig = sign(ps, &kp.private_key, b"z", b"", &DETERMINISTIC).unwrap();
        let (cl, ..) = layout(ps);
        let bits = p.z_bits();
        let mask = (1u32 << bits) - 1;
        let orig = u32::from_le_bytes(sig[cl..cl + 4].try_into().unwrap());
        let put = |c: i32| {
            let mut s = sig.clone();
            let v = (orig & !mask) | ((p.gamma1 - c) as u32 & mask);
            s[cl..cl + 4].copy_from_slice(&v.to_le_bytes());
            verify(ps, &kp.public_key, b"z", b"", &s)
        };
        let (g1, b) = (p.gamma1, p.beta);
        for c in [-g1 + 1, -(g1 - b), g1, g1 - b] {
            assert_eq!(put(c), Err(Error::MalformedSignature), "{ps:?} z={c}");
        }
        let first = p.gamma1 - (orig & mask) as i32;
        for c in [-(g1 - b - 1), 0, g1 - b - 1] {
            if c != first {
                assert_eq!(put(c), Err(Error::InvalidSignature), "{ps:?} z={c}");
            }
        }
    }
}

/// Linux `test_mldsa_bad_hints` plus the length checks of
/// `test_mldsa`.
#[test]
fn malformed_hints_and_lengths() {
    for ps in ParamSet::ALL {
        let kp = keygen(ps, &[2; 32]);
        let pk = &kp.public_key;
        // Find a signature with at least two hints in the first
        // polynomial and fewer than ω in total.
        let mut m = 0u8;
        let (_, _, omega, k) = layout(ps);
        let sig = loop {
            let s = sign(ps, &kp.private_key, &[m], b"", &DETERMINISTIC).unwrap();
            let hv = &s[s.len() - omega - k..];
            if hv[omega] >= 2 && usize::from(hv[omega + k - 1]) < omega {
                break s;
            }
            m += 1;
        };
        let msg = [m];
        let ok = |s: &[u8]| verify(ps, pk, &msg, b"", s);
        assert_eq!(ok(&sig), Ok(()));
        let hint = sig.len() - omega - k;
        let mut s = sig.clone();
        s[hint + omega + k - 1] = omega as u8 + 1;
        assert_eq!(ok(&s), Err(Error::MalformedSignature), "count > ω");
        let mut s = sig.clone();
        s[hint + omega + k - 1] = s[hint + omega + k - 2].wrapping_sub(1);
        assert_eq!(ok(&s), Err(Error::MalformedSignature), "count decreases");
        let mut s = sig.clone();
        s.swap(hint, hint + 1);
        assert_eq!(
            ok(&s),
            Err(Error::MalformedSignature),
            "indices out of order"
        );
        let mut s = sig.clone();
        s[hint + omega - 1] = 0xff;
        assert_eq!(ok(&s), Err(Error::MalformedSignature), "non-zero padding");
        // Lengths.
        assert_eq!(ok(&sig[..sig.len() - 1]), Err(Error::MalformedSignature));
        let mut long = sig.clone();
        long.push(0);
        assert_eq!(ok(&long), Err(Error::MalformedSignature));
        assert_eq!(
            verify(ps, &pk[1..], &msg, b"", &sig),
            Err(Error::BadPublicKey)
        );
        assert_eq!(verify(ps, pk, &[], b"", &sig), Err(Error::InvalidSignature));
    }
}

/// Linux `test_mldsa_mutation`: any single-bit change to the
/// signature, message or public key is refused.
#[test]
fn single_bit_mutations() {
    let ps = ParamSet::MlDsa44;
    let kp = keygen(ps, &[3; 32]);
    let mut msg = vec![0x5au8; 100];
    let mut sig = sign(ps, &kp.private_key, &msg, b"", &DETERMINISTIC).unwrap();
    let mut pk = kp.public_key.clone();
    let mut x = 0x1234_5678u32;
    let mut next = |n: usize| {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x as usize % n
    };
    for _ in 0..100 {
        let (i, b) = (next(sig.len()), 1u8 << next(8));
        sig[i] ^= b;
        assert!(verify(ps, &pk, &msg, b"", &sig).is_err());
        sig[i] ^= b;
        let (i, b) = (next(msg.len()), 1u8 << next(8));
        msg[i] ^= b;
        assert!(verify(ps, &pk, &msg, b"", &sig).is_err());
        msg[i] ^= b;
        let (i, b) = (next(pk.len()), 1u8 << next(8));
        pk[i] ^= b;
        assert!(verify(ps, &pk, &msg, b"", &sig).is_err());
        pk[i] ^= b;
    }
    assert_eq!(verify(ps, &pk, &msg, b"", &sig), Ok(()));
}
