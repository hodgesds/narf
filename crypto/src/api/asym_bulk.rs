// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/rsa.c, crypto/rsassa-pkcs1.c,
// crypto/rsa-pkcs1pad.c.
// Linux kernel credits: see LICENSES.md.

//! Bulk known-answer run (host only, opt in): `NARF_ASYM_VECTORS`
//! names a file of converted Wycheproof (`testvectors_v1`) and NIST
//! CAVP cases, one per line, space-separated, `-` for empty:
//!
//! ```text
//! rsasig  <hash> <RSAPublicKey> <digest> <sig> <V|I|A> <source>
//! rsasign <hash> <RSAPrivateKey> <digest> <sig> V <source>
//! rsadec  <RSAPrivateKey> <ct> <msg> <V|I|A> <source>
//! ```
//!
//! `V` must be accepted (with the expected output), `I` refused, `A`
//! (Wycheproof "acceptable") is counted either way; lines of kinds this
//! build has no algorithm for are reported unparsed. The vector files
//! are not in the tree (Wycheproof: Copyright Google LLC, Apache-2.0;
//! CAVP: National Institute of Standards and Technology, NIST-Software),
//! and no case from them is copied here; the run prints per-kind counts
//! and fails on any mismatch.

extern crate std;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use std::{env, fs, println};

use crate::rsa::{self, RsaPrivateKey, RsaPublicKey};

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    let b = s.as_bytes();
    let d = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => c - b'A' + 10,
    };
    b.chunks(2)
        .map(|p| (d(p[0]) << 4) | p.get(1).map_or(0, |&c| d(c)))
        .collect()
}

/// `(kind label, accepted, output matched, expected)` of one line.
fn run(f: &[&str]) -> Option<(String, bool, bool, char)> {
    let exp = |s: &str| s.chars().next().unwrap_or('?');
    let fields = match f[0] {
        "rsasig" | "rsasign" | "ecdh" => 7,
        "rsadec" => 6,
        "ecdsa" => 8,
        _ => 5,
    };
    if f.len() != fields {
        return None;
    }
    Some(match f[0] {
        "rsasig" => {
            let prefix = rsa::digest_info_prefix(f[1])?;
            let ok = RsaPublicKey::from_der(&hex(f[2]))
                .and_then(|k| rsa::pkcs1_verify(&k, prefix, &hex(f[3]), &hex(f[4])))
                .is_ok();
            (String::from("rsassa-pkcs1 verify"), ok, true, exp(f[5]))
        }
        "rsasign" => {
            let prefix = rsa::digest_info_prefix(f[1])?;
            let key = RsaPrivateKey::from_der(&hex(f[2])).ok()?;
            let (d, want) = (hex(f[3]), hex(f[4]));
            let blind = alloc::vec![0x5au8; key.public().size() + 16];
            let plain = rsa::pkcs1_sign(&key, prefix, &d, None);
            let blinded = rsa::pkcs1_sign(&key, prefix, &d, Some(&blind));
            let ok = plain.is_ok() && rsa::pkcs1_verify(key.public(), prefix, &d, &want).is_ok();
            let same = plain.as_deref() == Ok(&want[..]) && blinded.as_deref() == Ok(&want[..]);
            (String::from("rsassa-pkcs1 sign"), ok, same, 'V')
        }
        "rsadec" => {
            let key = RsaPrivateKey::from_der(&hex(f[1])).ok();
            let ct = hex(f[2]);
            let m = key
                .filter(|k| ct.len() == k.public().size())
                .and_then(|k| k.private_op(&ct, None).ok())
                .and_then(|em| rsa::eme_pkcs1_decode(&em).ok());
            let same = m.as_deref().map(|v| &v[..]) == Some(&hex(f[3])[..]);
            (
                String::from("rsaes-pkcs1 decrypt"),
                m.is_some(),
                same,
                exp(f[4]),
            )
        }
        _ => return None,
    })
}

#[test]
fn bulk_vectors() {
    let Ok(path) = env::var("NARF_ASYM_VECTORS") else {
        println!("NARF_ASYM_VECTORS unset: bulk asymmetric vectors skipped");
        return;
    };
    let text = fs::read_to_string(&path).unwrap_or_default();
    assert!(!text.is_empty(), "no vectors in {path}");
    // label → [valid ok, invalid refused, acceptable, mismatched]
    let mut stats: BTreeMap<String, [usize; 4]> = BTreeMap::new();
    let mut bad: Vec<String> = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split(' ').collect();
        let Some((label, accepted, same, expect)) = run(&f) else {
            bad.push(alloc::format!("unparsed: {}", f.last().unwrap_or(&"")));
            continue;
        };
        let slot = stats.entry(label).or_default();
        let good = match expect {
            'V' => accepted && same,
            'I' => !accepted,
            _ => {
                slot[2] += 1;
                continue;
            }
        };
        if good {
            slot[usize::from(expect == 'I')] += 1;
        } else {
            slot[3] += 1;
            bad.push(alloc::format!("{expect} {}", f.last().unwrap_or(&"")));
        }
    }
    for (label, [v, i, a, m]) in &stats {
        println!("{label:24} valid {v:5}  invalid {i:5}  acceptable {a:4}  mismatched {m}");
    }
    assert!(
        bad.is_empty(),
        "{} mismatches, first: {:?}",
        bad.len(),
        &bad[..bad.len().min(20)]
    );
}
