// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/drbg.c.
// Linux kernel credits: see LICENSES.md.

//! Host unit tests for the SP 800-90A mechanisms: the NIST CAVP DRBG
//! vectors (`drbg_cavp.rs`) through instantiate / reseed / generate.

extern crate std;

use alloc::vec;
use alloc::vec::Vec;

use super::*;

#[path = "drbg_cavp.rs"]
mod cavp;

fn hex(s: &str) -> Vec<u8> {
    let d = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("bad hex"),
    };
    assert!(s.len() % 2 == 0);
    s.as_bytes()
        .chunks(2)
        .map(|p| (d(p[0]) << 4) | d(p[1]))
        .collect()
}

fn run(t: &cavp::Cavp) -> Vec<u8> {
    let mut seed = hex(t.entropy);
    seed.extend(hex(t.nonce));
    let mut d = Drbg::instantiate(t.mech, &seed, &hex(t.pers));
    if !t.reseed.is_empty() {
        d.reseed(&hex(t.reseed), &hex(t.reseed_addtl));
    }
    let mut out = vec![0u8; t.out.len() / 2];
    for i in 0..2 {
        if t.pr {
            d.reseed(&hex(t.entpr[i]), &hex(t.addtl[i]));
            d.generate(&[], &mut out);
        } else {
            d.generate(&hex(t.addtl[i]), &mut out);
        }
    }
    out
}

#[test]
fn cavp_vectors_pass() {
    let mut per_mech = std::collections::BTreeMap::new();
    for (i, t) in cavp::CAVP.iter().enumerate() {
        assert_eq!(
            run(t),
            hex(t.out),
            "CAVP vector {i} ({:?}, pr {})",
            t.mech,
            t.pr
        );
        *per_mech.entry(alloc::format!("{:?}", t.mech)).or_insert(0) += 1;
    }
    // Every mechanism is covered, in all three CAVP files.
    assert_eq!(per_mech.len(), 9);
    assert!(per_mech.values().all(|&n| n == 12));
}

#[test]
fn ctr_drbg_cpu_matches_portable() {
    assert_eq!(super::kernel_tests::ctr_cpu_matches_portable(), Ok(()));
}

#[test]
fn reseed_counter_counts_requests() {
    let mut d = Drbg::instantiate(Mech::HmacSha512, &[7u8; 48], b"pers");
    assert_eq!(d.reseed_counter(), 1);
    let mut out = [0u8; 16];
    d.generate(&[], &mut out);
    d.generate(b"addtl", &mut out);
    assert_eq!(d.reseed_counter(), 3);
    d.reseed(&[9u8; 32], &[]);
    assert_eq!(d.reseed_counter(), 1);
}

#[test]
fn partial_blocks_are_prefixes() {
    // A request shorter than a block is the prefix of the full block a
    // fresh instance would produce (no mechanism truncates otherwise).
    for mech in [
        Mech::HmacSha256,
        Mech::HmacSha384,
        Mech::HmacSha512,
        Mech::HashSha256,
        Mech::HashSha384,
        Mech::HashSha512,
        Mech::CtrAes128,
        Mech::CtrAes192,
        Mech::CtrAes256,
    ] {
        let mut a = Drbg::instantiate(mech, &[3u8; 48], &[]);
        let mut b = Drbg::instantiate(mech, &[3u8; 48], &[]);
        let mut full = [0u8; 100];
        let mut part = [0u8; 37];
        a.generate(&[], &mut full);
        b.generate(&[], &mut part);
        assert_eq!(&full[..37], &part[..], "{mech:?}");
    }
}

#[test]
fn add_be_wraps_and_carries() {
    let mut x = [0x00, 0xff, 0xff];
    add_be(&mut x, &[1]);
    assert_eq!(x, [0x01, 0x00, 0x00]);
    let mut x = [0xff, 0xff];
    add_be(&mut x, &[0x00, 0x00, 0x02]);
    assert_eq!(x, [0x00, 0x01]);
}
