// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Host tests for the hybrid KEMs: the X-Wing draft's vectors, an
//! X25519MLKEM768 vector composed from OpenSSL 3.5, and the X25519
//! rejection rules. `NARF_HYBRID_VECTORS` may name a file of further
//! X25519MLKEM768 lines (`hk <seed> <rand> <sha3(ek)> <sha3(ct)> <ss>`,
//! or `he <ek> <rand> <sha3(ct)> <ss>` for encapsulations to keys
//! generated elsewhere, e.g. checked against OpenSSL's decapsulation).

extern crate std;

use alloc::string::String;
use alloc::vec::Vec;

use super::*;

fn unhex(s: &str) -> Vec<u8> {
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

/// draft-connolly-cfrg-xwing-kem-11 Appendix C (pk and ct as digests).
const XWING: &[[&str; 5]] = &[
    [
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
        "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2\
         35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
        "5121745904643ad9dfacca7869292c19a8a69533b53e60666b7db910b4ad6367",
        "c0abd149f83f45324ac3a7ddc7606c71f257e5ea86113522834a0ee1bcb34e3e",
        "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
    ],
    [
        "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
        "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdef\
         aee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
        "799b6016e5daa56ffa1b5e79f7caf73413ceecd6df428642404cac41ddee4853",
        "7680b7ba47ae09bac4b43001edcef9d98e50df20026e70ba6a424447e1f2b961",
        "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
    ],
    [
        "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
        "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619\
         f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
        "1ef0c99a06026450564957a5402a788feffbbefdcce55d25de254d0a49eb095a",
        "3088688d63201d5d844170b79f148b2791c15f346ff6f8bd559807fbd442f91f",
        "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
    ],
];

#[test]
fn xwing_draft_vectors() {
    for [sk, eseed, pk_digest, ct_digest, ss] in XWING {
        let (sk, ss) = (unhex(sk), unhex(ss));
        let pk = xwing::public_key(&sk).expect("keygen");
        assert_eq!(sha3(&pk), *pk_digest);
        let (ct, got) = xwing::encaps_derand(&pk, &unhex(eseed)).expect("encaps");
        assert_eq!(sha3(&ct), *ct_digest);
        assert_eq!(&got[..], &ss[..]);
        assert_eq!(&xwing::decaps(&sk, &ct).expect("decaps")[..], &ss[..]);
    }
}

const HK: &str = "hk 662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb\
c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05\
77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a \
e6fdbf2bfa64beeac0fc8b546bdf79004a222e0aa372258f1f403246603258de\
5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb \
6f966125cbfe8b3f49b0d255c0a12df2da255cd38854dcbe322846ec97da58c7 \
08c372b8a29d5cad0253620de198ecd700138a54af907d509036962a6fc0b097 \
b24631e2cfb0c2439a618864d3ad4076a7612858e562292d59b27d7eb99da3b0\
4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

fn run_hybrid(text: &str) -> usize {
    let mut n = 0;
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let f: Vec<&str> = line.split(' ').collect();
        match f[0] {
            "hk" => {
                let (ek, dk) = x25519_mlkem768::keygen_derand(&unhex(f[1])).expect("keygen");
                assert_eq!(sha3(&ek), f[3]);
                let (ct, ss) = x25519_mlkem768::encaps_derand(&ek, &unhex(f[2])).expect("encaps");
                assert_eq!(sha3(&ct), f[4]);
                assert_eq!(&ss[..], &unhex(f[5])[..]);
                assert_eq!(x25519_mlkem768::decaps(&dk, &ct).expect("decaps"), ss);
            }
            "he" => {
                let (ct, ss) =
                    x25519_mlkem768::encaps_derand(&unhex(f[1]), &unhex(f[2])).expect("encaps");
                assert_eq!(sha3(&ct), f[3]);
                assert_eq!(&ss[..], &unhex(f[4])[..]);
            }
            other => panic!("unknown line kind {other}"),
        }
        n += 1;
    }
    n
}

#[test]
fn x25519_mlkem768_vector() {
    assert_eq!(run_hybrid(HK), 1);
}

#[test]
fn hybrid_vectors_if_present() {
    let Ok(path) = std::env::var("NARF_HYBRID_VECTORS") else {
        return;
    };
    let n = run_hybrid(&std::fs::read_to_string(&path).expect("NARF_HYBRID_VECTORS"));
    std::println!("X25519MLKEM768 vectors {path}: {n} passed");
}

#[test]
fn x25519_mlkem768_rejections() {
    use x25519_mlkem768 as hy;
    let mut seed = [5u8; hy::SEED_LEN];
    let (ek, dk) = hy::keygen_derand(&seed).expect("keygen");
    assert_eq!((ek.len(), dk.len()), (hy::EK_LEN, hy::DK_LEN));
    let (ct, ss) = hy::encaps_derand(&ek, &[6u8; 64]).expect("encaps");
    assert_eq!(ct.len(), hy::CT_LEN);
    assert_eq!(hy::decaps(&dk, &ct).expect("decaps"), ss);

    // A small-order X25519 share is refused on both sides.
    let mut bad_ek = ek.clone();
    bad_ek[ML_KEM_768.ek_len()..].fill(0);
    assert_eq!(
        hy::encaps_derand(&bad_ek, &[6u8; 64]).map(|_| ()),
        Err(Error::X25519)
    );
    let mut bad_ct = ct.clone();
    bad_ct[ML_KEM_768.ct_len()..].fill(0);
    assert_eq!(hy::decaps(&dk, &bad_ct).map(|_| ()), Err(Error::X25519));

    // An ML-KEM key failing FIPS 203 §7.2 is refused.
    let mut over = ek.clone();
    over[0] = 0xff;
    over[1] |= 0x0f;
    assert_eq!(
        hy::encaps_derand(&over, &[6u8; 64]).map(|_| ()),
        Err(Error::Kem(crate::mlkem::Error::EncapsKey))
    );

    // A zero X25519 secret is refused at key generation.
    seed[64..].fill(0);
    assert_eq!(hy::keygen_derand(&seed).map(|_| ()), Err(Error::X25519));
    assert_eq!(hy::decaps(&dk, &ct[1..]).map(|_| ()), Err(Error::Length));
}

#[test]
fn xwing_takes_low_order_shares() {
    // X-Wing specifies no all-zero check: the combiner binds ct_X and
    // pk_X, so a small-order share just gives a well-defined secret.
    let pk = xwing::public_key(&[1u8; 32]).expect("keygen");
    let mut low = pk.clone();
    low[ML_KEM_768.ek_len()..].fill(0);
    let (ct, ss) = xwing::encaps_derand(&low, &[2u8; 64]).expect("encaps");
    assert_eq!(ct.len(), xwing::CT_LEN);
    let (ct2, ss2) = xwing::encaps_derand(&pk, &[2u8; 64]).expect("encaps");
    assert_ne!(ss, ss2);
    assert_eq!(xwing::decaps(&[1u8; 32], &ct2).expect("decaps"), ss2);
    assert_eq!(
        xwing::decaps(&[1u8; 32], &ct2[1..]).map(|_| ()),
        Err(Error::Length)
    );
}
