// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/rsa.c, crypto/rsa-pkcs1pad.c.
// Linux kernel credits: see LICENSES.md.

//! Host tests for [`crate::rsa`]: the OpenSSL-made keys and raw vectors
//! of [`crate::api::asym_kat`] at all four sizes, blinding, and the
//! PKCS #1 v1.5 encryption block.

use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::api::asym_kat::*;

fn hex(s: &str) -> Vec<u8> {
    let b: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    b.chunks(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap_or("00"), 16).unwrap_or(0))
        .collect()
}

#[test]
fn raw_known_answers_all_sizes() {
    for (sk, pk, m, c) in [
        (RSA1024_SK, RSA1024_PK, RSA1024_RAW_M, RSA1024_RAW_C),
        (RSA3072_SK, RSA3072_PK, RSA3072_RAW_M, RSA3072_RAW_C),
        (RSA4096_SK, RSA4096_PK, RSA4096_RAW_M, RSA4096_RAW_C),
    ] {
        let key = RsaPrivateKey::from_der(&hex(sk)).expect("private key");
        let pubk = RsaPublicKey::from_der(&hex(pk)).expect("public key");
        assert_eq!(key.public_der(), hex(pk));
        assert_eq!(pubk.to_der(), hex(pk));
        let (m, c) = (hex(m), hex(c));
        assert_eq!(pubk.public_op(&m).expect("encrypt"), c);
        assert_eq!(&key.private_op(&c, None).expect("decrypt")[..], &m[..]);
        let blind = vec![0xa5u8; pubk.size() + 16];
        assert_eq!(
            &key.private_op(&c, Some(&blind)).expect("blinded")[..],
            &m[..]
        );
    }
}

#[test]
fn rsa2048_parts_and_sizes() {
    let sk = hex(RSA2048_SK);
    let parts = parse_private_der(&sk).expect("parts");
    assert_eq!(parts.n.len(), 256);
    assert_eq!(parts.e, &[0x01, 0x00, 0x01]);
    assert_eq!(modulus_len(parts.n), Ok(256));
    assert_eq!(modulus_len(&parts.n[..96]), Err(RsaError::BadKey));
    assert_eq!(modulus_len(&parts.n[..64]), Ok(64));
    let mut wide = vec![0x80u8; 513];
    wide[0] = 1;
    assert_eq!(modulus_len(&wide), Err(RsaError::BadKey));
    // Blinding by a value sharing no factor with n, and by the
    // degenerate seeds that skip it, all give the same answer.
    let key = RsaPrivateKey::from_der(&sk).expect("key");
    let c = vec![0x33u8; 255];
    let plain = key.private_op(&c, None).expect("plain");
    for seed in [
        vec![0u8; 272],
        vec![1u8],
        parts.n.to_vec(),
        vec![0xffu8; 272],
    ] {
        assert_eq!(key.private_op(&c, Some(&seed)).expect("blinded"), plain);
    }
}

#[test]
fn eme_pkcs1_block() {
    let k = 64;
    let m = b"hello";
    let ps = vec![0x11u8; k - m.len() - 3];
    let em = eme_pkcs1_encode(m, k, &ps).expect("encode");
    assert_eq!(&em[..2], &[0, 2]);
    assert_eq!(&eme_pkcs1_decode(&em).expect("decode")[..], m);
    // Too long, wrong PS length, a zero in PS.
    assert!(eme_pkcs1_encode(&[0u8; 54], k, &[1u8; 7]).is_err());
    assert!(eme_pkcs1_encode(m, k, &ps[1..]).is_err());
    let mut zps = ps.clone();
    zps[3] = 0;
    assert!(eme_pkcs1_encode(m, k, &zps).is_err());
    // Decoding refuses a wrong type byte, a short PS and no separator.
    let mut bad = em.clone();
    bad[1] = 1;
    assert_eq!(eme_pkcs1_decode(&bad), Err(RsaError::Decoding));
    let mut bad = em.clone();
    bad[0] = 1;
    assert_eq!(eme_pkcs1_decode(&bad), Err(RsaError::Decoding));
    let mut short = em.clone();
    short[9] = 0;
    assert_eq!(eme_pkcs1_decode(&short), Err(RsaError::Decoding));
    let mut eight = em.clone();
    eight[10] = 0;
    assert_eq!(&eme_pkcs1_decode(&eight).expect("8-byte PS")[..], &em[11..]);
    let mut none = em.clone();
    let sep = k - m.len() - 1;
    none[sep] = 0x22;
    let mut m2 = none.clone();
    m2.iter_mut().skip(2).for_each(|b| *b |= 1);
    assert_eq!(eme_pkcs1_decode(&m2), Err(RsaError::Decoding));
    // An empty message is a separator in the last byte.
    let em0 = eme_pkcs1_encode(&[], k, &vec![9u8; k - 3]).expect("empty");
    assert!(eme_pkcs1_decode(&em0).expect("decode empty").is_empty());
}

#[test]
fn der_integer_shapes() {
    let mut out = Vec::new();
    der_uint(&mut out, &[0x00, 0x00, 0x7f]);
    der_uint(&mut out, &[0x80]);
    der_uint(&mut out, &[]);
    assert_eq!(
        out,
        [0x02, 0x01, 0x7f, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x00]
    );
    let seq = der_seq(&out);
    let v = der_uint_seq(&seq, 3).expect("parse back");
    assert_eq!(v, [&[0x7f][..], &[0x80][..], &[][..]]);
    assert!(der_uint_seq(&seq, 2).is_none());
    assert!(der_uint_seq(&seq, 4).is_none());
    // A long-form length the short form could carry is refused.
    assert!(der_uint_seq(&[0x30, 0x81, 0x03, 0x02, 0x01, 0x05], 1).is_none());
    assert!(der_uint_seq(&[0x30, 0x03, 0x02, 0x01, 0x05], 1).is_some());
}
