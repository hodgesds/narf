// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no KEM algorithm
// type); registration follows crypto/algapi.c and crypto/testmgr.c.
// Linux kernel credits: see LICENSES.md.

//! The hybrid KEMs in the crypto API ([`crate::api::Kind::Kem`]):
//!
//! - `x25519-mlkem768`: seed `d ‖ z ‖ sk_X` (96), `ek` 1216, `dk` 2432
//!   (ML-KEM `dk` ‖ `sk_X`, OpenSSL 3.5's private-key layout), `m ‖
//!   eph_X` (64), ciphertext 1120, shared secret 64.
//! - `xwing`: seed = decapsulation key (32), `ek` 1216, `eseed` (64),
//!   ciphertext 1120, shared secret 32.
//!
//! An encapsulation key of the wrong length or failing the ML-KEM §7.2
//! check, and an X25519 component that yields the all-zero secret
//! (`x25519-mlkem768` only; X-Wing specifies no such check), are
//! [`CryptoError::BadKey`].

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::{x25519_mlkem768 as hy, xwing, Error};
use crate::api::testmgr::KemVector;
use crate::api::{
    ready, AlgInfo, CryptoError, CryptoFuture, Imp, KemImpl, KemSizes, Kind, PRIORITY_GENERIC,
};

fn map_err(e: Error) -> CryptoError {
    match e {
        Error::Kem(crate::mlkem::Error::Ciphertext) | Error::Length => CryptoError::BadLength,
        Error::Kem(crate::mlkem::Error::Entropy) | Error::Entropy => CryptoError::Entropy,
        Error::Kem(_) | Error::X25519 => CryptoError::BadKey,
    }
}

struct X25519MlKem768;

impl KemImpl for X25519MlKem768 {
    fn sizes(&self) -> KemSizes {
        KemSizes {
            seed: hy::SEED_LEN,
            ek: hy::EK_LEN,
            dk: hy::DK_LEN,
            m: hy::RAND_LEN,
            ct: hy::CT_LEN,
            ss: hy::SS_LEN,
        }
    }

    fn keygen(&self, seed: &[u8]) -> CryptoFuture {
        if seed.len() != hy::SEED_LEN {
            return ready(Err(CryptoError::BadKey));
        }
        ready(
            hy::keygen_derand(seed)
                .map(|(mut ek, dk)| {
                    ek.extend_from_slice(&dk);
                    ek
                })
                .map_err(map_err),
        )
    }

    fn encaps(&self, ek: &[u8], m: &[u8]) -> CryptoFuture {
        if ek.len() != hy::EK_LEN {
            return ready(Err(CryptoError::BadKey));
        }
        ready(
            hy::encaps_derand(ek, m)
                .map(|(mut ct, ss)| {
                    ct.extend_from_slice(&ss[..]);
                    ct
                })
                .map_err(map_err),
        )
    }

    fn decaps(&self, dk: &[u8], ct: Vec<u8>) -> CryptoFuture {
        if dk.len() != hy::DK_LEN {
            return ready(Err(CryptoError::BadKey));
        }
        ready(hy::decaps(dk, &ct).map(|ss| ss.to_vec()).map_err(map_err))
    }
}

struct XWing;

impl KemImpl for XWing {
    fn sizes(&self) -> KemSizes {
        KemSizes {
            seed: xwing::SK_LEN,
            ek: xwing::PK_LEN,
            dk: xwing::SK_LEN,
            m: xwing::ESEED_LEN,
            ct: xwing::CT_LEN,
            ss: xwing::SS_LEN,
        }
    }

    fn keygen(&self, seed: &[u8]) -> CryptoFuture {
        ready(
            xwing::public_key(seed)
                .map(|mut pk| {
                    pk.extend_from_slice(seed);
                    pk
                })
                .map_err(|_| CryptoError::BadKey),
        )
    }

    fn encaps(&self, ek: &[u8], m: &[u8]) -> CryptoFuture {
        if ek.len() != xwing::PK_LEN {
            return ready(Err(CryptoError::BadKey));
        }
        ready(
            xwing::encaps_derand(ek, m)
                .map(|(mut ct, ss)| {
                    ct.extend_from_slice(&ss[..]);
                    ct
                })
                .map_err(map_err),
        )
    }

    fn decaps(&self, dk: &[u8], ct: Vec<u8>) -> CryptoFuture {
        if dk.len() != xwing::SK_LEN {
            return ready(Err(CryptoError::BadKey));
        }
        ready(
            xwing::decaps(dk, &ct)
                .map(|ss| ss.to_vec())
                .map_err(map_err),
        )
    }
}

// ML-KEM-768 part: NIST ACVP-Server ML-KEM-keyGen-FIPS203 tcId 26 `d ‖ z`
// and ML-KEM-encapDecap-FIPS203 tcId 26 `m`; X25519 part: RFC 7748 §6.1
// Alice's secret (key pair) and Bob's (ephemeral). Expected values were
// composed from OpenSSL 3.5's ML-KEM-768 (`hexseed`, `hexikme`) and
// X25519, and the composition was checked against OpenSSL 3.5's own
// X25519MLKEM768 decapsulation. The shared secret is the `mlkem768`
// vector's secret followed by RFC 7748's `4a5d9d5b…`.
static X25519_MLKEM768_KAT: &[KemVector] = &[KemVector {
    seed: "662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb\
           c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05\
           77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    m: "e6fdbf2bfa64beeac0fc8b546bdf79004a222e0aa372258f1f403246603258de\
        5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ek: "sha3-256:6f966125cbfe8b3f49b0d255c0a12df2da255cd38854dcbe322846ec97da58c7",
    ct: "sha3-256:08c372b8a29d5cad0253620de198ecd700138a54af907d509036962a6fc0b097",
    ss: "b24631e2cfb0c2439a618864d3ad4076a7612858e562292d59b27d7eb99da3b0\
         4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
}];

// draft-connolly-cfrg-xwing-kem-11 Appendix C, all three vectors, with
// `pk` and `ct` as SHA3-256 digests.
static XWING_KAT: &[KemVector] = &[
    KemVector {
        seed: "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
        m: "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2\
            35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
        ek: "sha3-256:5121745904643ad9dfacca7869292c19a8a69533b53e60666b7db910b4ad6367",
        ct: "sha3-256:c0abd149f83f45324ac3a7ddc7606c71f257e5ea86113522834a0ee1bcb34e3e",
        ss: "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
    },
    KemVector {
        seed: "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
        m: "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdef\
            aee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
        ek: "sha3-256:799b6016e5daa56ffa1b5e79f7caf73413ceecd6df428642404cac41ddee4853",
        ct: "sha3-256:7680b7ba47ae09bac4b43001edcef9d98e50df20026e70ba6a424447e1f2b961",
        ss: "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
    },
    KemVector {
        seed: "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
        m: "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619\
            f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
        ek: "sha3-256:1ef0c99a06026450564957a5402a788feffbbefdcce55d25de254d0a49eb095a",
        ct: "sha3-256:3088688d63201d5d844170b79f148b2791c15f346ff6f8bd559807fbd442f91f",
        ss: "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
    },
];

/// Hybrid KEM known-answer vectors by algorithm name.
pub(crate) fn kem_kat(name: &str) -> Option<&'static [KemVector]> {
    Some(match name {
        "x25519-mlkem768" => X25519_MLKEM768_KAT,
        "xwing" => XWING_KAT,
        _ => return None,
    })
}

fn info(name: &str, ss: usize) -> AlgInfo {
    AlgInfo {
        name: String::from(name),
        driver: alloc::format!("{name}-generic"),
        priority: PRIORITY_GENERIC,
        kind: Kind::Kem,
        block_size: 0,
        out_size: ss,
        iv_size: 0,
        key_sizes: Vec::new(),
        offload: false,
    }
}

/// The generic hybrid KEM registrations.
pub(crate) fn algorithms() -> Vec<(AlgInfo, Imp)> {
    alloc::vec![
        (
            info("x25519-mlkem768", hy::SS_LEN),
            Imp::Kem(Arc::new(X25519MlKem768)),
        ),
        (info("xwing", xwing::SS_LEN), Imp::Kem(Arc::new(XWing))),
    ]
}
