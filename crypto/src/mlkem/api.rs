// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no KEM algorithm
// type); registration follows crypto/algapi.c and crypto/testmgr.c.
// Linux kernel credits: see LICENSES.md.

//! ML-KEM in the crypto API: `mlkem512`, `mlkem768`, `mlkem1024`
//! (NARF names; [`crate::api::Kind::Kem`]).
//!
//! Objects are the FIPS 203 encodings: seed `d ‖ z` (64 bytes), the
//! encapsulation and decapsulation keys, randomness `m` (32), the
//! ciphertext and a 32-byte shared secret. An `ek` failing the §7.2
//! check and a `dk` failing the §7.3 hash check are
//! [`CryptoError::BadKey`]; a ciphertext of the wrong length is
//! [`CryptoError::BadLength`].

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::{Error, Params, ML_KEM_1024, ML_KEM_512, ML_KEM_768};
use crate::api::testmgr::KemVector;
use crate::api::{
    ready, AlgInfo, CryptoError, CryptoFuture, Imp, KemImpl, KemSizes, Kind, PRIORITY_GENERIC,
};

/// The generic (portable) ML-KEM implementation of one parameter set.
pub(crate) struct MlKem(pub(crate) Params);

fn map_err(e: Error) -> CryptoError {
    match e {
        Error::EncapsKey | Error::DecapsKey => CryptoError::BadKey,
        Error::Ciphertext | Error::Length => CryptoError::BadLength,
        Error::Entropy => CryptoError::Entropy,
    }
}

impl KemImpl for MlKem {
    fn sizes(&self) -> KemSizes {
        KemSizes {
            seed: super::SEED_LEN,
            ek: self.0.ek_len(),
            dk: self.0.dk_len(),
            m: super::MSG_LEN,
            ct: self.0.ct_len(),
            ss: super::SS_LEN,
        }
    }

    fn keygen(&self, seed: &[u8]) -> CryptoFuture {
        let (Some(d), Some(z)) = (
            seed.get(..32).and_then(|s| <&[u8; 32]>::try_from(s).ok()),
            seed.get(32..).and_then(|s| <&[u8; 32]>::try_from(s).ok()),
        ) else {
            return ready(Err(CryptoError::BadKey));
        };
        let (ek, dk) = super::keygen_internal(&self.0, d, z);
        let mut out = ek;
        out.extend_from_slice(&dk);
        ready(Ok(out))
    }

    fn encaps(&self, ek: &[u8], m: &[u8]) -> CryptoFuture {
        let Ok(m) = <&[u8; 32]>::try_from(m) else {
            return ready(Err(CryptoError::BadLength));
        };
        ready(
            super::encaps_internal(&self.0, ek, m)
                .map(|(mut c, k)| {
                    c.extend_from_slice(&k[..]);
                    c
                })
                .map_err(map_err),
        )
    }

    fn decaps(&self, dk: &[u8], ct: Vec<u8>) -> CryptoFuture {
        ready(
            super::decaps_internal(&self.0, dk, &ct)
                .map(|k| k.to_vec())
                .map_err(map_err),
        )
    }
}

// One vector per set: `d ‖ z` from NIST ACVP-Server
// ML-KEM-keyGen-FIPS203 (tcId 1, 26, 51; `ek` digests match its
// expected keys), `m` from ML-KEM-encapDecap-FIPS203 (the same tcIds);
// ciphertext digest and shared secret computed with OpenSSL 3.5
// (`genpkey -pkeyopt hexseed:`, `pkeyutl -encap -pkeyopt hexikme:`).
static MLKEM512_KAT: &[KemVector] = &[KemVector {
    seed: "65c47c5081a788044013aebd3f969bb255f31333e028c5ea76aeb049ba086a67\
           f79e9f443ea5c7a8e687ab79cf36ac521f40b777bb09730508baf649506e8cec",
    m: "60762b4fb5e7c5f3fa20a7d701fea5300d4f641581bf92d700016696e1c1310b",
    ek: "sha3-256:a40cee75ef2579d6967434938ec07aea908da0071f2bf67055db084ca0243099",
    ct: "sha3-256:79126365f831fe3b451224409b38ac98557ea7d79c7788981f8b5e103cce3921",
    ss: "f93cf5eaf2e27792528f40749eddc004691982e533a8dc2cdcfa38072fc7af04",
}];

static MLKEM768_KAT: &[KemVector] = &[KemVector {
    seed: "662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb\
           c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05",
    m: "e6fdbf2bfa64beeac0fc8b546bdf79004a222e0aa372258f1f403246603258de",
    ek: "sha3-256:fc9cb40f71a8c3d42287012fa224bba234ce4ca619b72a9a5641e610ebb871e5",
    ct: "sha3-256:bd89a911fdc1009abcd569c246d0233928d3bd594853721c0facc9423e183bfa",
    ss: "b24631e2cfb0c2439a618864d3ad4076a7612858e562292d59b27d7eb99da3b0",
}];

static MLKEM1024_KAT: &[KemVector] = &[KemVector {
    seed: "7c8871d318c2c067887104c7e51c86d10f91ce1ebbfdc1c05584468e878d1114\
           ef0634e59c78932b723a17fd4053a08b61ceaa9abef3b2b16e0d4babee33a2a0",
    m: "0772afc48a26f9f9509eb2a0116e272c9c1d32225e10666c259d0fe3e3b189d4",
    ek: "sha3-256:7317f1a84d2704463868105b28de355928f470034babb4002af8db751a5b20a0",
    ct: "sha3-256:6b82613e96f935adbc37e29e1da5b0a809e779f0b4c967678726e1cc0b22f5b0",
    ss: "42bb9ba07a7732a64a4ab8dc791d5f3f43a7bb4f3edde32459df834b980e9cca",
}];

/// ML-KEM known-answer vectors by algorithm name.
pub(crate) fn kem_kat(name: &str) -> Option<&'static [KemVector]> {
    Some(match name {
        "mlkem512" => MLKEM512_KAT,
        "mlkem768" => MLKEM768_KAT,
        "mlkem1024" => MLKEM1024_KAT,
        _ => return None,
    })
}

/// The generic ML-KEM registrations.
pub(crate) fn algorithms() -> Vec<(AlgInfo, Imp)> {
    [
        ("mlkem512", ML_KEM_512),
        ("mlkem768", ML_KEM_768),
        ("mlkem1024", ML_KEM_1024),
    ]
    .into_iter()
    .map(|(name, p)| {
        (
            AlgInfo {
                name: String::from(name),
                driver: alloc::format!("{name}-generic"),
                priority: PRIORITY_GENERIC,
                kind: Kind::Kem,
                block_size: 0,
                out_size: super::SS_LEN,
                iv_size: 0,
                key_sizes: Vec::new(),
                offload: false,
            },
            Imp::Kem(Arc::new(MlKem(p))),
        )
    })
    .collect()
}
