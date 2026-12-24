// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no ML-KEM and no
// hybrid KEM; X25519 is lib/crypto/curve25519.c).
// Linux kernel credits: see LICENSES.md.

//! Hybrid key encapsulation: X25519 combined with ML-KEM-768, secure
//! while either component holds (spec §9.4: NARF's default for
//! cross-system key establishment and the SecureRing handshake).
//!
//! - [`x25519_mlkem768`]: `X25519MLKEM768` from
//!   draft-ietf-tls-ecdhe-mlkem-05 §4 — the TLS 1.3 hybrid group. The
//!   ML-KEM part comes first in every object; the shared secret is the
//!   64-byte concatenation `ss_M ‖ ss_X`, which TLS feeds to its HKDF
//!   key schedule. Both X25519 results get the all-zero check (§4.3).
//!   <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/05/>
//! - [`xwing`]: X-Wing from draft-connolly-cfrg-xwing-kem-11 — a
//!   self-contained KEM whose 32-byte secret is
//!   `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\./" ‖ "/^\")` and whose
//!   decapsulation key is a 32-byte seed.
//!   <https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/>

use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::mlkem::{self, ML_KEM_768};
use crate::x25519;

/// Why a hybrid operation refused its input.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The ML-KEM component refused (bad key or ciphertext).
    Kem(mlkem::Error),
    /// An X25519 component gave the all-zero result (small-order
    /// point) or the X25519 secret was zero.
    X25519,
    /// An object has the wrong length.
    Length,
    /// No entropy for the randomized entry points.
    Entropy,
}

impl From<mlkem::Error> for Error {
    fn from(e: mlkem::Error) -> Self {
        Error::Kem(e)
    }
}

fn split<const N: usize>(b: &[u8]) -> Result<&[u8; N], Error> {
    <&[u8; N]>::try_from(b).map_err(|_| Error::Length)
}

fn fresh<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut r = Zeroizing::new([0u8; N]);
    crate::try_fill_random_bytes(&mut r[..]).map_err(|_| Error::Entropy)?;
    Ok(r)
}

/// `X25519MLKEM768` (draft-ietf-tls-ecdhe-mlkem-05).
pub mod x25519_mlkem768 {
    use super::*;

    const M_EK: usize = ML_KEM_768.ek_len();
    const M_DK: usize = ML_KEM_768.dk_len();
    const M_CT: usize = ML_KEM_768.ct_len();

    /// Key-generation seed: ML-KEM `d ‖ z` (64) ‖ X25519 secret (32).
    pub const SEED_LEN: usize = 96;
    /// Encapsulation key / client share: ML-KEM `ek` ‖ X25519 public
    /// key (1184 + 32).
    pub const EK_LEN: usize = M_EK + 32;
    /// Decapsulation key: ML-KEM `dk` ‖ X25519 secret (2400 + 32).
    pub const DK_LEN: usize = M_DK + 32;
    /// Encapsulation randomness: ML-KEM `m` (32) ‖ X25519 ephemeral
    /// secret (32).
    pub const RAND_LEN: usize = 64;
    /// Ciphertext / server share: ML-KEM ciphertext ‖ X25519 ephemeral
    /// public key (1088 + 32).
    pub const CT_LEN: usize = M_CT + 32;
    /// Shared secret: `ss_M ‖ ss_X`.
    pub const SS_LEN: usize = 64;

    /// Key pair `(ek, dk)` from a 96-byte seed.
    pub fn keygen_derand(seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let seed = split::<SEED_LEN>(seed)?;
        let d = split::<32>(&seed[..32])?;
        let z = split::<32>(&seed[32..64])?;
        let sk_x = split::<32>(&seed[64..])?;
        let pk_x = x25519::x25519_public(sk_x).ok_or(Error::X25519)?;
        let (mut ek, dk_m) = mlkem::keygen_internal(&ML_KEM_768, d, z);
        ek.extend_from_slice(&pk_x);
        let mut dk = Zeroizing::new(Vec::with_capacity(DK_LEN));
        dk.extend_from_slice(&dk_m);
        dk.extend_from_slice(sk_x);
        Ok((ek, dk))
    }

    /// Encapsulate to `ek` with 64 bytes of randomness: `(ct, ss)`.
    /// The ML-KEM part gets the FIPS 203 §7.2 check; an X25519 public
    /// key giving the all-zero secret is refused.
    pub fn encaps_derand(
        ek: &[u8],
        rand: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; SS_LEN]>), Error> {
        if ek.len() != EK_LEN {
            return Err(Error::Length);
        }
        let rand = split::<RAND_LEN>(rand)?;
        let m = split::<32>(&rand[..32])?;
        let eph = split::<32>(&rand[32..])?;
        let pk_x = split::<32>(&ek[M_EK..])?;
        let (mut ct, ss_m) = mlkem::encaps_internal(&ML_KEM_768, &ek[..M_EK], m)?;
        let ss_x = Zeroizing::new(x25519::x25519(eph, pk_x).ok_or(Error::X25519)?);
        let ct_x = x25519::x25519_public(eph).ok_or(Error::X25519)?;
        ct.extend_from_slice(&ct_x);
        let mut ss = Zeroizing::new([0u8; SS_LEN]);
        ss[..32].copy_from_slice(&ss_m[..]);
        ss[32..].copy_from_slice(&ss_x[..]);
        Ok((ct, ss))
    }

    /// Decapsulate `ct` with `dk`. The ML-KEM part rejects implicitly
    /// (FIPS 203); an all-zero X25519 secret is refused.
    pub fn decaps(dk: &[u8], ct: &[u8]) -> Result<Zeroizing<[u8; SS_LEN]>, Error> {
        if dk.len() != DK_LEN || ct.len() != CT_LEN {
            return Err(Error::Length);
        }
        let sk_x = split::<32>(&dk[M_DK..])?;
        let ct_x = split::<32>(&ct[M_CT..])?;
        let ss_m = mlkem::decaps_internal(&ML_KEM_768, &dk[..M_DK], &ct[..M_CT])?;
        let ss_x = Zeroizing::new(x25519::x25519(sk_x, ct_x).ok_or(Error::X25519)?);
        let mut ss = Zeroizing::new([0u8; SS_LEN]);
        ss[..32].copy_from_slice(&ss_m[..]);
        ss[32..].copy_from_slice(&ss_x[..]);
        Ok(ss)
    }

    /// Key pair from fresh entropy.
    pub fn generate() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        keygen_derand(&fresh::<SEED_LEN>()?[..])
    }

    /// Encapsulate with fresh entropy.
    pub fn encapsulate(ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; SS_LEN]>), Error> {
        encaps_derand(ek, &fresh::<RAND_LEN>()?[..])
    }
}

/// X-Wing (draft-connolly-cfrg-xwing-kem-11).
pub mod xwing {
    use super::*;

    const M_EK: usize = ML_KEM_768.ek_len();
    const M_CT: usize = ML_KEM_768.ct_len();

    /// Decapsulation key: a 32-byte seed.
    pub const SK_LEN: usize = 32;
    /// Encapsulation key: `pk_M ‖ pk_X` (1184 + 32).
    pub const PK_LEN: usize = M_EK + 32;
    /// Encapsulation seed: ML-KEM `m` (32) ‖ X25519 ephemeral secret.
    pub const ESEED_LEN: usize = 64;
    /// Ciphertext: `ct_M ‖ ct_X` (1088 + 32).
    pub const CT_LEN: usize = M_CT + 32;
    /// Shared secret.
    pub const SS_LEN: usize = 32;

    /// `XWingLabel`, the ASCII string `\./` `/^\`.
    const LABEL: [u8; 6] = *b"\\.//^\\";

    /// The expanded decapsulation key (`expandDecapsulationKey`).
    struct Expanded {
        dk_m: Zeroizing<Vec<u8>>,
        sk_x: Zeroizing<[u8; 32]>,
        pk_m: Vec<u8>,
        pk_x: [u8; 32],
    }

    fn expand(sk: &[u8; 32]) -> Expanded {
        let mut e = Zeroizing::new([0u8; 96]);
        crate::sha3::shake256(sk, &mut e[..]);
        let d: &[u8; 32] = e[..32].try_into().unwrap_or(&[0; 32]);
        let z: &[u8; 32] = e[32..64].try_into().unwrap_or(&[0; 32]);
        let (pk_m, dk_m) = mlkem::keygen_internal(&ML_KEM_768, d, z);
        let mut sk_x = Zeroizing::new([0u8; 32]);
        sk_x.copy_from_slice(&e[64..]);
        let pk_x = x25519::x25519_raw(&sk_x, &x25519::BASE_POINT);
        Expanded {
            dk_m,
            sk_x,
            pk_m,
            pk_x,
        }
    }

    /// `Combiner(ss_M, ss_X, ct_X, pk_X)`.
    fn combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut h = crate::sha3::Sha3_256::new();
        h.update(ss_m);
        h.update(ss_x);
        h.update(ct_x);
        h.update(pk_x);
        h.update(&LABEL);
        Zeroizing::new(h.finalize())
    }

    /// `GenerateKeyPairDerand(sk)`: the encapsulation key of `sk`.
    pub fn public_key(sk: &[u8]) -> Result<Vec<u8>, Error> {
        let x = expand(split::<SK_LEN>(sk)?);
        let mut pk = x.pk_m.clone();
        pk.extend_from_slice(&x.pk_x);
        Ok(pk)
    }

    /// `EncapsulateDerand(pk, eseed)`: `(ct, ss)`. The ML-KEM part gets
    /// the FIPS 203 §7.2 check (the draft requires it).
    pub fn encaps_derand(
        pk: &[u8],
        eseed: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; SS_LEN]>), Error> {
        if pk.len() != PK_LEN {
            return Err(Error::Length);
        }
        let eseed = split::<ESEED_LEN>(eseed)?;
        let m = split::<32>(&eseed[..32])?;
        let ek_x = split::<32>(&eseed[32..])?;
        let pk_x = &pk[M_EK..];
        let ct_x = x25519::x25519_raw(ek_x, &x25519::BASE_POINT);
        let ss_x = Zeroizing::new(x25519::x25519_raw(ek_x, split::<32>(pk_x)?));
        let (mut ct, ss_m) = mlkem::encaps_internal(&ML_KEM_768, &pk[..M_EK], m)?;
        let ss = combiner(&ss_m[..], &ss_x[..], &ct_x, pk_x);
        ct.extend_from_slice(&ct_x);
        Ok((ct, ss))
    }

    /// `Decapsulate(ct, sk)`.
    pub fn decaps(sk: &[u8], ct: &[u8]) -> Result<Zeroizing<[u8; SS_LEN]>, Error> {
        if ct.len() != CT_LEN {
            return Err(Error::Length);
        }
        let x = expand(split::<SK_LEN>(sk)?);
        let ct_x = split::<32>(&ct[M_CT..])?;
        let ss_m = mlkem::decaps_internal(&ML_KEM_768, &x.dk_m, &ct[..M_CT])?;
        let ss_x = Zeroizing::new(x25519::x25519_raw(&x.sk_x, ct_x));
        Ok(combiner(&ss_m[..], &ss_x[..], ct_x, &x.pk_x))
    }

    /// `GenerateKeyPair()`: `(sk, pk)` from fresh entropy.
    pub fn generate() -> Result<(Zeroizing<[u8; SK_LEN]>, Vec<u8>), Error> {
        let sk = fresh::<SK_LEN>()?;
        let pk = public_key(&sk[..])?;
        Ok((sk, pk))
    }

    /// `Encapsulate(pk)` with fresh entropy.
    pub fn encapsulate(pk: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; SS_LEN]>), Error> {
        encaps_derand(pk, &fresh::<ESEED_LEN>()?[..])
    }
}

#[cfg(feature = "kernel")]
pub(crate) mod api;

#[cfg(test)]
mod tests;
