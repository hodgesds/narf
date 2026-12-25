// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2002 James Morris <jmorris@intercode.com.au>
// Linux sources for portions of this file:
// - net/xfrm/xfrm_algo.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_algo.c
//   Original authors: James Morris
// Modified for NARF. Attribution updated 2026-12-16.
// License texts are in the repository LICENSES directory.

//! The xfrm algorithm tables (`xfrm_algo.c`: names, compat aliases,
//! default ICV truncation, PF_KEY ids) and the per-SA crypto handles ESP
//! and AH run on. Every transform comes from the crypto API by name
//! (`narf_crypto::api::alloc_*`), so an AES-NI / ARMv8 CE / CCP / virtio
//! implementation registered for that name is the one used.
//!
//! ESP runs on the names Linux's `esp_init_aead` / `esp_init_authenc`
//! build: `seqiv(<aead>)` and `<geniv>(authenc[esn](<auth>,<enc>))`,
//! allocated without offload engines (`alloc_aead_sync`) because the
//! packet path cannot park a request. The NARF request's associated data
//! is the ESP header alone (with the high sequence half under ESN; RFC
//! 4106 §5, RFC 4309 §5, RFC 4543 §3, RFC 7634 §2.1); the IV generators
//! put the IV where each mode authenticates it.
//!
//! A suite with a null half (`ecb(cipher_null)` encryption or
//! `digest_null` authentication, RFC 2410 / RFC 4303 §3.2) is composed
//! here as `authenc` would compose it, from the crypto API's
//! `ecb(cipher_null)` (the `ecb` template over the `cipher_null` cipher)
//! and `digest_null` (Linux `crypto/crypto_null.c`): Linux names such a
//! suite `authenc(digest_null,cbc(aes))` and the like, which have no
//! known-answer vectors, so the API's self-test gate would refuse them.

use alloc::string::String;
use alloc::vec::Vec;

use narf_crypto::api::{self, AeadTfm, CryptoError, HashTfm, SkcipherTfm};
use zeroize::Zeroizing;

/// What kind of algorithm an attribute names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AlgKind {
    Aead,
    Auth,
    Crypt,
    Comp,
}

/// One row of Linux's `aead_list` / `aalg_list` / `ealg_list`.
#[derive(Copy, Clone, Debug)]
pub struct AlgDesc {
    pub name: &'static str,
    pub compat: Option<&'static str>,
    pub kind: AlgKind,
    /// Auth: default ICV bits (`icv_truncbits`); AEAD: one of the ICV
    /// lengths the row admits.
    pub icv_trunc: u32,
    /// Auth: full digest bits.
    pub icv_full: u32,
    /// Crypt: block bits; AEAD: block bits for padding.
    pub block_bits: u32,
    /// PF_KEY algorithm id (`sadb_alg_id`), 0 when none.
    pub sadb_id: u8,
}

const fn d(
    name: &'static str,
    compat: Option<&'static str>,
    kind: AlgKind,
    icv_trunc: u32,
    icv_full: u32,
    block_bits: u32,
    sadb_id: u8,
) -> AlgDesc {
    AlgDesc {
        name,
        compat,
        kind,
        icv_trunc,
        icv_full,
        block_bits,
        sadb_id,
    }
}

use AlgKind::{Aead, Auth, Comp, Crypt};

/// The tables of `net/xfrm/xfrm_algo.c`.
pub static ALGS: &[AlgDesc] = &[
    d("rfc4106(gcm(aes))", None, Aead, 64, 0, 8, 18),
    d("rfc4106(gcm(aes))", None, Aead, 96, 0, 8, 19),
    d("rfc4106(gcm(aes))", None, Aead, 128, 0, 8, 20),
    d("rfc4309(ccm(aes))", None, Aead, 64, 0, 8, 14),
    d("rfc4309(ccm(aes))", None, Aead, 96, 0, 8, 15),
    d("rfc4309(ccm(aes))", None, Aead, 128, 0, 8, 16),
    d("rfc4543(gcm(aes))", None, Aead, 128, 0, 8, 23),
    d("rfc7539esp(chacha20,poly1305)", None, Aead, 128, 0, 8, 0),
    d("digest_null", None, Auth, 0, 0, 0, 251),
    d("hmac(md5)", Some("md5"), Auth, 96, 128, 0, 2),
    d("hmac(sha1)", Some("sha1"), Auth, 96, 160, 0, 3),
    d("hmac(sha256)", Some("sha256"), Auth, 96, 256, 0, 5),
    d("hmac(sha384)", Some("sha384"), Auth, 192, 384, 0, 6),
    d("hmac(sha512)", Some("sha512"), Auth, 256, 512, 0, 7),
    d("hmac(rmd160)", Some("rmd160"), Auth, 96, 160, 0, 8),
    d("xcbc(aes)", None, Auth, 96, 128, 0, 9),
    d("cmac(aes)", None, Auth, 96, 128, 0, 0),
    d("hmac(sm3)", Some("sm3"), Auth, 256, 256, 0, 10),
    d("ecb(cipher_null)", Some("cipher_null"), Crypt, 0, 0, 8, 11),
    d("cbc(des)", Some("des"), Crypt, 0, 0, 64, 2),
    d("cbc(des3_ede)", Some("des3_ede"), Crypt, 0, 0, 64, 3),
    d("cbc(cast5)", Some("cast5"), Crypt, 0, 0, 64, 6),
    d("cbc(blowfish)", Some("blowfish"), Crypt, 0, 0, 64, 7),
    d("cbc(aes)", Some("aes"), Crypt, 0, 0, 128, 12),
    d("cbc(serpent)", Some("serpent"), Crypt, 0, 0, 128, 252),
    d("cbc(camellia)", Some("camellia"), Crypt, 0, 0, 128, 22),
    d("cbc(twofish)", Some("twofish"), Crypt, 0, 0, 128, 253),
    d("rfc3686(ctr(aes))", None, Crypt, 0, 0, 128, 13),
    d("cbc(sm4)", Some("sm4"), Crypt, 0, 0, 128, 24),
    d("deflate", None, Comp, 0, 0, 0, 2),
    d("lzs", None, Comp, 0, 0, 0, 3),
    d("lzjh", None, Comp, 0, 0, 0, 4),
];

/// `xfrm_*_get_byname`: the row for `name` (or its compat alias). For
/// AEAD the ICV length selects among the rows of one name
/// (`xfrm_aead_get_byname`).
pub fn by_name(kind: AlgKind, name: &str, aead_icv_bits: Option<u32>) -> Option<&'static AlgDesc> {
    ALGS.iter().find(|a| {
        a.kind == kind
            && (a.name == name || a.compat == Some(name))
            && aead_icv_bits.is_none_or(|bits| a.icv_trunc == bits)
    })
}

/// `xfrm_aalg_get_byid` / `xfrm_ealg_get_byid` (PF_KEY ids).
pub fn by_sadb_id(kind: AlgKind, id: u8) -> Option<&'static AlgDesc> {
    ALGS.iter()
        .find(|a| a.kind == kind && a.sadb_id == id && id != 0)
}

/// A configured algorithm as netlink carries it (`struct xfrm_algo*`),
/// kept for dumps; the key is wiped when the SA goes.
#[derive(Clone, Debug)]
pub struct AlgSpec {
    /// The canonical name (`attach_one_algo` copies `algo->name` back).
    pub name: String,
    pub key: Zeroizing<Vec<u8>>,
    pub key_bits: u32,
    /// Auth: `alg_trunc_len`; AEAD: `alg_icv_len` (bits).
    pub icv_bits: u32,
}

/// Why an SA's algorithms were refused (`-ENOSYS` / `-EINVAL`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AlgError {
    /// No such algorithm (Linux `xfrm_*_get_byname` → `-ENOSYS`).
    Unknown,
    /// Bad key length, truncation or combination (`-EINVAL`).
    Invalid,
}

impl From<CryptoError> for AlgError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::NotFound => AlgError::Unknown,
            _ => AlgError::Invalid,
        }
    }
}

fn hash_tfm(name: &str, key: &[u8]) -> Result<HashTfm, AlgError> {
    let mut tfm = api::alloc_hash(name)?;
    tfm.setkey(key)?;
    Ok(tfm)
}

enum EspKind {
    /// The crypto API's transform under its IV generator, named as
    /// `esp_init_aead` / `esp_init_authenc` name it: `seqiv(<aead>)`,
    /// `echainiv(authenc[esn](<auth>,cbc(...)))` or
    /// `seqiv(authenc[esn](<auth>,rfc3686(ctr(aes))))`. Encryption takes
    /// the 64-bit sequence number as the request IV and returns
    /// `IV ‖ ciphertext ‖ ICV`.
    Geniv(AeadTfm),
    /// A suite with `ecb(cipher_null)` or `digest_null`, or with no
    /// authentication at all: the crypto API's skcipher (`ecb(cipher_null)`;
    /// `cbc(...)` with a random IV; `rfc3686(ctr(aes))` with the IV
    /// sequence number XOR salt, as `seqiv` makes it) and keyed hash
    /// (`digest_null`'s ICV is empty), the ICV over `SPI ‖ seq ‖ IV ‖
    /// ciphertext [‖ seq_hi]` as `authenc` / `authencesn` place it (RFC
    /// 4303 §2.8, §3.3.2.1).
    Null {
        cipher: SkcipherTfm,
        /// The cipher's block size.
        bs: usize,
        auth: Option<(HashTfm, usize)>,
    },
}

/// An SA's ESP transform (`esp_init_aead` / `esp_init_authenc`).
pub struct EspCrypto {
    kind: EspKind,
    /// Explicit IV bytes in each packet.
    pub iv_len: usize,
    /// Padding alignment of the encrypted part (`ALIGN(blocksize, 4)`).
    pub block: usize,
    /// ICV bytes.
    pub icv_len: usize,
    /// Counter-mode IV salt of the encryption-only path.
    iv_salt: u64,
}

impl core::fmt::Debug for EspCrypto {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EspCrypto")
            .field("iv_len", &self.iv_len)
            .field("block", &self.block)
            .field("icv_len", &self.icv_len)
            .finish_non_exhaustive()
    }
}

/// The salt of the IVs that no generator makes; an error until the random pool
/// is seeded, as `aead_init_geniv` has it (`crypto_get_default_rng`).
fn iv_salt() -> Result<u64, CryptoError> {
    let mut b = [0u8; 8];
    if !crate::ip_output::get_random_bytes_seeded(&mut b) {
        return Err(CryptoError::Entropy);
    }
    Ok(u64::from_ne_bytes(b))
}

/// Constant-time equality of two ICVs.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc |= x ^ y;
    }
    core::hint::black_box(acc) == 0
}

/// `ALIGN(crypto_aead_blocksize(aead), 4)`.
fn esp_block(block_size: usize) -> usize {
    block_size.max(1).div_ceil(4) * 4
}

/// The IV generator Linux's `ealg_list` / `aead_list` give an
/// algorithm (`geniv`): `echainiv` for CBC, `seqiv` for counter modes
/// and AEADs, none for `ecb(cipher_null)` (its IV is empty).
fn geniv_of(enc: &str) -> Option<&'static str> {
    if enc.starts_with("cbc(") {
        Some("echainiv")
    } else if enc == "ecb(cipher_null)" {
        None
    } else {
        Some("seqiv")
    }
}

impl EspCrypto {
    fn geniv(tfm: AeadTfm, icv: usize) -> Self {
        let iv_len = tfm.info().iv_size;
        let block = esp_block(tfm.info().block_size);
        Self {
            kind: EspKind::Geniv(tfm),
            iv_len,
            block,
            icv_len: icv,
            iv_salt: 0,
        }
    }

    /// `esp_init_aead`: an `XFRMA_ALG_AEAD` SA on `seqiv(<aead>)`.
    pub fn new_aead(spec: &AlgSpec) -> Result<Self, AlgError> {
        let desc =
            by_name(AlgKind::Aead, &spec.name, Some(spec.icv_bits)).ok_or(AlgError::Unknown)?;
        let icv = (spec.icv_bits / 8) as usize;
        let mut tfm = api::alloc_aead_sync(&alloc::format!("seqiv({})", desc.name))?;
        tfm.setkey(&spec.key)?;
        tfm.set_tag_len(icv)?;
        Ok(Self::geniv(tfm, icv))
    }

    /// `esp_init_authenc`: `XFRMA_ALG_CRYPT` with an optional
    /// `XFRMA_ALG_AUTH[_TRUNC]`, on `<geniv>(authenc(<auth>,<enc>))`
    /// (`authencesn` for an ESN SA) with the `crypto_authenc_extractkeys`
    /// key blob.
    pub fn new_split(crypt: &AlgSpec, auth: Option<&AlgSpec>, esn: bool) -> Result<Self, AlgError> {
        let desc = by_name(AlgKind::Crypt, &crypt.name, None).ok_or(AlgError::Unknown)?;
        let auth_desc = auth
            .map(|a| by_name(AlgKind::Auth, &a.name, None).ok_or(AlgError::Unknown))
            .transpose()?;
        let geniv = geniv_of(desc.name);
        let null_auth = auth_desc.is_some_and(|ad| ad.name == "digest_null");
        if let (Some(a), Some(ad), Some(geniv), false) = (auth, auth_desc, geniv, null_auth) {
            let outer = if esn { "authencesn" } else { "authenc" };
            let name = alloc::format!("{geniv}({outer}({},{}))", ad.name, desc.name);
            let icv = (a.icv_bits / 8) as usize;
            let mut tfm = api::alloc_aead_sync(&name)?;
            tfm.setkey(&api::templates_net::authenc_key_blob(&a.key, &crypt.key))?;
            tfm.set_tag_len(icv).map_err(|_| AlgError::Invalid)?;
            return Ok(Self::geniv(tfm, icv));
        }
        // `digest_null`, `ecb(cipher_null)` or no authentication.
        let mut cipher = api::alloc_skcipher(desc.name)?;
        cipher.setkey(&crypt.key)?;
        let iv_len = cipher.info().iv_size;
        let bs = cipher.info().block_size.max(1);
        let auth = match (auth, auth_desc) {
            (Some(a), Some(ad)) => {
                let tfm = hash_tfm(ad.name, &a.key)?;
                let icv = (a.icv_bits / 8) as usize;
                if icv > tfm.digest_size() {
                    return Err(AlgError::Invalid);
                }
                Some((tfm, icv))
            }
            _ => None,
        };
        let icv_len = auth.as_ref().map_or(0, |(_, n)| *n);
        Ok(Self {
            kind: EspKind::Null { cipher, bs, auth },
            iv_len,
            block: esp_block(bs),
            icv_len,
            // `ecb(cipher_null)` has no IV, and one of a block cipher is random.
            iv_salt: if iv_len == 0 || bs > 1 { 0 } else { iv_salt()? },
        })
    }

    /// The associated data: the ESP header, with the high sequence half
    /// between SPI and sequence number under ESN (RFC 4106 §5,
    /// `esp_output_set_extra`).
    fn aad(spi: u32, seq_lo: u32, seq_hi: Option<u32>) -> Vec<u8> {
        let mut aad = Vec::with_capacity(12);
        aad.extend_from_slice(&spi.to_be_bytes());
        if let Some(hi) = seq_hi {
            aad.extend_from_slice(&hi.to_be_bytes());
        }
        aad.extend_from_slice(&seq_lo.to_be_bytes());
        aad
    }

    fn mac(
        tfm: &HashTfm,
        icv_len: usize,
        spi: u32,
        seq_lo: u32,
        seq_hi: Option<u32>,
        iv_ct: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        // RFC 4303 §2.2.1 / §3.3.2.1: the high half is appended for the
        // ICV only.
        let mut m = Vec::with_capacity(12 + iv_ct.len());
        m.extend_from_slice(&spi.to_be_bytes());
        m.extend_from_slice(&seq_lo.to_be_bytes());
        m.extend_from_slice(iv_ct);
        if let Some(hi) = seq_hi {
            m.extend_from_slice(&hi.to_be_bytes());
        }
        let mut d = tfm.digest_sync(&m)?;
        d.truncate(icv_len);
        Ok(d)
    }

    /// Encrypt one ESP payload: `plain` is the inner packet or transport
    /// payload with TFC padding, ESP padding, pad length and next header
    /// already appended. Returns `IV ‖ ciphertext ‖ ICV`. `seq_hi` is
    /// `Some` for an ESN SA.
    pub fn seal(
        &self,
        spi: u32,
        seq_lo: u32,
        seq_hi: Option<u32>,
        plain: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let seq64 = (u64::from(seq_hi.unwrap_or(0)) << 32) | u64::from(seq_lo);
        match &self.kind {
            EspKind::Geniv(tfm) => {
                // `esp_output_tail`: the IV slot carries the sequence
                // number, right-aligned; the generator turns it into the IV.
                let mut iv = alloc::vec![0u8; self.iv_len];
                let n = self.iv_len.min(8);
                iv[self.iv_len - n..].copy_from_slice(&seq64.to_be_bytes()[8 - n..]);
                tfm.seal_sync(&iv, &Self::aad(spi, seq_lo, seq_hi), plain)
            }
            EspKind::Null { cipher, bs, auth } => {
                let mut out = Vec::with_capacity(self.iv_len + plain.len() + self.icv_len);
                let mut iv = alloc::vec![0u8; self.iv_len];
                if *bs > 1 {
                    if !crate::ip_output::get_random_bytes_seeded(&mut iv) {
                        return Err(CryptoError::Entropy);
                    }
                } else {
                    let v = (seq64 ^ self.iv_salt).to_be_bytes();
                    let n = self.iv_len.min(8);
                    iv[self.iv_len - n..].copy_from_slice(&v[8 - n..]);
                }
                let ct = cipher.encrypt_sync(&iv, plain)?;
                out.extend_from_slice(&iv);
                out.extend_from_slice(&ct);
                if let Some((tfm, n)) = auth {
                    let icv = Self::mac(tfm, *n, spi, seq_lo, seq_hi, &out)?;
                    out.extend_from_slice(&icv);
                }
                Ok(out)
            }
        }
    }

    /// Verify and decrypt `IV ‖ ciphertext ‖ ICV`; the plaintext still
    /// ends in padding, pad length and next header.
    pub fn open(
        &self,
        spi: u32,
        seq_lo: u32,
        seq_hi: Option<u32>,
        body: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if body.len() < self.iv_len + self.icv_len {
            return Err(CryptoError::BadLength);
        }
        let iv = &body[..self.iv_len];
        match &self.kind {
            // The generator reads the IV from the packet; the request IV
            // only has to be the right size.
            EspKind::Geniv(tfm) => tfm.open_sync(iv, &Self::aad(spi, seq_lo, seq_hi), body),
            EspKind::Null { cipher, bs, auth } => {
                let (iv_ct, icv) = body.split_at(body.len() - self.icv_len);
                if let Some((tfm, n)) = auth {
                    let want = Self::mac(tfm, *n, spi, seq_lo, seq_hi, iv_ct)?;
                    if !ct_eq(&want, icv) {
                        return Err(CryptoError::Auth);
                    }
                }
                let ct = &iv_ct[self.iv_len..];
                if ct.len() % bs != 0 {
                    return Err(CryptoError::BadLength);
                }
                cipher.decrypt_sync(iv, ct)
            }
        }
    }
}

/// An SA's AH transform (`ah_init_state`).
pub struct AhCrypto {
    tfm: HashTfm,
    /// ICV bytes (`alg_trunc_len / 8`).
    pub icv_len: usize,
}

impl core::fmt::Debug for AhCrypto {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AhCrypto")
            .field("icv_len", &self.icv_len)
            .finish_non_exhaustive()
    }
}

impl AhCrypto {
    pub fn new(auth: &AlgSpec) -> Result<Self, AlgError> {
        let desc = by_name(AlgKind::Auth, &auth.name, None).ok_or(AlgError::Unknown)?;
        if desc.name == "digest_null" {
            return Err(AlgError::Invalid);
        }
        let tfm = hash_tfm(desc.name, &auth.key)?;
        let icv_len = (auth.icv_bits / 8) as usize;
        if icv_len == 0 || icv_len > tfm.digest_size() {
            return Err(AlgError::Invalid);
        }
        Ok(Self { tfm, icv_len })
    }

    /// The untruncated digest length (`icv_full_len`).
    pub fn full_len(&self) -> usize {
        self.tfm.digest_size()
    }

    /// The ICV over `data` (mutable fields already zeroed, the ESN high
    /// half already appended), truncated.
    pub fn icv(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut d = self.tfm.digest_sync(data)?;
        d.truncate(self.icv_len);
        Ok(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str, key: &[u8], icv_bits: u32) -> AlgSpec {
        AlgSpec {
            name: String::from(name),
            key: Zeroizing::new(key.to_vec()),
            key_bits: (key.len() * 8) as u32,
            icv_bits,
        }
    }

    #[test]
    fn table_lookup() {
        assert_eq!(
            by_name(AlgKind::Auth, "sha256", None).unwrap().name,
            "hmac(sha256)"
        );
        assert_eq!(
            by_name(AlgKind::Auth, "hmac(sha256)", None)
                .unwrap()
                .icv_trunc,
            96
        );
        assert!(by_name(AlgKind::Aead, "rfc4106(gcm(aes))", Some(80)).is_none());
        assert_eq!(
            by_name(AlgKind::Aead, "rfc4106(gcm(aes))", Some(96))
                .unwrap()
                .sadb_id,
            19
        );
        assert_eq!(
            by_name(AlgKind::Crypt, "aes", None).unwrap().name,
            "cbc(aes)"
        );
    }

    #[test]
    fn esp_round_trips() {
        let gcm = EspCrypto::new_aead(&spec("rfc4106(gcm(aes))", &[7u8; 20], 128)).unwrap();
        let p = alloc::vec![0x42u8; 36];
        let c = gcm.seal(0x100, 1, None, &p).unwrap();
        assert_eq!(c.len(), 8 + 36 + 16);
        assert_eq!(gcm.open(0x100, 1, None, &c).unwrap(), p);
        assert!(gcm.open(0x100, 2, None, &c).is_err());
        let esn = gcm.seal(0x100, 1, Some(5), &p).unwrap();
        assert!(gcm.open(0x100, 1, Some(4), &esn).is_err());
        assert_eq!(gcm.open(0x100, 1, Some(5), &esn).unwrap(), p);

        let cbc = EspCrypto::new_split(
            &spec("cbc(aes)", &[1u8; 16], 0),
            Some(&spec("hmac(sha256)", &[2u8; 32], 128)),
            true,
        )
        .unwrap();
        assert_eq!((cbc.iv_len, cbc.block, cbc.icv_len), (16, 16, 16));
        let p = alloc::vec![0x24u8; 32];
        let c = cbc.seal(0x200, 9, Some(1), &p).unwrap();
        assert_eq!(cbc.open(0x200, 9, Some(1), &c).unwrap(), p);
        assert_eq!(cbc.open(0x200, 9, Some(2), &c), Err(CryptoError::Auth));

        let ctr =
            EspCrypto::new_split(&spec("rfc3686(ctr(aes))", &[3u8; 20], 0), None, false).unwrap();
        let p = alloc::vec![0x11u8; 13];
        let c = ctr.seal(1, 1, None, &p).unwrap();
        assert_eq!(ctr.open(1, 1, None, &c).unwrap(), p);

        let null = EspCrypto::new_split(
            &spec("ecb(cipher_null)", &[], 0),
            Some(&spec("digest_null", &[], 0)),
            false,
        )
        .unwrap();
        assert_eq!((null.iv_len, null.icv_len), (0, 0));
        let c = null.seal(2, 1, None, &p).unwrap();
        assert_eq!(c, p);
        assert_eq!(null.open(2, 1, None, &c).unwrap(), p);
    }
}
