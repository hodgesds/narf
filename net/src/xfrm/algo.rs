// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2002 James Morris <jmorris@intercode.com.au>
// Linux sources for portions of this file:
// - net/xfrm/xfrm_algo.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_algo.c
//   Original authors: James Morris
// Modified for NARF. Attribution updated 2026-12-15.
// License texts are in the repository LICENSES directory.

//! The xfrm algorithm tables (`xfrm_algo.c`: names, compat aliases,
//! default ICV truncation, PF_KEY ids) and the per-SA crypto handles ESP
//! and AH run on. Every transform comes from the crypto API by name
//! (`narf_crypto::api::alloc_*`), so an AES-NI / ARMv8 CE / CCP / virtio
//! implementation registered for that name is the one used.
//!
//! The NARF AEAD request carries the explicit IV and the associated data
//! separately (the ESP header, plus the high sequence half under ESN;
//! RFC 4106 §5, RFC 4309 §5, RFC 4543 §3, RFC 7634 §2.1). CBC and CTR
//! suites are composed here from the cipher and the MAC, with the ICV
//! over `SPI ‖ seq ‖ IV ‖ ciphertext [‖ seq_hi]` (RFC 4303 §2.8 and
//! §3.3.2.1, Linux `authenc` / `authencesn`).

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

/// The block cipher half of a split ESP suite.
enum Cipher {
    /// `ecb(cipher_null)`.
    Null,
    /// `cbc(<cipher>)`: explicit random IV of one block.
    Cbc(SkcipherTfm, usize),
    /// `rfc3686(ctr(aes))`: 8-byte IV, counter block
    /// `nonce ‖ IV ‖ 0x00000001` (RFC 3686 §4).
    Ctr(SkcipherTfm, [u8; 4]),
}

/// How the AEAD's nonce is formed.
enum AeadNonce {
    /// The registered template takes the 8-byte explicit IV
    /// (`rfc4106`, `rfc4309`, `rfc4543`, `rfc7539esp`).
    Explicit,
    /// Composed over a 12-byte-nonce AEAD: `salt ‖ IV`.
    Salted([u8; 4]),
}

enum EspKind {
    Aead(AeadTfm, AeadNonce),
    Split {
        cipher: Cipher,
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
    /// `seqiv`'s per-transform salt: IV = sequence number XOR salt, so a
    /// counter-mode IV never repeats under one key.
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

fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    crate::ip_output::get_random_bytes(&mut b);
    u64::from_ne_bytes(b)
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

impl EspCrypto {
    /// `esp_init_aead`: an `XFRMA_ALG_AEAD` SA.
    pub fn new_aead(spec: &AlgSpec) -> Result<Self, AlgError> {
        let desc =
            by_name(AlgKind::Aead, &spec.name, Some(spec.icv_bits)).ok_or(AlgError::Unknown)?;
        let icv = (spec.icv_bits / 8) as usize;
        let key = &spec.key[..];
        let (tfm, nonce) = match desc.name {
            "rfc7539esp(chacha20,poly1305)" => {
                if key.len() != 36 {
                    return Err(AlgError::Invalid);
                }
                match api::alloc_aead(desc.name) {
                    Ok(mut t) if t.info().iv_size == 8 => {
                        t.setkey(key)?;
                        (t, AeadNonce::Explicit)
                    }
                    _ => {
                        let mut t = api::alloc_aead("rfc7539(chacha20,poly1305)")?;
                        t.setkey(&key[..32])?;
                        let mut salt = [0u8; 4];
                        salt.copy_from_slice(&key[32..]);
                        (t, AeadNonce::Salted(salt))
                    }
                }
            }
            name => {
                let mut t = api::alloc_aead(name)?;
                t.setkey(key)?;
                (t, AeadNonce::Explicit)
            }
        };
        let mut tfm = tfm;
        tfm.set_tag_len(icv)?;
        Ok(Self {
            kind: EspKind::Aead(tfm, nonce),
            iv_len: 8,
            block: 4,
            icv_len: icv,
            iv_salt: random_u64(),
        })
    }

    /// `esp_init_authenc`: `XFRMA_ALG_CRYPT` with an optional
    /// `XFRMA_ALG_AUTH[_TRUNC]`.
    pub fn new_split(crypt: &AlgSpec, auth: Option<&AlgSpec>) -> Result<Self, AlgError> {
        let desc = by_name(AlgKind::Crypt, &crypt.name, None).ok_or(AlgError::Unknown)?;
        let key = &crypt.key[..];
        let (cipher, iv_len, blk) = match desc.name {
            "ecb(cipher_null)" => (Cipher::Null, 0, 1),
            "rfc3686(ctr(aes))" => {
                if key.len() < 4 {
                    return Err(AlgError::Invalid);
                }
                let mut t = api::alloc_skcipher("ctr(aes)")?;
                t.setkey(&key[..key.len() - 4])?;
                let mut nonce = [0u8; 4];
                nonce.copy_from_slice(&key[key.len() - 4..]);
                (Cipher::Ctr(t, nonce), 8, 1)
            }
            name => {
                let mut t = api::alloc_skcipher(name)?;
                t.setkey(key)?;
                let bs = t.info().block_size.max(1);
                let iv = t.info().iv_size;
                (Cipher::Cbc(t, bs), iv, bs)
            }
        };
        let auth = match auth {
            None => None,
            Some(a) if a.name == "digest_null" => None,
            Some(a) => {
                let ad = by_name(AlgKind::Auth, &a.name, None).ok_or(AlgError::Unknown)?;
                let tfm = hash_tfm(ad.name, &a.key)?;
                let icv = (a.icv_bits / 8) as usize;
                if icv > tfm.digest_size() {
                    return Err(AlgError::Invalid);
                }
                Some((tfm, icv))
            }
        };
        let icv_len = auth.as_ref().map_or(0, |(_, n)| *n);
        Ok(Self {
            kind: EspKind::Split { cipher, auth },
            iv_len,
            block: blk.div_ceil(4) * 4,
            icv_len,
            iv_salt: random_u64(),
        })
    }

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
        // ICV only (authencesn).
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
        let ctr_iv = (seq64 ^ self.iv_salt).to_be_bytes();
        match &self.kind {
            EspKind::Aead(tfm, nonce) => {
                let aad = Self::aad(spi, seq_lo, seq_hi);
                let sealed = match nonce {
                    AeadNonce::Explicit => tfm.seal_sync(&ctr_iv, &aad, plain)?,
                    AeadNonce::Salted(salt) => {
                        let mut n = [0u8; 12];
                        n[..4].copy_from_slice(salt);
                        n[4..].copy_from_slice(&ctr_iv);
                        tfm.seal_sync(&n, &aad, plain)?
                    }
                };
                let mut out = Vec::with_capacity(8 + sealed.len());
                out.extend_from_slice(&ctr_iv);
                out.extend_from_slice(&sealed);
                Ok(out)
            }
            EspKind::Split { cipher, auth } => {
                let mut out = Vec::with_capacity(self.iv_len + plain.len() + self.icv_len);
                match cipher {
                    Cipher::Null => out.extend_from_slice(plain),
                    Cipher::Cbc(tfm, _) => {
                        let mut iv = alloc::vec![0u8; self.iv_len];
                        crate::ip_output::get_random_bytes(&mut iv);
                        let ct = tfm.encrypt_sync(&iv, plain)?;
                        out.extend_from_slice(&iv);
                        out.extend_from_slice(&ct);
                    }
                    Cipher::Ctr(tfm, nonce) => {
                        let mut block = [0u8; 16];
                        block[..4].copy_from_slice(nonce);
                        block[4..12].copy_from_slice(&ctr_iv);
                        block[15] = 1;
                        let ct = tfm.encrypt_sync(&block, plain)?;
                        out.extend_from_slice(&ctr_iv);
                        out.extend_from_slice(&ct);
                    }
                }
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
            EspKind::Aead(tfm, nonce) => {
                let aad = Self::aad(spi, seq_lo, seq_hi);
                let sealed = &body[self.iv_len..];
                match nonce {
                    AeadNonce::Explicit => tfm.open_sync(iv, &aad, sealed),
                    AeadNonce::Salted(salt) => {
                        let mut n = [0u8; 12];
                        n[..4].copy_from_slice(salt);
                        n[4..].copy_from_slice(iv);
                        tfm.open_sync(&n, &aad, sealed)
                    }
                }
            }
            EspKind::Split { cipher, auth } => {
                let (iv_ct, icv) = body.split_at(body.len() - self.icv_len);
                if let Some((tfm, n)) = auth {
                    let want = Self::mac(tfm, *n, spi, seq_lo, seq_hi, iv_ct)?;
                    if !ct_eq(&want, icv) {
                        return Err(CryptoError::Auth);
                    }
                }
                let ct = &iv_ct[self.iv_len..];
                match cipher {
                    Cipher::Null => Ok(ct.to_vec()),
                    Cipher::Cbc(tfm, bs) => {
                        if ct.len() % bs != 0 {
                            return Err(CryptoError::BadLength);
                        }
                        tfm.decrypt_sync(iv, ct)
                    }
                    Cipher::Ctr(tfm, nonce) => {
                        let mut block = [0u8; 16];
                        block[..4].copy_from_slice(nonce);
                        block[4..12].copy_from_slice(iv);
                        block[15] = 1;
                        tfm.decrypt_sync(&block, ct)
                    }
                }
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
        )
        .unwrap();
        assert_eq!((cbc.iv_len, cbc.block, cbc.icv_len), (16, 16, 16));
        let p = alloc::vec![0x24u8; 32];
        let c = cbc.seal(0x200, 9, Some(1), &p).unwrap();
        assert_eq!(cbc.open(0x200, 9, Some(1), &c).unwrap(), p);
        assert_eq!(cbc.open(0x200, 9, Some(2), &c), Err(CryptoError::Auth));

        let ctr = EspCrypto::new_split(&spec("rfc3686(ctr(aes))", &[3u8; 20], 0), None).unwrap();
        let p = alloc::vec![0x11u8; 13];
        let c = ctr.seal(1, 1, None, &p).unwrap();
        assert_eq!(ctr.open(1, 1, None, &c).unwrap(), p);
    }
}
