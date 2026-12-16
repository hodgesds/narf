// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4-rc5): crypto/sha256_generic.c,
// crypto/sha512_generic.c, crypto/ecb.c, crypto/cbc.c, crypto/ctr.c,
// crypto/xts.c, crypto/gcm.c, crypto/chacha20poly1305.c, crypto/cmac.c,
// crypto/hmac.c, crypto/des_generic.c.
//   https://github.com/torvalds/linux/tree/v7.4-rc5/crypto
// Linux kernel credits: see LICENSES.md.

//! The portable software set, registered at
//! [`super::PRIORITY_GENERIC`] (Linux's `*-generic` drivers). Each
//! wraps a primitive NARF already carries: the in-tree MD5, SHA-1,
//! CMAC, GCM and ChaCha20-Poly1305, and the RustCrypto `sha2`,
//! `aes` and `xts-mode` crates the crate already depends on.
//! Block-cipher modes are written here over the `aes` block
//! function (ECB, CBC, and CTR with Linux's full 128-bit
//! big-endian counter) and over the in-tree TDEA ([`crate::des`]:
//! `ecb(des3_ede)`, `cbc(des3_ede)`). NARF has no single-block
//! `cipher` type, so the `des3_ede` primitive itself is
//! [`crate::des::Des3Ede`], reached through those two modes, as `aes`
//! is reached through its modes.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use sha2::Digest;
use zeroize::Zeroizing;

use super::testmgr::{KppVector, SigVector};
use super::{
    ready, AeadImpl, AlgInfo, CryptoError, CryptoFuture, Dir, HashImpl, Imp, Kind, KppImpl,
    SigImpl, SkcipherImpl,
};

// ── Hashes ─────────────────────────────────────────────────────────

struct Sha2<D>(core::marker::PhantomData<D>);

impl<D: Digest + Send + Sync> HashImpl for Sha2<D> {
    fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
        ready(Ok(D::digest(&data).to_vec()))
    }
}

struct Sha3<const N: usize>;

impl<const N: usize> HashImpl for Sha3<N> {
    fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let mut out = vec![0u8; N];
        let mut k = crate::sha3::Keccak::new(200 - 2 * N, 0x06);
        k.absorb(&data);
        k.squeeze(&mut out);
        ready(Ok(out))
    }
}

struct Md5;

impl HashImpl for Md5 {
    fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
        ready(Ok(crate::md5::md5(&data).to_vec()))
    }
}

struct Sha1;

impl HashImpl for Sha1 {
    fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
        ready(Ok(crate::pbkdf2_sha1::sha1(&data).to_vec()))
    }
}

/// `hmac(<hash>)` over any registered hash (RFC 2104; Linux
/// `crypto/hmac.c`). The inner hash may be an offload
/// implementation: both passes await it.
pub(crate) struct Hmac {
    pub(crate) inner: Arc<dyn HashImpl>,
    pub(crate) block: usize,
}

impl HashImpl for Hmac {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let inner = self.inner.clone();
        let block = self.block;
        let key = Zeroizing::new(key.to_vec());
        Box::pin(async move {
            let mut k0 = Zeroizing::new(vec![0u8; block]);
            if key.len() > block {
                let kh = inner.digest(&[], key.to_vec()).await?;
                k0[..kh.len()].copy_from_slice(&kh);
            } else {
                k0[..key.len()].copy_from_slice(&key);
            }
            let mut ipad = Zeroizing::new(Vec::with_capacity(block + data.len()));
            ipad.extend(k0.iter().map(|b| b ^ 0x36));
            ipad.extend_from_slice(&data);
            let ih = inner.digest(&[], ipad.to_vec()).await?;
            let mut opad = Zeroizing::new(Vec::with_capacity(block + ih.len()));
            opad.extend(k0.iter().map(|b| b ^ 0x5c));
            opad.extend_from_slice(&ih);
            inner.digest(&[], opad.to_vec()).await
        })
    }
}

/// `cmac(aes)` with 128- or 256-bit keys (the in-tree CMAC).
struct CmacAes;

impl HashImpl for CmacAes {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let tag = if let Ok(k) = <&[u8; 16]>::try_from(key) {
            crate::cmac_aes128::cmac_aes128(k, &data)
        } else if let Ok(k) = <&[u8; 32]>::try_from(key) {
            crate::cmac_aes256::cmac_aes256(k, &data)
        } else {
            return ready(Err(CryptoError::BadKey));
        };
        ready(Ok(tag.to_vec()))
    }
}

// ── AES block modes ────────────────────────────────────────────────

enum Aes {
    K128(Box<Aes128>),
    K192(Box<Aes192>),
    K256(Box<Aes256>),
}

impl Aes {
    fn new(key: &[u8]) -> Result<Self, CryptoError> {
        Ok(match key.len() {
            16 => Aes::K128(Box::new(
                Aes128::new_from_slice(key).map_err(|_| CryptoError::BadKey)?,
            )),
            24 => Aes::K192(Box::new(
                Aes192::new_from_slice(key).map_err(|_| CryptoError::BadKey)?,
            )),
            32 => Aes::K256(Box::new(
                Aes256::new_from_slice(key).map_err(|_| CryptoError::BadKey)?,
            )),
            _ => return Err(CryptoError::BadKey),
        })
    }

    fn enc(&self, b: &mut [u8]) {
        let b = GenericArray::from_mut_slice(b);
        match self {
            Aes::K128(c) => c.encrypt_block(b),
            Aes::K192(c) => c.encrypt_block(b),
            Aes::K256(c) => c.encrypt_block(b),
        }
    }

    fn dec(&self, b: &mut [u8]) {
        let b = GenericArray::from_mut_slice(b);
        match self {
            Aes::K128(c) => c.decrypt_block(b),
            Aes::K192(c) => c.decrypt_block(b),
            Aes::K256(c) => c.decrypt_block(b),
        }
    }
}

#[derive(Copy, Clone)]
enum Mode {
    Ecb,
    Cbc,
    Ctr,
}

struct AesMode(Mode);

fn aes_mode(
    mode: Mode,
    key: &[u8],
    iv: &[u8],
    mut data: Vec<u8>,
    dir: Dir,
) -> Result<Vec<u8>, CryptoError> {
    let aes = Aes::new(key)?;
    match mode {
        Mode::Ecb | Mode::Cbc if data.len() % 16 != 0 => return Err(CryptoError::BadLength),
        _ => {}
    }
    match (mode, dir) {
        (Mode::Ecb, Dir::Encrypt) => data.chunks_exact_mut(16).for_each(|b| aes.enc(b)),
        (Mode::Ecb, Dir::Decrypt) => data.chunks_exact_mut(16).for_each(|b| aes.dec(b)),
        (Mode::Cbc, Dir::Encrypt) => {
            let mut chain = [0u8; 16];
            chain.copy_from_slice(iv);
            for b in data.chunks_exact_mut(16) {
                b.iter_mut().zip(chain.iter()).for_each(|(x, c)| *x ^= c);
                aes.enc(b);
                chain.copy_from_slice(b);
            }
        }
        (Mode::Cbc, Dir::Decrypt) => {
            let mut chain = [0u8; 16];
            chain.copy_from_slice(iv);
            for b in data.chunks_exact_mut(16) {
                let mut saved = [0u8; 16];
                saved.copy_from_slice(b);
                aes.dec(b);
                b.iter_mut().zip(chain.iter()).for_each(|(x, c)| *x ^= c);
                chain = saved;
            }
        }
        (Mode::Ctr, _) => {
            let mut ctr = [0u8; 16];
            ctr.copy_from_slice(iv);
            let mut ks = Zeroizing::new([0u8; 16]);
            for b in data.chunks_mut(16) {
                ks.copy_from_slice(&ctr);
                aes.enc(&mut ks[..]);
                b.iter_mut().zip(ks.iter()).for_each(|(x, k)| *x ^= k);
                // crypto_inc: 128-bit big-endian increment.
                for byte in ctr.iter_mut().rev() {
                    *byte = byte.wrapping_add(1);
                    if *byte != 0 {
                        break;
                    }
                }
            }
        }
    }
    Ok(data)
}

impl SkcipherImpl for AesMode {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        ready(aes_mode(self.0, key, iv, data, dir))
    }
}

/// `xts(aes)`: two concatenated AES keys, 16-byte tweak, ciphertext
/// stealing for a tail shorter than a block (IEEE 1619).
struct XtsAes;

fn xts(key: &[u8], iv: &[u8], mut data: Vec<u8>, dir: Dir) -> Result<Vec<u8>, CryptoError> {
    use xts_mode::Xts128;
    if data.len() < 16 {
        return Err(CryptoError::BadLength);
    }
    let mut tweak = [0u8; 16];
    tweak.copy_from_slice(iv);
    let half = key.len() / 2;
    let (k1, k2) = key.split_at(half);
    macro_rules! run {
        ($c:ty) => {{
            let x = Xts128::<$c>::new(
                <$c>::new_from_slice(k1).map_err(|_| CryptoError::BadKey)?,
                <$c>::new_from_slice(k2).map_err(|_| CryptoError::BadKey)?,
            );
            match dir {
                Dir::Encrypt => x.encrypt_sector(&mut data, tweak),
                Dir::Decrypt => x.decrypt_sector(&mut data, tweak),
            }
        }};
    }
    match key.len() {
        32 => run!(Aes128),
        48 => run!(Aes192),
        64 => run!(Aes256),
        _ => return Err(CryptoError::BadKey),
    }
    Ok(data)
}

impl SkcipherImpl for XtsAes {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        ready(xts(key, iv, data, dir))
    }
}

/// `ecb(des3_ede)` / `cbc(des3_ede)` (Linux `des3_ede-generic` under
/// the `ecb` and `cbc` templates): 24-byte `K1 ‖ K2 ‖ K3` keys, 8-byte
/// blocks.
struct Des3Mode {
    cbc: bool,
}

fn des3_mode(
    cbc: bool,
    key: &[u8],
    iv: &[u8],
    mut data: Vec<u8>,
    dir: Dir,
) -> Result<Vec<u8>, CryptoError> {
    use crate::des::{Des3Ede, BLOCK_LEN};
    let key: &[u8; 24] = key.try_into().map_err(|_| CryptoError::BadKey)?;
    if data.len() % BLOCK_LEN != 0 {
        return Err(CryptoError::BadLength);
    }
    let c = Des3Ede::new(key);
    let mut chain = [0u8; BLOCK_LEN];
    if cbc {
        chain.copy_from_slice(iv.get(..BLOCK_LEN).ok_or(CryptoError::BadIv)?);
    }
    for b in data.chunks_exact_mut(BLOCK_LEN) {
        let mut blk = [0u8; BLOCK_LEN];
        blk.copy_from_slice(b);
        match (cbc, dir) {
            (false, Dir::Encrypt) => c.encrypt_block(&mut blk),
            (false, Dir::Decrypt) => c.decrypt_block(&mut blk),
            (true, Dir::Encrypt) => {
                blk.iter_mut().zip(chain.iter()).for_each(|(x, k)| *x ^= k);
                c.encrypt_block(&mut blk);
                chain = blk;
            }
            (true, Dir::Decrypt) => {
                let saved = blk;
                c.decrypt_block(&mut blk);
                blk.iter_mut().zip(chain.iter()).for_each(|(x, k)| *x ^= k);
                chain = saved;
            }
        }
        b.copy_from_slice(&blk);
    }
    Ok(data)
}

impl SkcipherImpl for Des3Mode {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        ready(des3_mode(self.cbc, key, iv, data, dir))
    }
}

// ── AEADs ──────────────────────────────────────────────────────────

/// `gcm(aes)`, 96-bit nonce, tags of 4, 8 and 12–16 bytes
/// (Linux `crypto_gcm_setauthsize`), over the in-tree GCM.
struct GcmAes;

impl AeadImpl for GcmAes {
    fn tag_ok(&self, tag_len: usize) -> bool {
        matches!(tag_len, 4 | 8 | 12..=16)
    }

    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: Vec<u8>,
        mut data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        let r = (|| {
            let k = crate::gcm::Key::new(key, tag_len).map_err(|_| CryptoError::BadKey)?;
            let n: &[u8; 12] = nonce.try_into().map_err(|_| CryptoError::BadIv)?;
            match dir {
                Dir::Encrypt => {
                    let mut tag = vec![0u8; tag_len];
                    k.seal(n, &aad, &mut data, &mut tag)
                        .map_err(|_| CryptoError::BadLength)?;
                    data.extend_from_slice(&tag);
                    Ok(data)
                }
                Dir::Decrypt => {
                    let split = data
                        .len()
                        .checked_sub(tag_len)
                        .ok_or(CryptoError::BadLength)?;
                    let tag = data.split_off(split);
                    k.open(n, &aad, &mut data, &tag).map_err(|e| match e {
                        crate::gcm::Error::Authentication => CryptoError::Auth,
                        _ => CryptoError::BadLength,
                    })?;
                    Ok(data)
                }
            }
        })();
        ready(r)
    }
}

/// `rfc7539(chacha20,poly1305)`: 256-bit key, 96-bit nonce, 16-byte
/// tag (RFC 8439 §2.8), over the in-tree implementation.
struct ChaChaPoly;

impl AeadImpl for ChaChaPoly {
    fn tag_ok(&self, tag_len: usize) -> bool {
        tag_len == 16
    }

    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: Vec<u8>,
        mut data: Vec<u8>,
        _tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        let r = (|| {
            let k: &[u8; 32] = key.try_into().map_err(|_| CryptoError::BadKey)?;
            let n: &[u8; 12] = nonce.try_into().map_err(|_| CryptoError::BadIv)?;
            match dir {
                Dir::Encrypt => {
                    let tag = crate::aead::chacha20_poly1305_seal(k, n, &aad, &mut data);
                    data.extend_from_slice(&tag);
                    Ok(data)
                }
                Dir::Decrypt => {
                    let split = data.len().checked_sub(16).ok_or(CryptoError::BadLength)?;
                    let tag_v = data.split_off(split);
                    let tag: &[u8; 16] = tag_v
                        .as_slice()
                        .try_into()
                        .map_err(|_| CryptoError::BadLength)?;
                    if crate::aead::chacha20_poly1305_open(k, n, &aad, &mut data, tag) {
                        Ok(data)
                    } else {
                        Err(CryptoError::Auth)
                    }
                }
            }
        })();
        ready(r)
    }
}

// ── Signatures and key agreement ───────────────────────────────────

/// Ed25519 (RFC 8032): private key is the 32-byte seed, public key the
/// 32-byte encoding, signatures 64 bytes. Pure Ed25519 only: a
/// context string is refused.
struct Ed25519;

impl SigImpl for Ed25519 {
    fn public_key(&self, sk: &[u8]) -> CryptoFuture {
        let Ok(sk) = <[u8; 32]>::try_from(sk) else {
            return ready(Err(CryptoError::BadKey));
        };
        ready(Ok(crate::ed25519::ed25519_public_key(&sk).to_vec()))
    }

    fn sign(&self, sk: &[u8], msg: Vec<u8>, ctx: &[u8], _rnd: &[u8]) -> CryptoFuture {
        if !ctx.is_empty() {
            return ready(Err(CryptoError::BadLength));
        }
        let Ok(sk) = <[u8; 32]>::try_from(sk) else {
            return ready(Err(CryptoError::BadKey));
        };
        ready(Ok(crate::ed25519::ed25519_sign(&sk, &msg).to_vec()))
    }

    fn verify(&self, pk: &[u8], msg: Vec<u8>, ctx: &[u8], sig: Vec<u8>) -> CryptoFuture {
        if !ctx.is_empty() {
            return ready(Err(CryptoError::BadLength));
        }
        let (Ok(pk), Ok(sig)) = (
            <[u8; 32]>::try_from(pk),
            <[u8; 64]>::try_from(sig.as_slice()),
        ) else {
            return ready(Err(CryptoError::Auth));
        };
        ready(if crate::ed25519::ed25519_verify(&pk, &msg, &sig) {
            Ok(Vec::new())
        } else {
            Err(CryptoError::Auth)
        })
    }

    fn rnd_len(&self) -> usize {
        0
    }
}

fn p256_scalar(sk: &[u8]) -> Result<crate::p256::scalar::Scalar, CryptoError> {
    let b = <[u8; 32]>::try_from(sk).map_err(|_| CryptoError::BadKey)?;
    crate::p256::scalar::Scalar::from_bytes_be(&b)
        .filter(|d| !d.is_zero())
        .ok_or(CryptoError::BadKey)
}

/// ECDSA over P-256 on a 32-byte digest (Linux `ecdsa-nist-p256`).
/// Private key: the 32-byte big-endian scalar. Public key: the 65-byte
/// uncompressed SEC1 point. Signature: `r ‖ s`, 32 bytes each (IEEE
/// P1363). Signing is RFC 6979 deterministic and needs the crate's
/// `ecdsa-sign` feature.
struct EcdsaP256;

impl SigImpl for EcdsaP256 {
    fn public_key(&self, sk: &[u8]) -> CryptoFuture {
        let r = p256_scalar(sk).and_then(|d| {
            let q = crate::p256::point::scalar_mul_base(&d);
            let xy = q.to_encoded().ok_or(CryptoError::BadKey)?;
            let mut out = Vec::with_capacity(65);
            out.push(0x04);
            out.extend_from_slice(&xy);
            Ok(out)
        });
        ready(r)
    }

    fn sign(&self, sk: &[u8], msg: Vec<u8>, ctx: &[u8], _rnd: &[u8]) -> CryptoFuture {
        if !ctx.is_empty() || msg.len() != 32 {
            return ready(Err(CryptoError::BadLength));
        }
        #[cfg(feature = "ecdsa-sign")]
        {
            let (Ok(d), Ok(digest)) = (
                <[u8; 32]>::try_from(sk),
                <[u8; 32]>::try_from(msg.as_slice()),
            ) else {
                return ready(Err(CryptoError::BadKey));
            };
            match crate::p256::ecdsa::sign_p256(&d, &digest) {
                Some((r, s)) => {
                    let mut out = r.to_vec();
                    out.extend_from_slice(&s);
                    ready(Ok(out))
                }
                None => ready(Err(CryptoError::BadKey)),
            }
        }
        #[cfg(not(feature = "ecdsa-sign"))]
        {
            let _ = sk;
            ready(Err(CryptoError::NotFound))
        }
    }

    fn verify(&self, pk: &[u8], msg: Vec<u8>, ctx: &[u8], sig: Vec<u8>) -> CryptoFuture {
        if !ctx.is_empty() {
            return ready(Err(CryptoError::BadLength));
        }
        let (Ok(digest), true) = (<[u8; 32]>::try_from(msg.as_slice()), sig.len() == 64) else {
            return ready(Err(CryptoError::Auth));
        };
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&sig[..32]);
        s.copy_from_slice(&sig[32..]);
        ready(if crate::p256::ecdsa::verify_p256(pk, &digest, &r, &s) {
            Ok(Vec::new())
        } else {
            Err(CryptoError::Auth)
        })
    }

    fn rnd_len(&self) -> usize {
        0
    }

    fn can_sign(&self) -> bool {
        cfg!(feature = "ecdsa-sign")
    }
}

/// ECDH over P-256 (Linux `ecdh-nist-p256`): the secret is the 32-byte
/// big-endian scalar, public values are `X ‖ Y` (64 bytes, as Linux's
/// `ecdh` generates them), the shared secret is the 32-byte X
/// coordinate.
struct EcdhP256;

impl KppImpl for EcdhP256 {
    fn public_key(&self, secret: &[u8]) -> CryptoFuture {
        ready(p256_scalar(secret).and_then(|d| {
            crate::p256::point::scalar_mul_base(&d)
                .to_encoded()
                .map(|xy| xy.to_vec())
                .ok_or(CryptoError::BadKey)
        }))
    }

    fn shared_secret(&self, secret: &[u8], peer: Vec<u8>) -> CryptoFuture {
        ready(p256_scalar(secret).and_then(|d| {
            let q =
                crate::p256::point::AffinePoint::from_encoded(&peer).ok_or(CryptoError::BadKey)?;
            let z = crate::p256::point::scalar_mul(&d, &q)
                .to_encoded()
                .ok_or(CryptoError::BadKey)?;
            Ok(z[..32].to_vec())
        }))
    }
}

// RFC 8032 §7.1 tests 1 and 3; RFC 6979 A.2.5 (P-256, SHA-256,
// "sample"); an ECDH pair generated and checked with OpenSSL 3.5.
static ED25519_KAT: &[SigVector] = &[
    SigVector {
        sk: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        pk: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        msg: "",
        ctx: "",
        rnd: "",
        sig: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
              5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    },
    SigVector {
        sk: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        pk: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        msg: "af82",
        ctx: "",
        rnd: "",
        sig: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
              18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    },
];

static ECDSA_P256_KAT: &[SigVector] = &[SigVector {
    sk: "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    pk: "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
         7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    msg: "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
    ctx: "",
    rnd: "",
    sig: "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
          f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
}];

static ECDH_P256_KAT: &[KppVector] = &[KppVector {
    secret: "1273fef969898e7f21f857b7a0b309808a1f963b19ac4ff0dfe354a68096f8f2",
    public: "660833ea4116f7333e48a85ad43b03bca2e022a43ba886b13cbd540bf563285b\
             30141d6142e94b47fe3768bb3b0a04527978aad89991e6609fdfd70018dc37e5",
    peer: "23eb48515afeb560fe3434dc41193f898186c032cf97984702da513197bddd00\
           b2e13f1733a207985ea28b35db7f557f3a970f41dd3c18a8aa31dfb08c5cfcb4",
    shared: "e61631efa9741e88bf1dde37aa764cac665014089de7e732a73e44ce6ef01bd9",
}];

/// Signature known-answer vectors of the algorithms this module and
/// the post-quantum modules register.
pub(crate) fn sig_kat(name: &str) -> Option<&'static [SigVector]> {
    Some(match name {
        "ed25519" => ED25519_KAT,
        "ecdsa-nist-p256" => ECDSA_P256_KAT,
        _ => return None,
    })
}

/// Key-agreement known-answer vectors.
pub(crate) fn kpp_kat(name: &str) -> Option<&'static [KppVector]> {
    Some(match name {
        "ecdh-nist-p256" => ECDH_P256_KAT,
        _ => return None,
    })
}

// ── Registration ───────────────────────────────────────────────────

fn info(
    name: &str,
    driver: &str,
    kind: Kind,
    block: usize,
    out: usize,
    iv: usize,
    keys: &[usize],
) -> AlgInfo {
    AlgInfo {
        name: String::from(name),
        driver: String::from(driver),
        priority: super::PRIORITY_GENERIC,
        kind,
        block_size: block,
        out_size: out,
        iv_size: iv,
        key_sizes: keys.to_vec(),
        offload: false,
    }
}

/// The generic set as `(info, implementation)` pairs.
pub fn algorithms() -> Vec<(AlgInfo, Imp)> {
    use core::marker::PhantomData;
    let aes_keys: &[usize] = &[16, 24, 32];
    vec![
        (
            info("md5", "md5-generic", Kind::Hash, 64, 16, 0, &[]),
            Imp::Hash(Arc::new(Md5)),
        ),
        (
            info("sha1", "sha1-generic", Kind::Hash, 64, 20, 0, &[]),
            Imp::Hash(Arc::new(Sha1)),
        ),
        (
            info("sha224", "sha224-generic", Kind::Hash, 64, 28, 0, &[]),
            Imp::Hash(Arc::new(Sha2::<sha2::Sha224>(PhantomData))),
        ),
        (
            info("sha256", "sha256-generic", Kind::Hash, 64, 32, 0, &[]),
            Imp::Hash(Arc::new(Sha2::<sha2::Sha256>(PhantomData))),
        ),
        (
            info("sha384", "sha384-generic", Kind::Hash, 128, 48, 0, &[]),
            Imp::Hash(Arc::new(Sha2::<sha2::Sha384>(PhantomData))),
        ),
        (
            info("sha512", "sha512-generic", Kind::Hash, 128, 64, 0, &[]),
            Imp::Hash(Arc::new(Sha2::<sha2::Sha512>(PhantomData))),
        ),
        (
            info("sha3-224", "sha3-224-generic", Kind::Hash, 144, 28, 0, &[]),
            Imp::Hash(Arc::new(Sha3::<28>)),
        ),
        (
            info("sha3-256", "sha3-256-generic", Kind::Hash, 136, 32, 0, &[]),
            Imp::Hash(Arc::new(Sha3::<32>)),
        ),
        (
            info("sha3-384", "sha3-384-generic", Kind::Hash, 104, 48, 0, &[]),
            Imp::Hash(Arc::new(Sha3::<48>)),
        ),
        (
            info("sha3-512", "sha3-512-generic", Kind::Hash, 72, 64, 0, &[]),
            Imp::Hash(Arc::new(Sha3::<64>)),
        ),
        (
            info("ed25519", "ed25519-generic", Kind::Sig, 0, 64, 0, &[]),
            Imp::Sig(Arc::new(Ed25519)),
        ),
        (
            info(
                "ecdsa-nist-p256",
                "ecdsa-nist-p256-generic",
                Kind::Sig,
                0,
                64,
                0,
                &[],
            ),
            Imp::Sig(Arc::new(EcdsaP256)),
        ),
        (
            info(
                "ecdh-nist-p256",
                "ecdh-nist-p256-generic",
                Kind::Kpp,
                0,
                32,
                0,
                &[],
            ),
            Imp::Kpp(Arc::new(EcdhP256)),
        ),
        (
            info(
                "cmac(aes)",
                "cmac-aes-generic",
                Kind::Hash,
                16,
                16,
                0,
                &[16, 32],
            ),
            Imp::Hash(Arc::new(CmacAes)),
        ),
        (
            info(
                "ecb(aes)",
                "ecb-aes-generic",
                Kind::Skcipher,
                16,
                0,
                0,
                aes_keys,
            ),
            Imp::Skcipher(Arc::new(AesMode(Mode::Ecb))),
        ),
        (
            info(
                "cbc(aes)",
                "cbc-aes-generic",
                Kind::Skcipher,
                16,
                0,
                16,
                aes_keys,
            ),
            Imp::Skcipher(Arc::new(AesMode(Mode::Cbc))),
        ),
        (
            info(
                "ctr(aes)",
                "ctr-aes-generic",
                Kind::Skcipher,
                1,
                0,
                16,
                aes_keys,
            ),
            Imp::Skcipher(Arc::new(AesMode(Mode::Ctr))),
        ),
        (
            info(
                "xts(aes)",
                "xts-aes-generic",
                Kind::Skcipher,
                16,
                0,
                16,
                &[32, 48, 64],
            ),
            Imp::Skcipher(Arc::new(XtsAes)),
        ),
        (
            info(
                "ecb(des3_ede)",
                "ecb-des3_ede-generic",
                Kind::Skcipher,
                8,
                0,
                0,
                &[24],
            ),
            Imp::Skcipher(Arc::new(Des3Mode { cbc: false })),
        ),
        (
            info(
                "cbc(des3_ede)",
                "cbc-des3_ede-generic",
                Kind::Skcipher,
                8,
                0,
                8,
                &[24],
            ),
            Imp::Skcipher(Arc::new(Des3Mode { cbc: true })),
        ),
        (
            info(
                "gcm(aes)",
                "gcm-aes-generic",
                Kind::Aead,
                1,
                16,
                12,
                &[16, 32],
            ),
            Imp::Aead(Arc::new(GcmAes)),
        ),
        (
            info(
                "rfc7539(chacha20,poly1305)",
                "rfc7539-chacha20-poly1305-generic",
                Kind::Aead,
                1,
                16,
                12,
                &[32],
            ),
            Imp::Aead(Arc::new(ChaChaPoly)),
        ),
    ]
}

/// Register the generic set (idempotent: already-registered driver
/// names are skipped). Returns the driver names that failed their
/// self-test, which should be none.
pub fn register_all() -> Vec<String> {
    let mut failed = Vec::new();
    for (info, imp) in algorithms() {
        let driver = info.driver.clone();
        if let Err(CryptoError::SelfTest) = super::register(info, imp) {
            failed.push(driver);
        }
    }
    failed
}
