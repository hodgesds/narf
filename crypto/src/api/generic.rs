// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4-rc5): crypto/sha256_generic.c,
// crypto/sha512_generic.c, crypto/ecb.c, crypto/cbc.c, crypto/ctr.c,
// crypto/xts.c, crypto/gcm.c, crypto/chacha20poly1305.c, crypto/cmac.c,
// crypto/hmac.c.
//   https://github.com/torvalds/linux/tree/v7.4-rc5/crypto
// Linux kernel credits: see LICENSES.md.

//! The portable software set, registered at
//! [`super::PRIORITY_GENERIC`] (Linux's `*-generic` drivers). Each
//! wraps a primitive NARF already carries: the in-tree MD5, SHA-1,
//! CMAC, GCM and ChaCha20-Poly1305, and the RustCrypto `sha2`,
//! `aes` and `xts-mode` crates the crate already depends on.
//! Block-cipher modes are written here over the `aes` block
//! function (ECB, CBC, and CTR with Linux's full 128-bit
//! big-endian counter).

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

use super::{
    ready, AeadImpl, AlgInfo, CryptoError, CryptoFuture, Dir, HashImpl, Imp, Kind, SkcipherImpl,
};

// ── Hashes ─────────────────────────────────────────────────────────

struct Sha2<D>(core::marker::PhantomData<D>);

impl<D: Digest + Send + Sync> HashImpl for Sha2<D> {
    fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
        ready(Ok(D::digest(&data).to_vec()))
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
