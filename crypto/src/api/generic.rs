// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4-rc5): crypto/sha256_generic.c,
// crypto/sha512_generic.c, crypto/ecb.c, crypto/cbc.c, crypto/ctr.c,
// crypto/xts.c, crypto/gcm.c, crypto/chacha20poly1305.c, crypto/cmac.c,
// crypto/hmac.c, crypto/xctr.c, crypto/cts.c, crypto/hctr2.c,
// crypto/essiv.c, crypto/ccm.c, crypto/xcbc.c, crypto/aes.c,
// crypto/des_generic.c.
//   https://github.com/torvalds/linux/tree/v7.4-rc5/crypto
// Linux kernel credits: see LICENSES.md.

//! The portable software set, registered at
//! [`super::PRIORITY_GENERIC`] (Linux's `*-generic` drivers). Each
//! wraps a primitive NARF already carries: the in-tree MD5, SHA-1
//! and ChaCha20-Poly1305, and the RustCrypto `sha2`, `aes`,
//! `xts-mode`, `ghash` and `polyval` crates the crate already
//! depends on. Block-cipher modes are written here over the `aes`
//! block function: ECB, CBC, CTR with Linux's full 128-bit
//! big-endian counter, XCTR, CTS-CBC, ESSIV, HCTR2, GCM and its
//! RFC 4106/4543 forms, CCM and RFC 4309, CMAC, XCBC and CBC-MAC.
//! The in-tree TDEA ([`crate::des`]) backs `ecb(des3_ede)` and
//! `cbc(des3_ede)`. The single-block ciphers the mode templates build
//! on are here too ([`Kind::Cipher`]: `aes-generic`, `des-generic`,
//! `des3_ede-generic`, and `cipher_null-generic` with its hash
//! counterpart `digest_null-generic`, Linux `crypto/crypto_null.c`), so
//! `cbc(des)` or `lrw(aes)` is a template instance over them.
//!
//! These are the references every CPU and offload implementation is
//! fuzzed against ([`super::testmgr::fuzz`]), so none of them may
//! call a library function that has a CPU fast path (`crate::gcm`,
//! `crate::cmac_aes128`, …): the comparison would then be of the
//! fast path with itself.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use sha2::Digest;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::testmgr::{KppVector, SigVector};
use super::{
    ready, AeadImpl, AlgInfo, CipherImpl, CipherKey, CryptoError, CryptoFuture, Dir, HashImpl, Imp,
    Kind, KppImpl, SigImpl, SkcipherImpl,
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
        let mut k = crate::sha3::Keccak::new_portable(200 - 2 * N, 0x06);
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
        ready(Ok(crate::pbkdf2_sha1::sha1_portable(&data).to_vec()))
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

/// Multiply by `x` in GF(2^128) under the CMAC / XTS-style big-endian
/// convention (SP 800-38B §6.1: shift left, reduce with `0x87`).
pub(super) fn dbl_be(b: &[u8; 16]) -> [u8; 16] {
    let v = u128::from_be_bytes(*b);
    let carry = (v >> 127) as u8;
    let mut out = (v << 1).to_be_bytes();
    // Constant time: the reduction is masked, not branched on.
    out[15] ^= 0x87 & 0u8.wrapping_sub(carry);
    out
}

/// The CBC-MAC core shared by CMAC and XCBC (SP 800-38B §6.2, RFC 3566
/// §4): every block but the last is chained through `aes`; the last is
/// XORed with `k_full` when it is a whole block, or padded with
/// `0x80 0…` and XORed with `k_part` when partial or empty.
fn cmac_core(aes: &Aes, k_full: &[u8; 16], k_part: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let mut x = Zeroizing::new([0u8; 16]);
    let n = data.len().div_ceil(16).max(1);
    for blk in data.chunks(16).take(n - 1) {
        x.iter_mut().zip(blk).for_each(|(a, b)| *a ^= b);
        aes.enc(&mut x[..]);
    }
    let tail = &data[(n - 1) * 16..];
    let mut last = Zeroizing::new([0u8; 16]);
    last[..tail.len()].copy_from_slice(tail);
    let k = if tail.len() == 16 {
        k_full
    } else {
        last[tail.len()] = 0x80;
        k_part
    };
    for i in 0..16 {
        x[i] ^= last[i] ^ k[i];
    }
    aes.enc(&mut x[..]);
    *x
}

/// `cmac(aes)` (SP 800-38B), 128-, 192- or 256-bit keys, over the
/// portable block function (not the in-tree `cmac_aes128` /
/// `cmac_aes256`, which take CPU fast paths: the reference the
/// accelerated drivers are fuzzed against must not be one of them).
struct CmacAes;

impl HashImpl for CmacAes {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let aes = match Aes::new(key) {
            Ok(a) => a,
            Err(e) => return ready(Err(e)),
        };
        let mut l = Zeroizing::new([0u8; 16]);
        aes.enc(&mut l[..]);
        let k1 = Zeroizing::new(dbl_be(&l));
        let k2 = Zeroizing::new(dbl_be(&k1));
        ready(Ok(cmac_core(&aes, &k1, &k2, &data).to_vec()))
    }
}

/// `xcbc(aes)`: AES-XCBC-MAC (RFC 3566 §4), 128-bit key, full 16-byte
/// digest (IPsec truncates to 96 bits itself). `K1 = E(K, 0x01…)` keys
/// the chain; `K2 = E(K, 0x02…)` and `K3 = E(K, 0x03…)` whiten a whole
/// or a padded final block.
struct XcbcAes;

impl HashImpl for XcbcAes {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        if key.len() != 16 {
            return ready(Err(CryptoError::BadKey));
        }
        let r = Aes::new(key).and_then(|aes| {
            let mut k = Zeroizing::new([[1u8; 16], [2u8; 16], [3u8; 16]]);
            k.iter_mut().for_each(|b| aes.enc(&mut b[..]));
            let chain = Aes::new(&k[0])?;
            Ok(cmac_core(&chain, &k[1], &k[2], &data).to_vec())
        });
        ready(r)
    }
}

/// `cbcmac(aes)`: the raw CBC-MAC CCM is built on (Linux
/// `cbcmac-aes-lib`): zero IV, the final partial block zero-padded, and
/// an empty message gives the zero block.
struct CbcmacAes;

impl HashImpl for CbcmacAes {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let r = Aes::new(key).map(|aes| {
            let mut x = Zeroizing::new([0u8; 16]);
            for blk in data.chunks(16) {
                x.iter_mut().zip(blk).for_each(|(a, b)| *a ^= b);
                aes.enc(&mut x[..]);
            }
            x.to_vec()
        });
        ready(r)
    }
}

/// `ghash`: GHASH (SP 800-38D §6.4) keyed by the 16-byte hash subkey
/// `H`, over the data zero-padded to whole blocks, with no length block
/// (Linux's `ghash` shash). RustCrypto `ghash`: constant-time
/// multiplication, no secret-indexed table.
struct Ghash;

impl HashImpl for Ghash {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        use ghash::universal_hash::{KeyInit as _, UniversalHash as _};
        if key.len() != 16 {
            return ready(Err(CryptoError::BadKey));
        }
        let mut g = ghash::GHash::new(GenericArray::from_slice(key));
        g.update_padded(&data);
        ready(Ok(g.finalize().to_vec()))
    }
}

/// `polyval`: POLYVAL (RFC 8452 §3) keyed by the 16-byte `H`, over the
/// data zero-padded to whole blocks (Linux's `polyval` shash).
struct Polyval;

impl HashImpl for Polyval {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        use polyval::universal_hash::{KeyInit as _, UniversalHash as _};
        if key.len() != 16 {
            return ready(Err(CryptoError::BadKey));
        }
        let mut p = polyval::Polyval::new(GenericArray::from_slice(key));
        p.update_padded(&data);
        ready(Ok(p.finalize().to_vec()))
    }
}

// ── AES block modes ────────────────────────────────────────────────

pub(super) enum Aes {
    K128(Box<Aes128>),
    K192(Box<Aes192>),
    K256(Box<Aes256>),
}

impl Aes {
    pub(super) fn new(key: &[u8]) -> Result<Self, CryptoError> {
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

    pub(super) fn enc(&self, b: &mut [u8]) {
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
    aes_mode_with(&aes, mode, iv, &mut data, dir)?;
    Ok(data)
}

/// One request under an expanded key.
fn aes_mode_with(
    aes: &Aes,
    mode: Mode,
    iv: &[u8],
    data: &mut [u8],
    dir: Dir,
) -> Result<(), CryptoError> {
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
    Ok(())
}

/// [`SkcipherImpl::crypt_units`] for the block modes: the key
/// expanded once for the whole run.
fn aes_mode_units(
    mode: Mode,
    key: &[u8],
    ivs: &[u8],
    unit: usize,
    data: &mut [u8],
    dir: Dir,
) -> Result<(), CryptoError> {
    let aes = Aes::new(key)?;
    let iv_size = match mode {
        Mode::Ecb => 0,
        Mode::Cbc | Mode::Ctr => 16,
    };
    for (index, chunk) in data.chunks_exact_mut(unit).enumerate() {
        let iv = &ivs[index * iv_size..(index + 1) * iv_size];
        aes_mode_with(&aes, mode, iv, chunk, dir)?;
    }
    Ok(())
}

/// [`SkcipherImpl::crypt_units`] for `xts(aes)`: both keys expanded
/// once for the whole run.
fn xts_units(
    key: &[u8],
    ivs: &[u8],
    unit: usize,
    data: &mut [u8],
    dir: Dir,
) -> Result<(), CryptoError> {
    use xts_mode::Xts128;
    if unit < 16 {
        return Err(CryptoError::BadLength);
    }
    let half = key.len() / 2;
    let (k1, k2) = key.split_at(half);
    macro_rules! run {
        ($c:ty) => {{
            let x = Xts128::<$c>::new(
                <$c>::new_from_slice(k1).map_err(|_| CryptoError::BadKey)?,
                <$c>::new_from_slice(k2).map_err(|_| CryptoError::BadKey)?,
            );
            for (index, chunk) in data.chunks_exact_mut(unit).enumerate() {
                let mut tweak = [0u8; 16];
                tweak.copy_from_slice(&ivs[index * 16..(index + 1) * 16]);
                match dir {
                    Dir::Encrypt => x.encrypt_sector(chunk, tweak),
                    Dir::Decrypt => x.decrypt_sector(chunk, tweak),
                }
            }
        }};
    }
    match key.len() {
        32 => run!(Aes128),
        48 => run!(Aes192),
        64 => run!(Aes256),
        _ => return Err(CryptoError::BadKey),
    }
    Ok(())
}

impl SkcipherImpl for AesMode {
    fn crypt_units(
        &self,
        key: &[u8],
        ivs: &[u8],
        unit: usize,
        data: &mut [u8],
        dir: Dir,
    ) -> Option<Result<(), CryptoError>> {
        Some(aes_mode_units(self.0, key, ivs, unit, data, dir))
    }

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
    fn crypt_units(
        &self,
        key: &[u8],
        ivs: &[u8],
        unit: usize,
        data: &mut [u8],
        dir: Dir,
    ) -> Option<Result<(), CryptoError>> {
        Some(xts_units(key, ivs, unit, data, dir))
    }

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

/// XCTR (HCTR2 paper §3.1): keystream block `i` (from 1) is
/// `E(K, IV xor le128(i))`. A stream cipher; encryption and decryption
/// are the same.
fn xctr_apply(aes: &Aes, iv: &[u8], data: &mut [u8]) {
    let mut ks = Zeroizing::new([0u8; 16]);
    for (i, b) in data.chunks_mut(16).enumerate() {
        let ctr = (i as u128 + 1).to_le_bytes();
        for j in 0..16 {
            ks[j] = iv[j] ^ ctr[j];
        }
        aes.enc(&mut ks[..]);
        b.iter_mut().zip(ks.iter()).for_each(|(x, k)| *x ^= k);
    }
}

/// `xctr(aes)`.
struct XctrAes;

impl SkcipherImpl for XctrAes {
    fn crypt(&self, key: &[u8], iv: &[u8], mut data: Vec<u8>, _dir: Dir) -> CryptoFuture {
        ready(Aes::new(key).map(|aes| {
            xctr_apply(&aes, iv, &mut data);
            data
        }))
    }
}

/// `cts(cbc(aes))`: CBC with ciphertext stealing in the CS3 form Linux
/// uses (SP 800-38A Addendum; RFC 3962 for Kerberos): at least one
/// block; a single block is plain CBC; otherwise the last two blocks
/// are always swapped and the final one truncated to the input's tail.
struct CtsCbcAes;

fn cts_cbc(key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> Result<Vec<u8>, CryptoError> {
    let n = data.len();
    if n < 16 {
        return Err(CryptoError::BadLength);
    }
    if n == 16 {
        return aes_mode(Mode::Cbc, key, iv, data, dir);
    }
    let aes = Aes::new(key)?;
    let d = match n % 16 {
        0 => 16,
        r => r,
    };
    // `head` is every block before the last two (possibly none).
    let head = n - d - 16;
    let mut out = data;
    let mut tail_in = Zeroizing::new([0u8; 32]);
    tail_in[..16 + d].copy_from_slice(&out[head..]);
    match dir {
        Dir::Encrypt => {
            out.truncate(head + 16);
            let mut enc = aes_mode(Mode::Cbc, key, iv, out, Dir::Encrypt)?;
            // C_{n-1}: the CBC encryption of the penultimate block.
            let mut last = Zeroizing::new([0u8; 16]);
            last.copy_from_slice(&enc[head..]);
            // C_n = E(pad(P_n) ^ C_{n-1}), then swap.
            let mut x = Zeroizing::new([0u8; 16]);
            for i in 0..16 {
                let p = if i < d { tail_in[16 + i] } else { 0 };
                x[i] = p ^ last[i];
            }
            aes.enc(&mut x[..]);
            enc[head..].copy_from_slice(&x[..]);
            enc.extend_from_slice(&last[..d]);
            Ok(enc)
        }
        Dir::Decrypt => {
            // Input: … ‖ C_n (full) ‖ first d bytes of C_{n-1}.
            let mut z = Zeroizing::new([0u8; 16]);
            z.copy_from_slice(&tail_in[..16]);
            aes.dec(&mut z[..]);
            // Recover C_{n-1}: its first d bytes are the tail, the rest
            // is what decrypting C_n left past the padding.
            let mut cn1 = Zeroizing::new([0u8; 16]);
            cn1[..d].copy_from_slice(&tail_in[16..16 + d]);
            cn1[d..].copy_from_slice(&z[d..]);
            let mut p_last = Zeroizing::new([0u8; 16]);
            for i in 0..d {
                p_last[i] = z[i] ^ cn1[i];
            }
            let mut prev = [0u8; 16];
            if head == 0 {
                prev.copy_from_slice(iv);
            } else {
                prev.copy_from_slice(&out[head - 16..head]);
            }
            out.truncate(head);
            let mut dec = aes_mode(Mode::Cbc, key, iv, out, Dir::Decrypt)?;
            let mut p = Zeroizing::new(*cn1);
            aes.dec(&mut p[..]);
            p.iter_mut().zip(prev.iter()).for_each(|(a, b)| *a ^= b);
            dec.extend_from_slice(&p[..]);
            dec.extend_from_slice(&p_last[..d]);
            Ok(dec)
        }
    }
}

impl SkcipherImpl for CtsCbcAes {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        ready(cts_cbc(key, iv, data, dir))
    }
}

/// `essiv(cbc(aes),sha256)` (Linux `crypto/essiv.c`, dm-crypt's
/// `aes-cbc-essiv:sha256`): CBC whose IV is `AES-256(SHA-256(K), IV)`.
struct EssivCbcAes;

impl SkcipherImpl for EssivCbcAes {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let r = (|| {
            Aes::new(key)?;
            let mut salt = Zeroizing::new([0u8; 32]);
            let mut sha = sha2::Sha256::new();
            sha.update(key);
            sha.finalize_into(GenericArray::from_mut_slice(&mut salt[..]));
            let essiv = Aes::new(&salt[..])?;
            let mut iv2 = Zeroizing::new([0u8; 16]);
            iv2.copy_from_slice(iv);
            essiv.enc(&mut iv2[..]);
            aes_mode(Mode::Cbc, key, &iv2[..], data, dir)
        })();
        ready(r)
    }
}

/// `hctr2(aes)` (Crowley, Huckleberry, Biggers, "Length-preserving
/// encryption with HCTR2", 2021; Linux `crypto/hctr2.c`): a wide-block
/// tweakable cipher over messages of at least one block, with a 32-byte
/// tweak. `h = E(K, 0)` keys POLYVAL, `L = E(K, le128(1))`.
struct Hctr2Aes;

/// `H_h(T, X)`: POLYVAL over a block holding `2·|T|·8 + 2` (`+ 1` when
/// the message is not a whole number of blocks), the tweak, and `X`
/// padded with `0x01 0…` when it is not block aligned.
fn hctr2_hash(h: &[u8; 16], tweak: &[u8], x: &[u8], msg_len: usize) -> [u8; 16] {
    use polyval::universal_hash::{KeyInit as _, UniversalHash as _};
    let mut p = polyval::Polyval::new(GenericArray::from_slice(h));
    let rem = u128::from(msg_len % 16 != 0);
    let first = (tweak.len() as u128 * 8 * 2 + 2 + rem).to_le_bytes();
    p.update_padded(&first);
    p.update_padded(tweak);
    let whole = x.len() / 16 * 16;
    p.update_padded(&x[..whole]);
    if whole < x.len() {
        let mut last = Zeroizing::new([0u8; 16]);
        last[..x.len() - whole].copy_from_slice(&x[whole..]);
        last[x.len() - whole] = 0x01;
        p.update_padded(&last[..]);
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&p.finalize());
    out
}

fn hctr2(key: &[u8], tweak: &[u8], mut data: Vec<u8>, dir: Dir) -> Result<Vec<u8>, CryptoError> {
    if data.len() < 16 {
        return Err(CryptoError::BadLength);
    }
    let aes = Aes::new(key)?;
    let mut h = Zeroizing::new([0u8; 16]);
    aes.enc(&mut h[..]);
    let mut l = Zeroizing::new(1u128.to_le_bytes());
    aes.enc(&mut l[..]);
    let n = data.len();
    let (first, rest) = data.split_at_mut(16);
    let hv = Zeroizing::new(hctr2_hash(&h, tweak, rest, n));
    // MM = M ^ H(T, N) (encrypt) or UU = U ^ H(T, V) (decrypt).
    let mut a = Zeroizing::new([0u8; 16]);
    for i in 0..16 {
        a[i] = first[i] ^ hv[i];
    }
    let mut b = Zeroizing::new(*a);
    match dir {
        Dir::Encrypt => aes.enc(&mut b[..]),
        Dir::Decrypt => aes.dec(&mut b[..]),
    }
    // S = MM ^ UU ^ L; the bulk is XCTR under S.
    let mut s = Zeroizing::new([0u8; 16]);
    for i in 0..16 {
        s[i] = a[i] ^ b[i] ^ l[i];
    }
    xctr_apply(&aes, &s[..], rest);
    let hv2 = Zeroizing::new(hctr2_hash(&h, tweak, rest, n));
    for i in 0..16 {
        first[i] = b[i] ^ hv2[i];
    }
    Ok(data)
}

impl SkcipherImpl for Hctr2Aes {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        ready(hctr2(key, iv, data, dir))
    }
}

// ── Single-block ciphers ───────────────────────────────────────────

/// `aes` (FIPS 197) over the portable block function: `aes-generic`.
struct AesCipher;

struct AesCipherKey(Aes);

impl CipherImpl for AesCipher {
    fn expand(&self, key: &[u8]) -> Result<Box<dyn CipherKey>, CryptoError> {
        Ok(Box::new(AesCipherKey(Aes::new(key)?)))
    }
}

impl CipherKey for AesCipherKey {
    fn encrypt(&self, blocks: &mut [u8]) {
        blocks.chunks_exact_mut(16).for_each(|b| self.0.enc(b));
    }

    fn decrypt(&self, blocks: &mut [u8]) {
        blocks.chunks_exact_mut(16).for_each(|b| self.0.dec(b));
    }
}

/// `des` (FIPS 46-3) over the in-tree table-driven DES:
/// `des-generic`. Weak keys are accepted, as Linux's generic driver
/// does outside FIPS mode without `CRYPTO_TFM_REQ_FORBID_WEAK_KEYS`.
struct DesCipher;

struct DesCipherKey(crate::des::Des);

impl CipherImpl for DesCipher {
    fn expand(&self, key: &[u8]) -> Result<Box<dyn CipherKey>, CryptoError> {
        let k = Zeroizing::new(<[u8; 8]>::try_from(key).map_err(|_| CryptoError::BadKey)?);
        Ok(Box::new(DesCipherKey(crate::des::Des::new(&k))))
    }
}

impl CipherKey for DesCipherKey {
    fn encrypt(&self, blocks: &mut [u8]) {
        for b in blocks.chunks_exact_mut(8) {
            let x = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            b.copy_from_slice(&self.0.encrypt_block(x).to_be_bytes());
        }
    }

    fn decrypt(&self, blocks: &mut [u8]) {
        for b in blocks.chunks_exact_mut(8) {
            let x = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            b.copy_from_slice(&self.0.decrypt_block(x).to_be_bytes());
        }
    }
}

/// `des3_ede` (SP 800-67 TDEA, three keys): `des3_ede-generic`.
struct Des3Cipher;

struct Des3CipherKey(crate::des::Des3Ede);

impl CipherImpl for Des3Cipher {
    fn expand(&self, key: &[u8]) -> Result<Box<dyn CipherKey>, CryptoError> {
        let k = Zeroizing::new(<[u8; 24]>::try_from(key).map_err(|_| CryptoError::BadKey)?);
        Ok(Box::new(Des3CipherKey(crate::des::Des3Ede::new(&k))))
    }
}

impl CipherKey for Des3CipherKey {
    fn encrypt(&self, blocks: &mut [u8]) {
        for b in blocks.chunks_exact_mut(8) {
            if let Ok(blk) = <&mut [u8; 8]>::try_from(b) {
                self.0.encrypt_block(blk);
            }
        }
    }

    fn decrypt(&self, blocks: &mut [u8]) {
        for b in blocks.chunks_exact_mut(8) {
            if let Ok(blk) = <&mut [u8; 8]>::try_from(b) {
                self.0.decrypt_block(blk);
            }
        }
    }
}

/// `cipher_null`: the identity on 1-byte blocks with an empty key, the
/// cipher `ecb(cipher_null)` (IPsec ESP's ENCR_NULL, RFC 2410) is the
/// `ecb` template over. Linux 7.3 registers `ecb(cipher_null)` directly
/// and no `cipher_null` cipher; earlier kernels had both.
struct NullCipher;

impl CipherImpl for NullCipher {
    fn expand(&self, key: &[u8]) -> Result<Box<dyn CipherKey>, CryptoError> {
        if !key.is_empty() {
            return Err(CryptoError::BadKey);
        }
        Ok(Box::new(NullCipher))
    }
}

impl CipherKey for NullCipher {
    fn encrypt(&self, _blocks: &mut [u8]) {}

    fn decrypt(&self, _blocks: &mut [u8]) {}
}

/// `digest_null` (Linux `crypto/crypto_null.c`): an empty digest, any
/// key accepted and ignored; ESP's AUTH_NONE half.
struct DigestNull;

impl HashImpl for DigestNull {
    fn digest(&self, _key: &[u8], _data: Vec<u8>) -> CryptoFuture {
        ready(Ok(Vec::new()))
    }
}

// ── AEADs ──────────────────────────────────────────────────────────

/// Which GCM construction a [`GcmAes`] is.
#[derive(Copy, Clone, PartialEq, Eq)]
enum GcmKind {
    /// `gcm(aes)`: 96-bit nonce, tags of 4, 8 and 12–16 bytes (Linux
    /// `crypto_gcm_setauthsize`).
    Plain,
    /// `rfc4106(gcm(aes))` (IPsec ESP): the key carries a 4-byte salt
    /// after the AES key, the request IV is the 8-byte explicit IV, the
    /// GCM nonce is `salt ‖ IV`; tags of 8, 12 or 16 bytes.
    Rfc4106,
    /// `rfc4543(gcm(aes))` (ENCR_NULL_AUTH_AES_GMAC): keyed and nonced
    /// as RFC 4106, nothing is encrypted, and the tag (16 bytes)
    /// authenticates `AAD ‖ IV ‖ payload` (RFC 4543 §3.2).
    Rfc4543,
}

/// The GCM family (SP 800-38D) over the portable block function and
/// RustCrypto GHASH (constant-time, no secret-indexed table). Not the
/// in-tree `crate::gcm`, which takes CPU fast paths.
///
/// The NARF request carries the associated data and the IV separately:
/// for RFC 4106/4543 the `aad` argument is the ESP header alone
/// (SPI ‖ sequence number), where Linux's request has the IV appended
/// to it. Any AAD length is accepted.
struct GcmAes(GcmKind);

/// `GHASH_H(A ‖ C ‖ len) xor E(K, J0)` (SP 800-38D Algorithm 4 step 5-6).
fn gcm_tag(aes: &Aes, iv: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    use ghash::universal_hash::{KeyInit as _, UniversalHash as _};
    let mut h = Zeroizing::new([0u8; 16]);
    aes.enc(&mut h[..]);
    let mut g = ghash::GHash::new(GenericArray::from_slice(&h[..]));
    g.update_padded(aad);
    g.update_padded(ct);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(aad.len() as u64 * 8).to_be_bytes());
    lens[8..].copy_from_slice(&(ct.len() as u64 * 8).to_be_bytes());
    g.update_padded(&lens);
    let mut s = Zeroizing::new([0u8; 16]);
    s.copy_from_slice(&g.finalize());
    let mut j0 = Zeroizing::new([0u8; 16]);
    j0[..12].copy_from_slice(iv);
    j0[15] = 1;
    aes.enc(&mut j0[..]);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ j0[i];
    }
    tag
}

/// GCTR from `inc32(J0)` (SP 800-38D §6.5): the 32-bit counter wraps
/// without carrying into the nonce.
fn gcm_ctr(aes: &Aes, iv: &[u8; 12], data: &mut [u8]) {
    let mut ks = Zeroizing::new([0u8; 16]);
    for (i, b) in data.chunks_mut(16).enumerate() {
        ks[..12].copy_from_slice(iv);
        ks[12..].copy_from_slice(&(i as u32).wrapping_add(2).to_be_bytes());
        aes.enc(&mut ks[..]);
        b.iter_mut().zip(ks.iter()).for_each(|(x, k)| *x ^= k);
    }
}

/// SP 800-38D §5.2.1.1 bound on the plaintext (2^39 - 256 bits).
const GCM_MAX_TEXT: u64 = (1 << 36) - 32;

fn gcm_generic(
    kind: GcmKind,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    mut data: Vec<u8>,
    tag_len: usize,
    dir: Dir,
) -> Result<Vec<u8>, CryptoError> {
    let mut iv = [0u8; 12];
    let aes = if kind == GcmKind::Plain {
        iv.copy_from_slice(nonce.get(..12).ok_or(CryptoError::BadIv)?);
        Aes::new(key)?
    } else {
        let split = key.len().checked_sub(4).ok_or(CryptoError::BadKey)?;
        iv[..4].copy_from_slice(&key[split..]);
        iv[4..].copy_from_slice(nonce.get(..8).ok_or(CryptoError::BadIv)?);
        Aes::new(&key[..split])?
    };
    let body = match dir {
        Dir::Encrypt => data.len(),
        Dir::Decrypt => data
            .len()
            .checked_sub(tag_len)
            .ok_or(CryptoError::BadLength)?,
    };
    if body as u64 > GCM_MAX_TEXT {
        return Err(CryptoError::BadLength);
    }
    if kind == GcmKind::Rfc4543 {
        let mut ad = Zeroizing::new(Vec::with_capacity(aad.len() + 8 + body));
        ad.extend_from_slice(aad);
        ad.extend_from_slice(&iv[4..]);
        ad.extend_from_slice(&data[..body]);
        let tag = gcm_tag(&aes, &iv, &ad, &[]);
        return match dir {
            Dir::Encrypt => {
                data.extend_from_slice(&tag[..tag_len]);
                Ok(data)
            }
            Dir::Decrypt => {
                if bool::from(tag[..tag_len].ct_eq(&data[body..])) {
                    data.truncate(body);
                    Ok(data)
                } else {
                    Err(CryptoError::Auth)
                }
            }
        };
    }
    match dir {
        Dir::Encrypt => {
            gcm_ctr(&aes, &iv, &mut data);
            let tag = gcm_tag(&aes, &iv, aad, &data);
            data.extend_from_slice(&tag[..tag_len]);
            Ok(data)
        }
        Dir::Decrypt => {
            let tag = gcm_tag(&aes, &iv, aad, &data[..body]);
            if !bool::from(tag[..tag_len].ct_eq(&data[body..])) {
                return Err(CryptoError::Auth);
            }
            data.truncate(body);
            gcm_ctr(&aes, &iv, &mut data);
            Ok(data)
        }
    }
}

impl AeadImpl for GcmAes {
    fn tag_ok(&self, tag_len: usize) -> bool {
        match self.0 {
            GcmKind::Plain => matches!(tag_len, 4 | 8 | 12..=16),
            GcmKind::Rfc4106 => matches!(tag_len, 8 | 12 | 16),
            GcmKind::Rfc4543 => tag_len == 16,
        }
    }

    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: Vec<u8>,
        data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        if !self.tag_ok(tag_len) {
            return ready(Err(CryptoError::BadLength));
        }
        ready(gcm_generic(self.0, key, nonce, &aad, data, tag_len, dir))
    }
}

/// Which CCM construction a [`CcmAes`] is.
#[derive(Copy, Clone, PartialEq, Eq)]
enum CcmKind {
    /// `ccm(aes)` with Linux's 16-byte IV: byte 0 is `L - 1` (1..=7),
    /// bytes 1..16-L the nonce, the counter field ignored; tags of
    /// 4..=16 even bytes (SP 800-38C §A.1).
    Plain,
    /// `rfc4309(ccm(aes))` (IPsec ESP): the key carries a 3-byte salt
    /// after the AES key, the request IV is the 8-byte explicit IV, the
    /// CCM nonce is `salt ‖ IV` (L = 4); tags of 8, 12 or 16 bytes. As
    /// with RFC 4106, `aad` excludes the IV.
    Rfc4309,
}

/// CCM (SP 800-38C) over the portable block function.
struct CcmAes(CcmKind);

/// Streaming CBC-MAC with zero padding at [`CbcMac::pad`].
struct CbcMac<'a> {
    aes: &'a Aes,
    x: Zeroizing<[u8; 16]>,
    used: usize,
}

impl<'a> CbcMac<'a> {
    fn new(aes: &'a Aes) -> Self {
        Self {
            aes,
            x: Zeroizing::new([0u8; 16]),
            used: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (16 - self.used).min(data.len());
            self.x[self.used..self.used + take]
                .iter_mut()
                .zip(&data[..take])
                .for_each(|(a, b)| *a ^= b);
            self.used += take;
            data = &data[take..];
            if self.used == 16 {
                self.aes.enc(&mut self.x[..]);
                self.used = 0;
            }
        }
    }

    /// Close a partial block with zeros (a no-op when aligned).
    fn pad(&mut self) {
        if self.used != 0 {
            self.aes.enc(&mut self.x[..]);
            self.used = 0;
        }
    }
}

/// Linux's CCM IV (`iv[0] = L - 1`) checked, with the counter field
/// cleared: the counter block `A_0`.
fn ccm_ctr0(iv: &[u8]) -> Result<([u8; 16], usize), CryptoError> {
    let mut a = [0u8; 16];
    a.copy_from_slice(iv.get(..16).ok_or(CryptoError::BadIv)?);
    if !(1..=7).contains(&a[0]) {
        return Err(CryptoError::BadIv);
    }
    let l = usize::from(a[0]) + 1;
    a[16 - l..].fill(0);
    Ok((a, l))
}

/// The CCM MAC `T` (SP 800-38C §6.1 steps 1-4) over `msg`.
fn ccm_mac(
    aes: &Aes,
    ctr0: &[u8; 16],
    l: usize,
    aad: &[u8],
    msg: &[u8],
    tag_len: usize,
) -> [u8; 16] {
    let mut b0 = Zeroizing::new(*ctr0);
    b0[0] |= (u8::from(!aad.is_empty()) << 6) | (((tag_len as u8 - 2) / 2) << 3);
    b0[16 - l..].copy_from_slice(&(msg.len() as u64).to_be_bytes()[8 - l..]);
    let mut mac = CbcMac::new(aes);
    mac.update(&b0[..]);
    if !aad.is_empty() {
        let a = aad.len() as u64;
        if a < 0xff00 {
            mac.update(&(a as u16).to_be_bytes());
        } else if a <= u64::from(u32::MAX) {
            mac.update(&[0xff, 0xfe]);
            mac.update(&(a as u32).to_be_bytes());
        } else {
            mac.update(&[0xff, 0xff]);
            mac.update(&a.to_be_bytes());
        }
        mac.update(aad);
        mac.pad();
    }
    mac.update(msg);
    mac.pad();
    *mac.x
}

/// CTR with `A_i = A_0 + i` for `i >= 1` (SP 800-38C §6.1 step 5); the
/// message length check keeps the counter inside its `L`-byte field.
fn ccm_ctr(aes: &Aes, ctr0: &[u8; 16], data: &mut [u8]) {
    let base = u64::from_be_bytes([
        ctr0[8], ctr0[9], ctr0[10], ctr0[11], ctr0[12], ctr0[13], ctr0[14], ctr0[15],
    ]);
    let mut ks = Zeroizing::new([0u8; 16]);
    for (i, b) in data.chunks_mut(16).enumerate() {
        ks[..8].copy_from_slice(&ctr0[..8]);
        ks[8..].copy_from_slice(&base.wrapping_add(i as u64 + 1).to_be_bytes());
        aes.enc(&mut ks[..]);
        b.iter_mut().zip(ks.iter()).for_each(|(x, k)| *x ^= k);
    }
}

fn ccm_generic(
    kind: CcmKind,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    mut data: Vec<u8>,
    tag_len: usize,
    dir: Dir,
) -> Result<Vec<u8>, CryptoError> {
    let (aes, ctr0, l) = match kind {
        CcmKind::Plain => {
            let (c, l) = ccm_ctr0(nonce)?;
            (Aes::new(key)?, c, l)
        }
        CcmKind::Rfc4309 => {
            let split = key.len().checked_sub(3).ok_or(CryptoError::BadKey)?;
            let mut iv = [0u8; 16];
            iv[0] = 3;
            iv[1..4].copy_from_slice(&key[split..]);
            iv[4..12].copy_from_slice(nonce.get(..8).ok_or(CryptoError::BadIv)?);
            let (c, l) = ccm_ctr0(&iv)?;
            (Aes::new(&key[..split])?, c, l)
        }
    };
    let body = match dir {
        Dir::Encrypt => data.len(),
        Dir::Decrypt => data
            .len()
            .checked_sub(tag_len)
            .ok_or(CryptoError::BadLength)?,
    };
    if l < 8 && (body as u64) >> (8 * l) != 0 {
        return Err(CryptoError::BadLength);
    }
    let mut s0 = Zeroizing::new(ctr0);
    aes.enc(&mut s0[..]);
    match dir {
        Dir::Encrypt => {
            let t = Zeroizing::new(ccm_mac(&aes, &ctr0, l, aad, &data, tag_len));
            ccm_ctr(&aes, &ctr0, &mut data);
            data.extend((0..tag_len).map(|i| t[i] ^ s0[i]));
            Ok(data)
        }
        Dir::Decrypt => {
            let mut plain = Zeroizing::new(data[..body].to_vec());
            ccm_ctr(&aes, &ctr0, &mut plain);
            let t = Zeroizing::new(ccm_mac(&aes, &ctr0, l, aad, &plain, tag_len));
            let mut want = Zeroizing::new([0u8; 16]);
            for i in 0..16 {
                want[i] = t[i] ^ s0[i];
            }
            if !bool::from(want[..tag_len].ct_eq(&data[body..])) {
                return Err(CryptoError::Auth);
            }
            data.truncate(body);
            data.copy_from_slice(&plain);
            Ok(data)
        }
    }
}

impl AeadImpl for CcmAes {
    fn tag_ok(&self, tag_len: usize) -> bool {
        match self.0 {
            CcmKind::Plain => matches!(tag_len, 4 | 6 | 8 | 10 | 12 | 14 | 16),
            CcmKind::Rfc4309 => matches!(tag_len, 8 | 12 | 16),
        }
    }

    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: Vec<u8>,
        data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        if !self.tag_ok(tag_len) {
            return ready(Err(CryptoError::BadLength));
        }
        ready(ccm_generic(self.0, key, nonce, &aad, data, tag_len, dir))
    }
}

/// `rfc7539(chacha20,poly1305)`: 256-bit key, 96-bit nonce, 16-byte
/// tag (RFC 8439 §2.8), over the in-tree implementation's portable path.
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
                    let tag = crate::aead::chacha20_poly1305_seal_portable(k, n, &aad, &mut data);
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
                    if crate::aead::chacha20_poly1305_open_portable(k, n, &aad, &mut data, tag) {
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

// ── ChaCha, Adiantum ───────────────────────────────────────────────

#[derive(Clone, Copy)]
enum ChaMode {
    /// `chacha20`: 16-byte IV (counter ‖ nonce).
    Chacha,
    /// `xchacha20`, `xchacha12`: 32-byte IV.
    XChacha,
    /// `adiantum(xchacha*,aes)`: 32-byte tweak.
    Adiantum,
}

/// The ChaCha family (Linux `crypto/chacha.c`, `crypto/adiantum.c`) on
/// the portable keystream.
struct Chacha {
    mode: ChaMode,
    rounds: u32,
}

impl SkcipherImpl for Chacha {
    fn crypt(&self, key: &[u8], iv: &[u8], mut data: Vec<u8>, dir: Dir) -> CryptoFuture {
        use crate::xchacha::{chacha_with, stream_xor_portable, xchacha_with};
        let r = (|| {
            let k: &[u8; 32] = key.try_into().map_err(|_| CryptoError::BadKey)?;
            match self.mode {
                ChaMode::Chacha => {
                    let v: &[u8; 16] = iv.try_into().map_err(|_| CryptoError::BadIv)?;
                    chacha_with(k, v, self.rounds, &mut data, stream_xor_portable);
                }
                ChaMode::XChacha => {
                    let v: &[u8; 32] = iv.try_into().map_err(|_| CryptoError::BadIv)?;
                    xchacha_with(k, v, self.rounds, &mut data, stream_xor_portable);
                }
                ChaMode::Adiantum => {
                    let v: &[u8; 32] = iv.try_into().map_err(|_| CryptoError::BadIv)?;
                    crate::adiantum::crypt_with(
                        k,
                        v,
                        &mut data,
                        self.rounds,
                        dir == Dir::Encrypt,
                        &crate::adiantum::PORTABLE,
                    )
                    .map_err(|_| CryptoError::BadLength)?;
                }
            }
            Ok(data)
        })();
        ready(r)
    }
}

// ── CRC ────────────────────────────────────────────────────────────

/// `crc32c` / `crc32` (Linux `crypto/crc32c.c`, `crypto/crc32.c`): an
/// optional 4-byte little-endian key is the seed (`crc32c` defaults to
/// `~0` and inverts the result, `crc32` defaults to 0 and is raw); the
/// digest is little-endian. `update` is the raw running CRC; the
/// generics pass a table implementation, never a dispatching one.
pub(crate) struct Crc {
    pub(crate) castagnoli: bool,
    pub(crate) update: fn(u32, &[u8]) -> u32,
}

impl HashImpl for Crc {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let seed = match key {
            [a, b, c, d] => u32::from_le_bytes([*a, *b, *c, *d]),
            [] if self.castagnoli => !0,
            [] => 0,
            _ => return ready(Err(CryptoError::BadKey)),
        };
        let mut crc = (self.update)(seed, &data);
        if self.castagnoli {
            crc = !crc;
        }
        ready(Ok(crc.to_le_bytes().to_vec()))
    }
}

// ── NHPoly1305 ─────────────────────────────────────────────────────

/// `nhpoly1305` (Linux `crypto/nhpoly1305.c` up to v6.17, which v6.18
/// folded into Adiantum): the key is Poly1305's 16-byte `r` and then the
/// 1072-byte NH key, the digest Poly1305 without `s`. The generic runs
/// on [`crate::adiantum::PORTABLE`].
pub(crate) struct NhPoly1305 {
    pub(crate) ops: &'static crate::adiantum::Ops,
}

impl HashImpl for NhPoly1305 {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        ready(
            crate::adiantum::nhpoly1305_with(key, &data, self.ops)
                .map(|d| d.to_vec())
                .ok_or(CryptoError::BadKey),
        )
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

/// The 32-byte digest input of P-256 ECDSA for a digest of any length
/// (FIPS 186-5 `bits2int`, as Linux `ecdsa_verify` takes it): the
/// leftmost 32 bytes of a longer one, a shorter one as an integer.
pub(super) fn p256_digest(msg: &[u8]) -> [u8; 32] {
    let mut d = [0u8; 32];
    let take = msg.len().min(32);
    d[32 - take..].copy_from_slice(&msg[..take]);
    d
}

/// ECDSA over P-256 (Linux `ecdsa-nist-p256`) on a digest of any
/// length ([`p256_digest`]). Private key: the 32-byte big-endian
/// scalar. Public key: the 65-byte uncompressed SEC1 point. Signature:
/// `r ‖ s`, 32 bytes each (IEEE P1363). Signing is RFC 6979
/// deterministic (its nonce derivation keyed with HMAC-SHA-256 whatever
/// the digest) and needs the crate's `ecdsa-sign` feature.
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
        if !ctx.is_empty() {
            return ready(Err(CryptoError::BadLength));
        }
        #[cfg(feature = "ecdsa-sign")]
        {
            let Ok(d) = <[u8; 32]>::try_from(sk) else {
                return ready(Err(CryptoError::BadKey));
            };
            match crate::p256::ecdsa::sign_p256(&d, &p256_digest(&msg)) {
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
            let _ = (sk, msg);
            ready(Err(CryptoError::NotFound))
        }
    }

    fn verify(&self, pk: &[u8], msg: Vec<u8>, ctx: &[u8], sig: Vec<u8>) -> CryptoFuture {
        if !ctx.is_empty() {
            return ready(Err(CryptoError::BadLength));
        }
        if sig.len() != 64 {
            return ready(Err(CryptoError::Auth));
        }
        let digest = p256_digest(&msg);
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
        _ => return crate::mldsa::api::sig_kat(name),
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
    let mut v = vec![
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
                aes_keys,
            ),
            Imp::Hash(Arc::new(CmacAes)),
        ),
        (
            info(
                "xcbc(aes)",
                "xcbc-aes-generic",
                Kind::Hash,
                16,
                16,
                0,
                &[16],
            ),
            Imp::Hash(Arc::new(XcbcAes)),
        ),
        (
            info(
                "cbcmac(aes)",
                "cbcmac-aes-generic",
                Kind::Hash,
                16,
                16,
                0,
                aes_keys,
            ),
            Imp::Hash(Arc::new(CbcmacAes)),
        ),
        (
            info("ghash", "ghash-generic", Kind::Hash, 16, 16, 0, &[16]),
            Imp::Hash(Arc::new(Ghash)),
        ),
        (
            info("aes", "aes-generic", Kind::Cipher, 16, 0, 0, aes_keys),
            Imp::Cipher(Arc::new(AesCipher)),
        ),
        (
            info("des", "des-generic", Kind::Cipher, 8, 0, 0, &[8]),
            Imp::Cipher(Arc::new(DesCipher)),
        ),
        (
            info("des3_ede", "des3_ede-generic", Kind::Cipher, 8, 0, 0, &[24]),
            Imp::Cipher(Arc::new(Des3Cipher)),
        ),
        (
            info(
                "cipher_null",
                "cipher_null-generic",
                Kind::Cipher,
                1,
                0,
                0,
                &[0],
            ),
            Imp::Cipher(Arc::new(NullCipher)),
        ),
        (
            info(
                "digest_null",
                "digest_null-generic",
                Kind::Hash,
                1,
                0,
                0,
                &[],
            ),
            Imp::Hash(Arc::new(DigestNull)),
        ),
        (
            info("polyval", "polyval-generic", Kind::Hash, 16, 16, 0, &[16]),
            Imp::Hash(Arc::new(Polyval)),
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
                "xctr(aes)",
                "xctr-aes-generic",
                Kind::Skcipher,
                1,
                0,
                16,
                aes_keys,
            ),
            Imp::Skcipher(Arc::new(XctrAes)),
        ),
        (
            info(
                "cts(cbc(aes))",
                "cts-cbc-aes-generic",
                Kind::Skcipher,
                16,
                0,
                16,
                aes_keys,
            ),
            Imp::Skcipher(Arc::new(CtsCbcAes)),
        ),
        (
            info(
                "hctr2(aes)",
                "hctr2-aes-generic",
                Kind::Skcipher,
                16,
                0,
                32,
                aes_keys,
            ),
            Imp::Skcipher(Arc::new(Hctr2Aes)),
        ),
        (
            info(
                "essiv(cbc(aes),sha256)",
                "essiv-cbc-aes-sha256-generic",
                Kind::Skcipher,
                16,
                0,
                16,
                aes_keys,
            ),
            Imp::Skcipher(Arc::new(EssivCbcAes)),
        ),
        (
            info(
                "gcm(aes)",
                "gcm-aes-generic",
                Kind::Aead,
                1,
                16,
                12,
                aes_keys,
            ),
            Imp::Aead(Arc::new(GcmAes(GcmKind::Plain))),
        ),
        (
            info(
                "rfc4106(gcm(aes))",
                "rfc4106-gcm-aes-generic",
                Kind::Aead,
                1,
                16,
                8,
                &[20, 28, 36],
            ),
            Imp::Aead(Arc::new(GcmAes(GcmKind::Rfc4106))),
        ),
        (
            info(
                "rfc4543(gcm(aes))",
                "rfc4543-gcm-aes-generic",
                Kind::Aead,
                1,
                16,
                8,
                &[20, 28, 36],
            ),
            Imp::Aead(Arc::new(GcmAes(GcmKind::Rfc4543))),
        ),
        (
            info(
                "ccm(aes)",
                "ccm-aes-generic",
                Kind::Aead,
                1,
                16,
                16,
                aes_keys,
            ),
            Imp::Aead(Arc::new(CcmAes(CcmKind::Plain))),
        ),
        (
            info(
                "rfc4309(ccm(aes))",
                "rfc4309-ccm-aes-generic",
                Kind::Aead,
                1,
                16,
                8,
                &[19, 27, 35],
            ),
            Imp::Aead(Arc::new(CcmAes(CcmKind::Rfc4309))),
        ),
        (
            info(
                "chacha20",
                "chacha20-generic",
                Kind::Skcipher,
                1,
                0,
                16,
                &[32],
            ),
            Imp::Skcipher(Arc::new(Chacha {
                mode: ChaMode::Chacha,
                rounds: 20,
            })),
        ),
        (
            info(
                "xchacha20",
                "xchacha20-generic",
                Kind::Skcipher,
                1,
                0,
                32,
                &[32],
            ),
            Imp::Skcipher(Arc::new(Chacha {
                mode: ChaMode::XChacha,
                rounds: 20,
            })),
        ),
        (
            info(
                "xchacha12",
                "xchacha12-generic",
                Kind::Skcipher,
                1,
                0,
                32,
                &[32],
            ),
            Imp::Skcipher(Arc::new(Chacha {
                mode: ChaMode::XChacha,
                rounds: 12,
            })),
        ),
        (
            info(
                "adiantum(xchacha12,aes)",
                "adiantum(xchacha12-generic,aes-generic)",
                Kind::Skcipher,
                16,
                0,
                32,
                &[32],
            ),
            Imp::Skcipher(Arc::new(Chacha {
                mode: ChaMode::Adiantum,
                rounds: 12,
            })),
        ),
        (
            info(
                "adiantum(xchacha20,aes)",
                "adiantum(xchacha20-generic,aes-generic)",
                Kind::Skcipher,
                16,
                0,
                32,
                &[32],
            ),
            Imp::Skcipher(Arc::new(Chacha {
                mode: ChaMode::Adiantum,
                rounds: 20,
            })),
        ),
        (
            info("crc32c", "crc32c-generic", Kind::Hash, 1, 4, 0, &[0, 4]),
            Imp::Hash(Arc::new(Crc {
                castagnoli: true,
                update: narf_lib::crc32c::crc32c_portable,
            })),
        ),
        (
            info("crc32", "crc32-generic", Kind::Hash, 1, 4, 0, &[0, 4]),
            Imp::Hash(Arc::new(Crc {
                castagnoli: false,
                update: narf_lib::crc32::crc32_le_portable,
            })),
        ),
        (
            info(
                "nhpoly1305",
                "nhpoly1305-generic",
                Kind::Hash,
                16,
                crate::adiantum::NHPOLY1305_DIGEST_LEN,
                0,
                &[crate::adiantum::NHPOLY1305_KEY_LEN],
            ),
            Imp::Hash(Arc::new(NhPoly1305 {
                ops: &crate::adiantum::PORTABLE,
            })),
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
    ];
    // BLAKE2b / BLAKE2s (`crate::blake2`).
    v.extend(crate::blake2::api::algorithms());
    v
}

/// Register the generic set (idempotent: already-registered driver
/// names are skipped). Returns the driver names that failed their
/// self-test, which should be none.
pub fn register_all() -> Vec<String> {
    let mut failed = Vec::new();
    for (info, imp) in algorithms()
        .into_iter()
        .chain(kem_algorithms())
        .chain(crate::mldsa::api::algorithms())
        .chain(super::asym::algorithms())
    {
        let driver = info.driver.clone();
        if let Err(CryptoError::SelfTest) = super::register(info, imp) {
            failed.push(driver);
        }
    }
    failed
}

/// Generic implementations registered on the first lookup of their
/// name or driver name rather than at boot (SLH-DSA, whose self-tests
/// are slow): the analogue of a module `crypto_larval_lookup` loads.
pub(super) fn on_demand(name: &str, kind: Kind) -> Option<(AlgInfo, Imp)> {
    match kind {
        Kind::Sig => crate::slhdsa::api::on_demand(name),
        _ => None,
    }
}

/// The KEMs and key agreements that carry their own registrations and
/// vectors in their modules: ML-KEM, X25519 and the hybrids.
fn kem_algorithms() -> Vec<(AlgInfo, Imp)> {
    let mut v = crate::mlkem::api::algorithms();
    v.extend(crate::x25519::api::algorithms());
    v.extend(crate::hybrid::api::algorithms());
    v
}

#[cfg(test)]
mod host_tests {
    extern crate std;

    /// Every generic implementation passes its known-answer vectors.
    #[test]
    fn generic_set_passes_vectors() {
        for (info, imp) in super::algorithms()
            .into_iter()
            .chain(super::kem_algorithms())
        {
            assert!(
                super::super::testmgr::run(&info, &imp),
                "{} failed its vectors",
                info.driver
            );
        }
    }
}
