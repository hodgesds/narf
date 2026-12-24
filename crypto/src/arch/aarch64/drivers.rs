// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/arm64/crypto/aes-glue.c,
// arch/arm64/crypto/aes-glue-neon.c,
// arch/arm64/crypto/aes-neonbs-glue.c, arch/arm64/crypto/ghash-ce-glue.c,
// arch/arm64/crypto/aes-ce-ccm-glue.c, crypto/chacha.c, crypto/adiantum.c,
// crypto/rfc4106 (crypto/gcm.c), crypto/ccm.c, crypto/crc32c.c,
// crypto/crc32.c, lib/crypto/arm64/gf128hash.h,
// lib/crypto/arm64/sha256.h, lib/crypto/arm64/sha512.h (driver names,
// priorities, key and IV layouts).
// Linux kernel credits: see LICENSES.md.

//! The aarch64 crypto-API drivers.
//!
//! Names follow Linux's arm64 glue: `*-aes-ce` (Crypto Extensions),
//! `*-aes-neonbs` (bit-sliced NEON, for cores without them), `*-aes-neon`
//! (the register-lookup NEON cipher: the modes and MACs `aes-glue.c`
//! builds as `aes-neon-blk` beside the bit-sliced set),
//! `gcm-aes-ce`, `ccm-aes-ce`, `sha*-ce`, `*chacha*-neon`, and the SHA-2
//! code for cores without the extensions under the names Linux gave it
//! before that code moved into `lib/crypto` (`sha256-arm64-neon`,
//! `sha256-arm64`, `sha512-arm64` and their truncated twins). Algorithms
//! Linux 7.3 builds as templates over these (`rfc4543`, `rfc4309`,
//! `hctr2`, `adiantum`) carry the template's driver name over ours.
//! Without FEAT_PMULL that includes GCM: `gcm_base(ctr-aes-neonbs,
//! ghash-lib)` and its `rfc4106` / `rfc4543` wrappers, with GHASH on
//! the 8-bit multiplier, which is also the `ghash-neon` hash (the name
//! earlier Linux gave it, beside `ghash-ce`).
//!
//! Every driver runs its engine directly (not through the library
//! dispatch), so the fuzz against the generic set compares this code
//! with the portable code even while a test masks the library paths.
//!
//! Priorities: Crypto Extensions and NEON-only algorithms at
//! [`PRIORITY_CPU`] (ESSIV one above, as Linux), the bit-sliced AES
//! modes 50 below and the `*-aes-neon` ones 100 below (Linux: 300, 250,
//! 200), so the Crypto Extensions win where both exist. Like Linux's
//! `module_init` for those modules, the NEON AES drivers register on
//! every core. The SHA-2 fallbacks follow the same mapping (Linux 150
//! and 125 under the extensions' 200: 50 and 75 below) and also
//! register on every core.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use zeroize::{Zeroize, Zeroizing};

use crate::api::{
    ready, AeadImpl, AlgInfo, CipherImpl, CipherKey, CryptoError, CryptoFuture, Dir, HashImpl, Imp,
    Kind, SkcipherImpl, PRIORITY_CPU,
};
use crate::arch::register_cpu;

use super::ghash_ce::Gf;
use super::modes::{self, BlockCipher, ModeError};
use super::{chacha_neon, cpu, ghash_ce, nh_neon, sha2_arm64, sha_ce, Engine};

/// The bit-sliced drivers' priority.
pub(crate) const PRIORITY_NEONBS: u32 = PRIORITY_CPU - 50;
/// The `*-aes-neon` drivers' priority (Linux `aes-glue.c`: 200 against
/// the Crypto Extensions' 300).
pub(crate) const PRIORITY_NEON: u32 = PRIORITY_CPU - 100;

#[allow(clippy::too_many_arguments)]
fn info(
    name: &str,
    driver: &str,
    priority: u32,
    kind: Kind,
    block: usize,
    out: usize,
    iv: usize,
    keys: &[usize],
) -> AlgInfo {
    AlgInfo {
        name: String::from(name),
        driver: String::from(driver),
        priority,
        kind,
        block_size: block,
        out_size: out,
        iv_size: iv,
        key_sizes: keys.to_vec(),
        offload: false,
    }
}

fn mode_err(e: ModeError) -> CryptoError {
    match e {
        ModeError::Length => CryptoError::BadLength,
        ModeError::Iv => CryptoError::BadIv,
    }
}

fn iv16(iv: &[u8]) -> Result<Zeroizing<[u8; 16]>, CryptoError> {
    let a: [u8; 16] = iv.try_into().map_err(|_| CryptoError::BadIv)?;
    Ok(Zeroizing::new(a))
}

const AES_KEYS: &[usize] = &[16, 24, 32];

// ── AES skciphers ──────────────────────────────────────────────────

/// Which AES engine a driver runs on.
#[derive(Clone, Copy)]
enum Eng {
    Ce,
    Bs,
    Neon,
}

impl Eng {
    fn make(self, key: &[u8], decrypt: bool) -> Result<Engine, CryptoError> {
        match self {
            Eng::Ce => Engine::ce(key, decrypt),
            Eng::Bs => Engine::bs(key),
            Eng::Neon => Engine::neon(key),
        }
        .ok_or(CryptoError::BadKey)
    }
}

#[derive(Clone, Copy)]
enum SkMode {
    Ecb,
    Cbc,
    Ctr,
    Xctr,
    Xts,
    Cts,
    Essiv,
    Hctr2,
}

struct AesSk {
    mode: SkMode,
    eng: Eng,
}

/// `aes-ce`: the Crypto Extensions block function as a single-block
/// cipher, what the mode templates build on.
struct CeCipher;

struct CeCipherKey(Engine);

impl CipherImpl for CeCipher {
    fn expand(&self, key: &[u8]) -> Result<alloc::boxed::Box<dyn CipherKey>, CryptoError> {
        let e = Engine::ce(key, true).ok_or(CryptoError::BadKey)?;
        Ok(alloc::boxed::Box::new(CeCipherKey(e)))
    }
}

impl CipherKey for CeCipherKey {
    fn encrypt(&self, blocks: &mut [u8]) {
        self.0.encrypt_blocks(blocks);
    }

    fn decrypt(&self, blocks: &mut [u8]) {
        self.0.decrypt_blocks(blocks);
    }
}

impl SkcipherImpl for AesSk {
    fn crypt(&self, key: &[u8], iv: &[u8], mut data: Vec<u8>, dir: Dir) -> CryptoFuture {
        ready(sk_crypt(self.mode, self.eng, key, iv, &mut data, dir == Dir::Decrypt).map(|()| data))
    }
}

fn whole_blocks(data: &[u8]) -> Result<(), CryptoError> {
    if data.len() % 16 == 0 {
        Ok(())
    } else {
        Err(CryptoError::BadLength)
    }
}

fn sk_crypt(
    mode: SkMode,
    eng: Eng,
    key: &[u8],
    iv: &[u8],
    data: &mut [u8],
    dec: bool,
) -> Result<(), CryptoError> {
    match mode {
        SkMode::Ecb => {
            whole_blocks(data)?;
            let c = eng.make(key, dec)?;
            if dec {
                c.decrypt_blocks(data);
            } else {
                c.encrypt_blocks(data);
            }
        }
        SkMode::Cbc => {
            whole_blocks(data)?;
            let mut v = iv16(iv)?;
            let c = eng.make(key, dec)?;
            if dec {
                c.cbc_decrypt(&mut v, data);
            } else {
                c.cbc_encrypt(&mut v, data);
            }
        }
        SkMode::Ctr => {
            let mut ctr = iv16(iv)?;
            eng.make(key, false)?.ctr128(&mut ctr, data);
        }
        SkMode::Xctr => {
            let v = iv16(iv)?;
            let c = eng.make(key, false)?;
            let whole = data.len() & !15;
            let (head, tail) = data.split_at_mut(whole);
            let mut i = 1u64;
            c.xctr_blocks(&v, &mut i, head);
            if !tail.is_empty() {
                let mut b = Zeroizing::new([0u8; 16]);
                b[..tail.len()].copy_from_slice(tail);
                c.xctr_blocks(&v, &mut i, &mut b[..]);
                let n = tail.len();
                tail.copy_from_slice(&b[..n]);
            }
        }
        SkMode::Xts => {
            let v = iv16(iv)?;
            let h = key.len() / 2;
            let k1 = eng.make(&key[..h], dec)?;
            let k2 = eng.make(&key[h..], false)?;
            modes::xts(&k1, &k2, &v, data, dec).map_err(mode_err)?;
        }
        SkMode::Cts => {
            let v = iv16(iv)?;
            modes::cts_cbc(&eng.make(key, dec)?, &v, data, dec).map_err(mode_err)?;
        }
        SkMode::Essiv => {
            whole_blocks(data)?;
            let v = iv16(iv)?;
            let mut v2 =
                modes::essiv_iv(key, &v, |k| eng.make(k, false).ok()).ok_or(CryptoError::BadKey)?;
            let c = eng.make(key, dec)?;
            if dec {
                c.cbc_decrypt(&mut v2, data);
            } else {
                c.cbc_encrypt(&mut v2, data);
            }
        }
        SkMode::Hctr2 => {
            let t: [u8; modes::HCTR2_TWEAK] = iv.try_into().map_err(|_| CryptoError::BadIv)?;
            let t = Zeroizing::new(t);
            modes::hctr2(&eng.make(key, true)?, &t, data, dec).map_err(mode_err)?;
        }
    }
    Ok(())
}

// ── MACs, GHASH, POLYVAL ───────────────────────────────────────────

#[derive(Clone, Copy)]
enum MacMode {
    Cmac,
    Xcbc,
    Cbcmac,
}

struct AesMac {
    mode: MacMode,
    eng: Eng,
}

impl HashImpl for AesMac {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let r = (|| {
            let c = self.eng.make(key, false)?;
            let t = match self.mode {
                MacMode::Cmac => modes::cmac(&c, &data),
                MacMode::Cbcmac => modes::cbcmac(&c, &data),
                MacMode::Xcbc => modes::xcbc(&c, |k| self.eng.make(k, false).ok(), &data)
                    .ok_or(CryptoError::BadKey)?,
            };
            Ok(t.to_vec())
        })();
        ready(r)
    }
}

/// `ghash` / `polyval` (Linux `ghash-ce`, `polyval-ce`, `ghash-neon`):
/// the key is `H`, a partial last block is zero-padded, no length block.
struct Universal {
    polyval: bool,
    gf: Gf,
}

impl HashImpl for Universal {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let r = (|| {
            let h = iv16(key).map_err(|_| CryptoError::BadKey)?;
            let k = if self.polyval {
                ghash_ce::Key::polyval_on(&h, self.gf)
            } else {
                ghash_ce::Key::ghash_on(&h, self.gf)
            };
            let mut g = ghash_ce::Hasher::new(&k);
            g.update(&data);
            Ok(g.finish().to_vec())
        })();
        ready(r)
    }
}

// ── SHA ────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
enum ShaAlg {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

/// Which SHA code a driver runs.
#[derive(Clone, Copy)]
enum ShaEng {
    /// The SHA-1 / SHA-2 / SHA-512 extensions.
    Ce,
    /// SHA-256 with the message schedule on NEON.
    Neon,
    /// The integer unit alone.
    Scalar,
}

impl ShaEng {
    fn sha256(self, s: &mut [u32; 8], b: &[u8]) {
        match self {
            ShaEng::Ce => sha_ce::sha256_blocks(s, b),
            ShaEng::Neon => sha2_arm64::sha256_blocks_neon(s, b),
            ShaEng::Scalar => sha2_arm64::sha256_blocks_scalar(s, b),
        }
    }

    fn sha512(self, s: &mut [u64; 8], b: &[u8]) {
        match self {
            ShaEng::Ce => sha_ce::sha512_blocks(s, b),
            ShaEng::Neon | ShaEng::Scalar => sha2_arm64::sha512_blocks_scalar(s, b),
        }
    }
}

struct Sha {
    alg: ShaAlg,
    eng: ShaEng,
}

/// Merkle–Damgård finish: whole blocks from `data` go to `blocks`, the
/// tail with `0x80`, zeros and the bit length (`len_bytes` wide,
/// big-endian) to one or two more.
fn md_pad(data: &[u8], block: usize, len_bytes: usize, mut blocks: impl FnMut(&[u8])) {
    let whole = data.len() - data.len() % block;
    blocks(&data[..whole]);
    let rest = &data[whole..];
    let mut tail = [0u8; 256];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let n = if rest.len() + 1 + len_bytes <= block {
        block
    } else {
        2 * block
    };
    let bits = (data.len() as u128) * 8;
    let be = bits.to_be_bytes();
    tail[n - len_bytes..n].copy_from_slice(&be[16 - len_bytes..]);
    blocks(&tail[..n]);
    tail.zeroize();
}

impl HashImpl for Sha {
    fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let out = match self.alg {
            ShaAlg::Sha1 => {
                let mut s = [
                    0x6745_2301,
                    0xefcd_ab89,
                    0x98ba_dcfe,
                    0x1032_5476,
                    0xc3d2_e1f0,
                ];
                md_pad(&data, 64, 8, |b| sha_ce::sha1_blocks(&mut s, b));
                s.iter().flat_map(|w| w.to_be_bytes()).collect()
            }
            ShaAlg::Sha224 | ShaAlg::Sha256 => {
                let (mut s, n) = if matches!(self.alg, ShaAlg::Sha224) {
                    (
                        [
                            0xc105_9ed8,
                            0x367c_d507,
                            0x3070_dd17,
                            0xf70e_5939,
                            0xffc0_0b31,
                            0x6858_1511,
                            0x64f9_8fa7,
                            0xbefa_4fa4,
                        ],
                        28,
                    )
                } else {
                    (
                        [
                            0x6a09_e667,
                            0xbb67_ae85,
                            0x3c6e_f372,
                            0xa54f_f53a,
                            0x510e_527f,
                            0x9b05_688c,
                            0x1f83_d9ab,
                            0x5be0_cd19,
                        ],
                        32,
                    )
                };
                md_pad(&data, 64, 8, |b| self.eng.sha256(&mut s, b));
                let mut v: Vec<u8> = s.iter().flat_map(|w| w.to_be_bytes()).collect();
                v.truncate(n);
                v
            }
            ShaAlg::Sha384 | ShaAlg::Sha512 => {
                let (mut s, n) = if matches!(self.alg, ShaAlg::Sha384) {
                    (
                        [
                            0xcbbb_9d5d_c105_9ed8,
                            0x629a_292a_367c_d507,
                            0x9159_015a_3070_dd17,
                            0x152f_ecd8_f70e_5939,
                            0x6733_2667_ffc0_0b31,
                            0x8eb4_4a87_6858_1511,
                            0xdb0c_2e0d_64f9_8fa7,
                            0x47b5_481d_befa_4fa4,
                        ],
                        48,
                    )
                } else {
                    (
                        [
                            0x6a09_e667_f3bc_c908,
                            0xbb67_ae85_84ca_a73b,
                            0x3c6e_f372_fe94_f82b,
                            0xa54f_f53a_5f1d_36f1,
                            0x510e_527f_ade6_82d1,
                            0x9b05_688c_2b3e_6c1f,
                            0x1f83_d9ab_fb41_bd6b,
                            0x5be0_cd19_137e_2179,
                        ],
                        64,
                    )
                };
                md_pad(&data, 128, 16, |b| self.eng.sha512(&mut s, b));
                let mut v: Vec<u8> = s.iter().flat_map(|w| w.to_be_bytes()).collect();
                v.truncate(n);
                v
            }
        };
        ready(Ok(out))
    }
}

/// SHA-3 (FIPS 202) with `N`-byte output on the SHA-3 extension.
struct Sha3Ce<const N: usize>;

impl<const N: usize> HashImpl for Sha3Ce<N> {
    fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let rate = 200 - 2 * N;
        let mut a = [0u64; 25];
        let absorb = |a: &mut [u64; 25], blk: &[u8]| {
            for (lane, c) in a.iter_mut().zip(blk.chunks_exact(8)) {
                *lane ^= u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
            }
            sha_ce::keccak_f1600_ce(a);
        };
        let mut chunks = data.chunks_exact(rate);
        for c in &mut chunks {
            absorb(&mut a, c);
        }
        let rest = chunks.remainder();
        let mut last = [0u8; 168];
        last[..rest.len()].copy_from_slice(rest);
        last[rest.len()] ^= 0x06;
        last[rate - 1] ^= 0x80;
        absorb(&mut a, &last[..rate]);
        let out: Vec<u8> = a.iter().flat_map(|l| l.to_le_bytes()).take(N).collect();
        a.zeroize();
        ready(Ok(out))
    }
}

// ── AEADs ──────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
enum AeadMode {
    /// `gcm(aes)`: 12-byte nonce.
    Gcm,
    /// `rfc4106(gcm(aes))`: key ‖ 4-byte salt, 8-byte IV.
    Rfc4106,
    /// `rfc4543(gcm(aes))`: GMAC over AAD ‖ IV ‖ data, data in the clear.
    Rfc4543,
    /// `ccm(aes)`: 16-byte Linux CCM IV (`iv[0] = L − 1`).
    Ccm,
    /// `rfc4309(ccm(aes))`: key ‖ 3-byte salt, 8-byte IV, `L = 4`.
    Rfc4309,
}

struct AesAead {
    mode: AeadMode,
    eng: Eng,
    /// GHASH's multiplier (the GCM modes).
    gf: Gf,
}

impl AeadImpl for AesAead {
    fn tag_ok(&self, t: usize) -> bool {
        match self.mode {
            AeadMode::Gcm => matches!(t, 4 | 8 | 12..=16),
            AeadMode::Rfc4106 | AeadMode::Rfc4309 => matches!(t, 8 | 12 | 16),
            AeadMode::Rfc4543 => t == 16,
            AeadMode::Ccm => matches!(t, 4 | 6 | 8 | 10 | 12 | 14 | 16),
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
        ready(aead_crypt(self, key, nonce, &aad, data, tag_len, dir))
    }
}

/// Split `data` into ciphertext and tag for an open.
fn split_tag(mut data: Vec<u8>, tag_len: usize) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let at = data
        .len()
        .checked_sub(tag_len)
        .ok_or(CryptoError::BadLength)?;
    let tag = data.split_off(at);
    Ok((data, tag))
}

fn gcm_crypt(
    a: &AesAead,
    key: &[u8],
    n: &[u8; 12],
    aad: &[u8],
    mut data: Vec<u8>,
    tag_len: usize,
    dir: Dir,
) -> Result<Vec<u8>, CryptoError> {
    let g = modes::Gcm::with_gf(a.eng.make(key, false)?, a.gf);
    match dir {
        Dir::Encrypt => {
            let t = g.seal(n, aad, &mut data);
            data.extend_from_slice(&t[..tag_len]);
            Ok(data)
        }
        Dir::Decrypt => {
            let (mut ct, tag) = split_tag(data, tag_len)?;
            if g.open(n, aad, &mut ct, &tag) {
                Ok(ct)
            } else {
                Err(CryptoError::Auth)
            }
        }
    }
}

fn ccm_crypt(
    a: &AesAead,
    key: &[u8],
    iv: &[u8; 16],
    aad: &[u8],
    mut data: Vec<u8>,
    tag_len: usize,
    dir: Dir,
) -> Result<Vec<u8>, CryptoError> {
    let c = a.eng.make(key, false)?;
    match dir {
        Dir::Encrypt => {
            let t = modes::ccm_seal(&c, iv, aad, &mut data, tag_len).map_err(mode_err)?;
            data.extend_from_slice(&t[..tag_len]);
            Ok(data)
        }
        Dir::Decrypt => {
            let (mut ct, tag) = split_tag(data, tag_len)?;
            if modes::ccm_open(&c, iv, aad, &mut ct, &tag).map_err(mode_err)? {
                Ok(ct)
            } else {
                Err(CryptoError::Auth)
            }
        }
    }
}

fn aead_crypt(
    a: &AesAead,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: Vec<u8>,
    tag_len: usize,
    dir: Dir,
) -> Result<Vec<u8>, CryptoError> {
    match a.mode {
        AeadMode::Gcm => {
            let n: &[u8; 12] = nonce.try_into().map_err(|_| CryptoError::BadIv)?;
            gcm_crypt(a, key, n, aad, data, tag_len, dir)
        }
        AeadMode::Rfc4106 | AeadMode::Rfc4543 => {
            let (k, salt) = key.split_at(key.len().checked_sub(4).ok_or(CryptoError::BadKey)?);
            if nonce.len() != 8 {
                return Err(CryptoError::BadIv);
            }
            let mut n = Zeroizing::new([0u8; 12]);
            n[..4].copy_from_slice(salt);
            n[4..].copy_from_slice(nonce);
            if let AeadMode::Rfc4106 = a.mode {
                return gcm_crypt(a, k, &n, aad, data, tag_len, dir);
            }
            // RFC 4543: AAD ‖ IV ‖ data is authenticated (the IV as
            // Linux's ESP layout places it) and the data passes through
            // unencrypted.
            let g = modes::Gcm::with_gf(a.eng.make(k, false)?, a.gf);
            match dir {
                Dir::Encrypt => {
                    let mut a = Zeroizing::new(Vec::with_capacity(aad.len() + 8 + data.len()));
                    a.extend_from_slice(aad);
                    a.extend_from_slice(nonce);
                    a.extend_from_slice(&data);
                    let t = g.seal(&n, &a, &mut []);
                    let mut out = data;
                    out.extend_from_slice(&t[..tag_len]);
                    Ok(out)
                }
                Dir::Decrypt => {
                    let (pt, tag) = split_tag(data, tag_len)?;
                    let mut a = Zeroizing::new(Vec::with_capacity(aad.len() + 8 + pt.len()));
                    a.extend_from_slice(aad);
                    a.extend_from_slice(nonce);
                    a.extend_from_slice(&pt);
                    if g.open(&n, &a, &mut [], &tag) {
                        Ok(pt)
                    } else {
                        Err(CryptoError::Auth)
                    }
                }
            }
        }
        AeadMode::Ccm => {
            let iv = iv16(nonce)?;
            ccm_crypt(a, key, &iv, aad, data, tag_len, dir)
        }
        AeadMode::Rfc4309 => {
            let (k, salt) = key.split_at(key.len().checked_sub(3).ok_or(CryptoError::BadKey)?);
            if nonce.len() != 8 {
                return Err(CryptoError::BadIv);
            }
            // RFC 4309 §4: flags/L' = 3 (L = 4), salt ‖ IV, counter.
            let mut iv = Zeroizing::new([0u8; 16]);
            iv[0] = 3;
            iv[1..4].copy_from_slice(salt);
            iv[4..12].copy_from_slice(nonce);
            ccm_crypt(a, k, &iv, aad, data, tag_len, dir)
        }
    }
}

// ── ChaCha, Adiantum ───────────────────────────────────────────────

/// The NEON stream at any length (the drivers bypass the library's
/// short-input cut-over).
fn neon_stream(st: &mut [u32; 16], rounds: u32, data: &mut [u8]) {
    chacha_neon::xor_stream(st, rounds, data);
}

fn neon_nh(key: &[u32], msg: &[u8]) -> [u64; 4] {
    nh_neon::nh(key, msg).unwrap_or_else(|| crate::adiantum::nh_portable(key, msg))
}

fn ce_block(key: &[u8; 32], b: &mut [u8; 16], encrypt: bool) {
    match super::aes_ce::AesCe::new(key, !encrypt) {
        Some(c) if encrypt => c.encrypt_block(b),
        Some(c) => c.decrypt_blocks(&mut b[..]),
        None => crate::adiantum::block_portable(key, b, encrypt),
    }
}

const ADIANTUM_CE: crate::adiantum::Ops = crate::adiantum::Ops {
    stream: neon_stream,
    nh: neon_nh,
    block: ce_block,
    poly: crate::poly1305::Poly1305::new,
};

const ADIANTUM_NEON: crate::adiantum::Ops = crate::adiantum::Ops {
    stream: neon_stream,
    nh: neon_nh,
    block: crate::adiantum::block_portable,
    poly: crate::poly1305::Poly1305::new,
};

enum ChaKind {
    /// 16-byte IV.
    Chacha,
    /// 32-byte IV.
    XChacha,
    /// Adiantum over XChaCha (`ce`: AES on the Crypto Extensions).
    Adiantum { ce: bool },
}

struct ChachaNeon {
    kind: ChaKind,
    rounds: u32,
}

impl SkcipherImpl for ChachaNeon {
    fn crypt(&self, key: &[u8], iv: &[u8], mut data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let r = (|| {
            let k: &[u8; 32] = key.try_into().map_err(|_| CryptoError::BadKey)?;
            match self.kind {
                ChaKind::Chacha => {
                    let v: &[u8; 16] = iv.try_into().map_err(|_| CryptoError::BadIv)?;
                    crate::xchacha::chacha_with(k, v, self.rounds, &mut data, neon_stream);
                }
                ChaKind::XChacha => {
                    let v: &[u8; 32] = iv.try_into().map_err(|_| CryptoError::BadIv)?;
                    crate::xchacha::xchacha_with(k, v, self.rounds, &mut data, neon_stream);
                }
                ChaKind::Adiantum { ce } => {
                    let v: &[u8; 32] = iv.try_into().map_err(|_| CryptoError::BadIv)?;
                    let ops = if ce { &ADIANTUM_CE } else { &ADIANTUM_NEON };
                    crate::adiantum::crypt_with(
                        k,
                        v,
                        &mut data,
                        self.rounds,
                        dir == Dir::Encrypt,
                        ops,
                    )
                    .map_err(|_| CryptoError::BadLength)?;
                }
            }
            Ok(data)
        })();
        ready(r)
    }
}

// ── Registration ───────────────────────────────────────────────────

/// Every aarch64 driver this CPU can run, as `(info, implementation)`.
pub(crate) fn algorithms() -> Vec<(AlgInfo, Imp)> {
    algorithms_for(cpu::all())
}

/// The drivers a CPU with the [`cpu`] feature bits `caps` registers. The
/// tests pass a subset of this CPU's bits to see the set a core without
/// some extensions (a Cortex-A72: [`cpu::NEON`] alone) gets, and run it.
pub(crate) fn algorithms_for(caps: u32) -> Vec<(AlgInfo, Imp)> {
    let has = |bits: u32| caps & bits == bits;
    let mut v: Vec<(AlgInfo, Imp)> = Vec::new();
    let sk = |name: &str, driver: &str, prio, block, iv, keys: &[usize], mode, eng| {
        (
            info(name, driver, prio, Kind::Skcipher, block, 0, iv, keys),
            Imp::Skcipher(Arc::new(AesSk { mode, eng })),
        )
    };
    let aes = has(cpu::AES);
    let pmull = has(cpu::AES | cpu::PMULL);
    if aes {
        let p = PRIORITY_CPU;
        v.push((
            info("aes", "aes-ce", p, Kind::Cipher, 16, 0, 0, AES_KEYS),
            Imp::Cipher(Arc::new(CeCipher)),
        ));
        v.push(sk(
            "ecb(aes)",
            "ecb-aes-ce",
            p,
            16,
            0,
            AES_KEYS,
            SkMode::Ecb,
            Eng::Ce,
        ));
        v.push(sk(
            "cbc(aes)",
            "cbc-aes-ce",
            p,
            16,
            16,
            AES_KEYS,
            SkMode::Cbc,
            Eng::Ce,
        ));
        v.push(sk(
            "ctr(aes)",
            "ctr-aes-ce",
            p,
            1,
            16,
            AES_KEYS,
            SkMode::Ctr,
            Eng::Ce,
        ));
        v.push(sk(
            "xctr(aes)",
            "xctr-aes-ce",
            p,
            1,
            16,
            AES_KEYS,
            SkMode::Xctr,
            Eng::Ce,
        ));
        v.push(sk(
            "xts(aes)",
            "xts-aes-ce",
            p,
            16,
            16,
            &[32, 48, 64],
            SkMode::Xts,
            Eng::Ce,
        ));
        v.push(sk(
            "cts(cbc(aes))",
            "cts-cbc-aes-ce",
            p,
            16,
            16,
            AES_KEYS,
            SkMode::Cts,
            Eng::Ce,
        ));
        v.push(sk(
            "essiv(cbc(aes),sha256)",
            "essiv-cbc-aes-sha256-ce",
            p + 1,
            16,
            16,
            AES_KEYS,
            SkMode::Essiv,
            Eng::Ce,
        ));
        for (name, driver, mode, keys) in [
            ("cmac(aes)", "cmac-aes-ce", MacMode::Cmac, AES_KEYS),
            ("xcbc(aes)", "xcbc-aes-ce", MacMode::Xcbc, &[16usize][..]),
            ("cbcmac(aes)", "cbcmac-aes-ce", MacMode::Cbcmac, AES_KEYS),
        ] {
            v.push((
                info(name, driver, p, Kind::Hash, 16, 16, 0, keys),
                Imp::Hash(Arc::new(AesMac { mode, eng: Eng::Ce })),
            ));
        }
        for (name, driver, mode, iv, keys) in [
            ("ccm(aes)", "ccm-aes-ce", AeadMode::Ccm, 16, AES_KEYS),
            (
                "rfc4309(ccm(aes))",
                "rfc4309(ccm-aes-ce)",
                AeadMode::Rfc4309,
                8,
                &[19usize, 27, 35][..],
            ),
        ] {
            v.push((
                info(name, driver, p, Kind::Aead, 1, 16, iv, keys),
                Imp::Aead(Arc::new(AesAead {
                    mode,
                    eng: Eng::Ce,
                    gf: Gf::Pmull,
                })),
            ));
        }
    }
    if pmull {
        let p = PRIORITY_CPU;
        v.push(sk(
            "hctr2(aes)",
            "hctr2_base(xctr-aes-ce,polyval-ce)",
            p,
            16,
            modes::HCTR2_TWEAK,
            AES_KEYS,
            SkMode::Hctr2,
            Eng::Ce,
        ));
        for (name, driver, mode, iv, keys) in [
            ("gcm(aes)", "gcm-aes-ce", AeadMode::Gcm, 12, AES_KEYS),
            (
                "rfc4106(gcm(aes))",
                "rfc4106-gcm-aes-ce",
                AeadMode::Rfc4106,
                8,
                &[20usize, 28, 36][..],
            ),
            (
                "rfc4543(gcm(aes))",
                "rfc4543(gcm-aes-ce)",
                AeadMode::Rfc4543,
                8,
                &[20usize, 28, 36][..],
            ),
        ] {
            v.push((
                info(name, driver, p, Kind::Aead, 1, 16, iv, keys),
                Imp::Aead(Arc::new(AesAead {
                    mode,
                    eng: Eng::Ce,
                    gf: Gf::Pmull,
                })),
            ));
        }
    }
    if has(cpu::PMULL) {
        for (name, driver, polyval) in [
            ("ghash", "ghash-ce", false),
            ("polyval", "polyval-ce", true),
        ] {
            v.push((
                info(name, driver, PRIORITY_CPU, Kind::Hash, 16, 16, 0, &[16]),
                Imp::Hash(Arc::new(Universal {
                    polyval,
                    gf: Gf::Pmull,
                })),
            ));
        }
    } else {
        // GHASH on the 8-bit multiplier: earlier Linux's `ghash-neon`
        // shash (150 against the Crypto Extensions' 200), registered
        // only without PMULL.
        v.push((
            info(
                "ghash",
                "ghash-neon",
                PRIORITY_NEONBS,
                Kind::Hash,
                16,
                16,
                0,
                &[16],
            ),
            Imp::Hash(Arc::new(Universal {
                polyval: false,
                gf: Gf::P8,
            })),
        ));
    }
    if !pmull {
        // No `gcm-aes-ce`: Linux 7.3 instantiates the `gcm` template over
        // the best `ctr(aes)` and the library GHASH (`ghash-lib`, the
        // 8-bit multiplier on arm64), named after and as high as the CTR
        // driver; `rfc4106` and `rfc4543` wrap it the same way.
        let (ctr, eng, p) = if aes {
            ("ctr-aes-ce", Eng::Ce, PRIORITY_CPU)
        } else {
            ("ctr-aes-neonbs", Eng::Bs, PRIORITY_NEONBS)
        };
        let gf = if has(cpu::PMULL) { Gf::Pmull } else { Gf::P8 };
        let base = alloc::format!("gcm_base({ctr},ghash-lib)");
        for (name, driver, mode, iv, keys) in [
            ("gcm(aes)", base.clone(), AeadMode::Gcm, 12, AES_KEYS),
            (
                "rfc4106(gcm(aes))",
                alloc::format!("rfc4106({base})"),
                AeadMode::Rfc4106,
                8,
                &[20usize, 28, 36][..],
            ),
            (
                "rfc4543(gcm(aes))",
                alloc::format!("rfc4543({base})"),
                AeadMode::Rfc4543,
                8,
                &[20usize, 28, 36][..],
            ),
        ] {
            v.push((
                info(name, &driver, p, Kind::Aead, 1, 16, iv, keys),
                Imp::Aead(Arc::new(AesAead { mode, eng, gf })),
            ));
        }
    }
    // The bit-sliced modes run on every core (Linux registers them
    // whenever NEON is present), below the Crypto Extensions.
    let p = PRIORITY_NEONBS;
    v.push(sk(
        "ecb(aes)",
        "ecb-aes-neonbs",
        p,
        16,
        0,
        AES_KEYS,
        SkMode::Ecb,
        Eng::Bs,
    ));
    v.push(sk(
        "cbc(aes)",
        "cbc-aes-neonbs",
        p,
        16,
        16,
        AES_KEYS,
        SkMode::Cbc,
        Eng::Bs,
    ));
    v.push(sk(
        "ctr(aes)",
        "ctr-aes-neonbs",
        p,
        1,
        16,
        AES_KEYS,
        SkMode::Ctr,
        Eng::Bs,
    ));
    v.push(sk(
        "xts(aes)",
        "xts-aes-neonbs",
        p,
        16,
        16,
        &[32, 48, 64],
        SkMode::Xts,
        Eng::Bs,
    ));
    // Linux's `aes-neon-blk` beside the bit-sliced set: CTS, ESSIV and
    // the MACs (and XCTR, which the bit-sliced glue does not take), on
    // every core like the bit-sliced modes.
    let p = PRIORITY_NEON;
    v.push(sk(
        "cts(cbc(aes))",
        "cts-cbc-aes-neon",
        p,
        16,
        16,
        AES_KEYS,
        SkMode::Cts,
        Eng::Neon,
    ));
    v.push(sk(
        "essiv(cbc(aes),sha256)",
        "essiv-cbc-aes-sha256-neon",
        p + 1,
        16,
        16,
        AES_KEYS,
        SkMode::Essiv,
        Eng::Neon,
    ));
    v.push(sk(
        "xctr(aes)",
        "xctr-aes-neon",
        p,
        1,
        16,
        AES_KEYS,
        SkMode::Xctr,
        Eng::Neon,
    ));
    for (name, driver, mode, keys) in [
        ("cmac(aes)", "cmac-aes-neon", MacMode::Cmac, AES_KEYS),
        ("xcbc(aes)", "xcbc-aes-neon", MacMode::Xcbc, &[16usize][..]),
        ("cbcmac(aes)", "cbcmac-aes-neon", MacMode::Cbcmac, AES_KEYS),
    ] {
        v.push((
            info(name, driver, p, Kind::Hash, 16, 16, 0, keys),
            Imp::Hash(Arc::new(AesMac {
                mode,
                eng: Eng::Neon,
            })),
        ));
    }

    for (bit, alg, name, driver, block, out) in [
        (cpu::SHA1, ShaAlg::Sha1, "sha1", "sha1-ce", 64, 20),
        (cpu::SHA256, ShaAlg::Sha224, "sha224", "sha224-ce", 64, 28),
        (cpu::SHA256, ShaAlg::Sha256, "sha256", "sha256-ce", 64, 32),
        (cpu::SHA512, ShaAlg::Sha384, "sha384", "sha384-ce", 128, 48),
        (cpu::SHA512, ShaAlg::Sha512, "sha512", "sha512-ce", 128, 64),
    ] {
        if has(bit) {
            v.push((
                info(name, driver, PRIORITY_CPU, Kind::Hash, block, out, 0, &[]),
                Imp::Hash(Arc::new(Sha {
                    alg,
                    eng: ShaEng::Ce,
                })),
            ));
        }
    }
    // The SHA-2 code for cores without the extensions, on every core as
    // Linux registered it before the code moved into `lib/crypto`
    // (`sha256-glue.c`, `sha512-glue.c`): 125 and 150 against the
    // extensions' 200.
    for (alg, name, driver, prio, eng, block, out) in [
        (
            ShaAlg::Sha224,
            "sha224",
            "sha224-arm64",
            PRIORITY_CPU - 75,
            ShaEng::Scalar,
            64,
            28,
        ),
        (
            ShaAlg::Sha256,
            "sha256",
            "sha256-arm64",
            PRIORITY_CPU - 75,
            ShaEng::Scalar,
            64,
            32,
        ),
        (
            ShaAlg::Sha224,
            "sha224",
            "sha224-arm64-neon",
            PRIORITY_NEONBS,
            ShaEng::Neon,
            64,
            28,
        ),
        (
            ShaAlg::Sha256,
            "sha256",
            "sha256-arm64-neon",
            PRIORITY_NEONBS,
            ShaEng::Neon,
            64,
            32,
        ),
        (
            ShaAlg::Sha384,
            "sha384",
            "sha384-arm64",
            PRIORITY_NEONBS,
            ShaEng::Scalar,
            128,
            48,
        ),
        (
            ShaAlg::Sha512,
            "sha512",
            "sha512-arm64",
            PRIORITY_NEONBS,
            ShaEng::Scalar,
            128,
            64,
        ),
    ] {
        v.push((
            info(name, driver, prio, Kind::Hash, block, out, 0, &[]),
            Imp::Hash(Arc::new(Sha { alg, eng })),
        ));
    }
    if has(cpu::SHA3) {
        let h = |name: &str, driver: &str, n: usize, imp: Arc<dyn HashImpl>| {
            (
                info(
                    name,
                    driver,
                    PRIORITY_CPU,
                    Kind::Hash,
                    200 - 2 * n,
                    n,
                    0,
                    &[],
                ),
                Imp::Hash(imp),
            )
        };
        v.push(h("sha3-224", "sha3-224-ce", 28, Arc::new(Sha3Ce::<28>)));
        v.push(h("sha3-256", "sha3-256-ce", 32, Arc::new(Sha3Ce::<32>)));
        v.push(h("sha3-384", "sha3-384-ce", 48, Arc::new(Sha3Ce::<48>)));
        v.push(h("sha3-512", "sha3-512-ce", 64, Arc::new(Sha3Ce::<64>)));
    }

    let cha = |name: &str, driver: &str, iv, kind, rounds, block| {
        (
            info(
                name,
                driver,
                PRIORITY_CPU,
                Kind::Skcipher,
                block,
                0,
                iv,
                &[32],
            ),
            Imp::Skcipher(Arc::new(ChachaNeon { kind, rounds })),
        )
    };
    v.push(cha("chacha20", "chacha20-neon", 16, ChaKind::Chacha, 20, 1));
    v.push(cha(
        "xchacha20",
        "xchacha20-neon",
        32,
        ChaKind::XChacha,
        20,
        1,
    ));
    v.push(cha(
        "xchacha12",
        "xchacha12-neon",
        32,
        ChaKind::XChacha,
        12,
        1,
    ));
    let (d12, d20) = if aes {
        (
            "adiantum(xchacha12-neon,aes-ce)",
            "adiantum(xchacha20-neon,aes-ce)",
        )
    } else {
        (
            "adiantum(xchacha12-neon,aes-generic)",
            "adiantum(xchacha20-neon,aes-generic)",
        )
    };
    v.push(cha(
        "adiantum(xchacha12,aes)",
        d12,
        32,
        ChaKind::Adiantum { ce: aes },
        12,
        16,
    ));
    v.push(cha(
        "adiantum(xchacha20,aes)",
        d20,
        32,
        ChaKind::Adiantum { ce: aes },
        20,
        16,
    ));

    // Linux's `nhpoly1305-neon` (up to v6.17): NH on NEON.
    v.push((
        info(
            "nhpoly1305",
            "nhpoly1305-neon",
            PRIORITY_CPU,
            Kind::Hash,
            16,
            crate::adiantum::NHPOLY1305_DIGEST_LEN,
            0,
            &[crate::adiantum::NHPOLY1305_KEY_LEN],
        ),
        Imp::Hash(Arc::new(crate::api::generic::NhPoly1305 {
            ops: &ADIANTUM_NEON,
        })),
    ));

    if has(cpu::CRC32) {
        for (name, driver, castagnoli, update) in [
            (
                "crc32c",
                "crc32c-arm64",
                true,
                narf_lib::crc32c::crc32c as fn(u32, &[u8]) -> u32,
            ),
            ("crc32", "crc32-arm64", false, narf_lib::crc32::crc32_le),
        ] {
            v.push((
                info(name, driver, PRIORITY_CPU, Kind::Hash, 1, 4, 0, &[0, 4]),
                Imp::Hash(Arc::new(crate::api::generic::Crc { castagnoli, update })),
            ));
        }
    }
    v
}

/// Register the drivers and install the SHA-3 permutation for the
/// library. Returns the driver names that failed their self-tests.
pub(crate) fn register_all() -> Vec<String> {
    let mut failed = Vec::new();
    for (info, imp) in algorithms() {
        register_cpu(info, imp, &mut failed);
    }
    super::install_keccak();
    failed
}

/// Driver names [`algorithms`] can register, for the tests.
#[allow(dead_code)]
pub(crate) fn driver_names() -> Vec<String> {
    algorithms().into_iter().map(|(i, _)| i.driver).collect()
}
