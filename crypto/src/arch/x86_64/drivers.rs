// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/x86/crypto/aesni-intel_glue.c
// (driver names, priorities and the AES-NI / VAES-AVX2 / VAES-AVX512
// split), crypto/ghash-generic.c, crypto/polyval-generic.c,
// crypto/ccm.c, crypto/gcm.c (request semantics).
// Linux kernel credits: see LICENSES.md.

//! The AES family's crypto-API drivers on x86.
//!
//! Linux's driver names and priorities where Linux has the driver
//! (`ecb-aes-aesni` 400, `xts-aes-aesni` 401, `ctr-aes-vaes-avx2` 600,
//! `generic-gcm-vaes-avx512` 800, …); for the algorithms Linux 7.3
//! serves on x86 only through templates or the library (`ccm`, `cmac`,
//! `xcbc`, `cbcmac`, `rfc4543`, `hctr2`, `essiv`, `ghash`, `polyval`)
//! the same scheme with this crate's suffixes, and Linux's historic
//! names `ghash-pclmulqdqni` and `polyval-clmulni`. Every level a CPU
//! has is registered: AES-NI at 400, VAES-AVX2 at 600, VAES-AVX512 at
//! 800, so the best is selected and the others are testable by driver
//! name. Registration runs each driver's vectors and the differential
//! fuzz against the generic implementation; a level all of whose
//! drivers pass is then allowed for the library fast paths.
//!
//! The request semantics are the generic set's
//! ([`crate::api::generic`]), which the fuzz checks.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::clmul::Hash;
use super::modes::{self, GcmKey};
use super::{Isa, Level};
use crate::api::{
    ready, AeadImpl, CipherImpl, CipherKey, CryptoError, CryptoFuture, Dir, HashImpl, Imp,
    SkcipherImpl,
};

/// A 16-byte IV.
fn iv16(iv: &[u8]) -> Result<[u8; 16], CryptoError> {
    iv.get(..16)
        .and_then(|s| <[u8; 16]>::try_from(s).ok())
        .ok_or(CryptoError::BadIv)
}

/// The skcipher modes.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum Sk {
    /// `ecb(aes)`.
    Ecb,
    /// `cbc(aes)`.
    Cbc,
    /// `cts(cbc(aes))` (CS3).
    Cts,
    /// `ctr(aes)` (128-bit big-endian counter).
    Ctr,
    /// `xctr(aes)`.
    Xctr,
    /// `xts(aes)` (with stealing).
    Xts,
    /// `hctr2(aes)`.
    Hctr2,
    /// `essiv(cbc(aes),sha256)`.
    Essiv,
}

struct Skcipher {
    mode: Sk,
    isa: Isa,
}

impl Skcipher {
    fn run(
        &self,
        key: &[u8],
        iv: &[u8],
        mut data: Vec<u8>,
        dir: Dir,
    ) -> Result<Vec<u8>, CryptoError> {
        let isa = self.isa;
        let enc = dir == Dir::Encrypt;
        let whole = data.len() % 16 == 0;
        match self.mode {
            Sk::Xts => {
                if data.len() < 16 {
                    return Err(CryptoError::BadLength);
                }
                if !modes::xts_request(isa, key, &iv16(iv)?, &mut data, enc) {
                    return Err(CryptoError::BadKey);
                }
                return Ok(data);
            }
            Sk::Essiv => {
                if !whole {
                    return Err(CryptoError::BadLength);
                }
                if !modes::essiv_cbc(isa, key, &iv16(iv)?, &mut data, enc) {
                    return Err(CryptoError::BadKey);
                }
                return Ok(data);
            }
            _ => {}
        }
        let k = modes::new_key(isa, key).ok_or(CryptoError::BadKey)?;
        match self.mode {
            Sk::Ecb if whole => modes::ecb(isa, &k, &mut data, enc),
            Sk::Cbc if whole => {
                let mut chain = Zeroizing::new(iv16(iv)?);
                modes::cbc(isa, &k, &mut chain, &mut data, enc);
            }
            Sk::Cts if data.len() >= 16 => modes::cts_cbc(isa, &k, &iv16(iv)?, &mut data, enc),
            Sk::Ctr => {
                let mut ctr = iv16(iv)?;
                modes::ctr_be(isa, &k, &mut ctr, &mut data);
            }
            Sk::Xctr => modes::xctr(isa, &k, &iv16(iv)?, &mut data),
            Sk::Hctr2 if data.len() >= 16 => modes::hctr2(isa, &k, iv, &mut data, enc),
            _ => return Err(CryptoError::BadLength),
        }
        Ok(data)
    }
}

impl Skcipher {
    /// [`SkcipherImpl::crypt_units`] for the disk modes: one key schedule
    /// per run, and for XTS one section per [`modes::CHUNK`]. Other modes,
    /// and XTS units that need stealing, take a request per unit.
    fn units(
        &self,
        key: &[u8],
        ivs: &[u8],
        unit: usize,
        data: &mut [u8],
        enc: bool,
    ) -> Option<Result<(), CryptoError>> {
        let isa = self.isa;
        if unit % 16 != 0 {
            return None;
        }
        match self.mode {
            Sk::Xts => Some(if modes::xts_units_iv(isa, enc, key, ivs, unit, data) {
                Ok(())
            } else {
                Err(CryptoError::BadKey)
            }),
            Sk::Ecb | Sk::Cbc => {
                let Some(k) = modes::new_key(isa, key) else {
                    return Some(Err(CryptoError::BadKey));
                };
                for (index, chunk) in data.chunks_exact_mut(unit).enumerate() {
                    if self.mode == Sk::Ecb {
                        modes::ecb(isa, &k, chunk, enc);
                        continue;
                    }
                    let mut chain = match iv16(&ivs[index * 16..]) {
                        Ok(iv) => Zeroizing::new(iv),
                        Err(error) => return Some(Err(error)),
                    };
                    modes::cbc(isa, &k, &mut chain, chunk, enc);
                }
                Some(Ok(()))
            }
            _ => None,
        }
    }
}

impl SkcipherImpl for Skcipher {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        ready(self.run(key, iv, data, dir))
    }

    fn crypt_units(
        &self,
        key: &[u8],
        ivs: &[u8],
        unit: usize,
        data: &mut [u8],
        dir: Dir,
    ) -> Option<Result<(), CryptoError>> {
        self.units(key, ivs, unit, data, dir == Dir::Encrypt)
    }
}

/// The AEADs.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum Ae {
    /// `gcm(aes)`.
    Gcm,
    /// `rfc4106(gcm(aes))`: 4-byte salt after the key, 8-byte IV.
    Rfc4106,
    /// `rfc4543(gcm(aes))`: GMAC over `AAD ‖ IV ‖ payload`.
    Rfc4543,
    /// `ccm(aes)` with Linux's 16-byte IV.
    Ccm,
    /// `rfc4309(ccm(aes))`: 3-byte salt after the key, 8-byte IV.
    Rfc4309,
}

struct Aead {
    kind: Ae,
    isa: Isa,
}

/// Linux's CCM IV (`iv[0] = L - 1` in 1..=7) as the counter block `A_0`
/// (counter field cleared) and `L`.
fn ccm_ctr0(iv: &[u8]) -> Result<([u8; 16], usize), CryptoError> {
    let mut a = iv16(iv)?;
    if !(1..=7).contains(&a[0]) {
        return Err(CryptoError::BadIv);
    }
    let l = usize::from(a[0]) + 1;
    a[16 - l..].fill(0);
    Ok((a, l))
}

impl Aead {
    /// The body length: all of `data` to seal, all but the tag to open.
    fn body(data: &[u8], tag_len: usize, dir: Dir) -> Result<usize, CryptoError> {
        match dir {
            Dir::Encrypt => Ok(data.len()),
            Dir::Decrypt => data
                .len()
                .checked_sub(tag_len)
                .ok_or(CryptoError::BadLength),
        }
    }

    fn gcm(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        mut data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> Result<Vec<u8>, CryptoError> {
        let isa = self.isa;
        let mut iv = [0u8; 12];
        let aes_key = if self.kind == Ae::Gcm {
            iv.copy_from_slice(nonce.get(..12).ok_or(CryptoError::BadIv)?);
            key
        } else {
            let split = key.len().checked_sub(4).ok_or(CryptoError::BadKey)?;
            iv[..4].copy_from_slice(&key[split..]);
            iv[4..].copy_from_slice(nonce.get(..8).ok_or(CryptoError::BadIv)?);
            &key[..split]
        };
        if !matches!(aes_key.len(), 16 | 24 | 32) {
            return Err(CryptoError::BadKey);
        }
        let body = Self::body(&data, tag_len, dir)?;
        if body as u64 > modes::GCM_MAX_TEXT {
            return Err(CryptoError::BadLength);
        }
        if self.kind == Ae::Rfc4543 {
            let mut ad = Zeroizing::new(Vec::with_capacity(aad.len() + 8 + body));
            ad.extend_from_slice(aad);
            ad.extend_from_slice(&iv[4..]);
            ad.extend_from_slice(&data[..body]);
            let g = GcmKey::new(isa, aes_key, ad.len()).ok_or(CryptoError::BadKey)?;
            let tag = Zeroizing::new(modes::gcm_tag(isa, &g, &iv, &ad, &[]));
            return match dir {
                Dir::Encrypt => {
                    data.extend_from_slice(&tag[..tag_len]);
                    Ok(data)
                }
                Dir::Decrypt if bool::from(tag[..tag_len].ct_eq(&data[body..])) => {
                    data.truncate(body);
                    Ok(data)
                }
                Dir::Decrypt => Err(CryptoError::Auth),
            };
        }
        let g = GcmKey::new(isa, aes_key, aad.len().max(body)).ok_or(CryptoError::BadKey)?;
        match dir {
            Dir::Encrypt => {
                let tag = modes::gcm_seal(isa, &g, &iv, aad, &mut data);
                data.extend_from_slice(&tag[..tag_len]);
                Ok(data)
            }
            Dir::Decrypt => {
                let (ct, tag) = data.split_at_mut(body);
                if !modes::gcm_open(isa, &g, &iv, aad, ct, tag) {
                    return Err(CryptoError::Auth);
                }
                data.truncate(body);
                Ok(data)
            }
        }
    }

    fn ccm(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        mut data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> Result<Vec<u8>, CryptoError> {
        let isa = self.isa;
        let (aes_key, ctr0, l) = if self.kind == Ae::Ccm {
            let (c, l) = ccm_ctr0(nonce)?;
            (key, c, l)
        } else {
            let split = key.len().checked_sub(3).ok_or(CryptoError::BadKey)?;
            let mut iv = [0u8; 16];
            iv[0] = 3;
            iv[1..4].copy_from_slice(&key[split..]);
            iv[4..12].copy_from_slice(nonce.get(..8).ok_or(CryptoError::BadIv)?);
            let (c, l) = ccm_ctr0(&iv)?;
            (&key[..split], c, l)
        };
        let k = modes::new_key(isa, aes_key).ok_or(CryptoError::BadKey)?;
        let body = Self::body(&data, tag_len, dir)?;
        if l < 8 && (body as u64) >> (8 * l) != 0 {
            return Err(CryptoError::BadLength);
        }
        let mut s0 = Zeroizing::new(ctr0);
        modes::enc1(isa, &k, &mut s0);
        match dir {
            Dir::Encrypt => {
                let t = Zeroizing::new(modes::ccm_mac(isa, &k, &ctr0, l, aad, &data, tag_len));
                modes::ccm_ctr(isa, &k, &ctr0, &mut data);
                data.extend((0..tag_len).map(|i| t[i] ^ s0[i]));
                Ok(data)
            }
            Dir::Decrypt => {
                let mut plain = modes::scratch(&data[..body]);
                modes::ccm_ctr(isa, &k, &ctr0, &mut plain);
                let t = Zeroizing::new(modes::ccm_mac(isa, &k, &ctr0, l, aad, &plain, tag_len));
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
}

impl AeadImpl for Aead {
    fn tag_ok(&self, tag_len: usize) -> bool {
        match self.kind {
            Ae::Gcm => matches!(tag_len, 4 | 8 | 12..=16),
            Ae::Rfc4106 | Ae::Rfc4309 => matches!(tag_len, 8 | 12 | 16),
            Ae::Rfc4543 => tag_len == 16,
            Ae::Ccm => matches!(tag_len, 4 | 6 | 8 | 10 | 12 | 14 | 16),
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
        ready(match self.kind {
            Ae::Gcm | Ae::Rfc4106 | Ae::Rfc4543 => self.gcm(key, nonce, &aad, data, tag_len, dir),
            Ae::Ccm | Ae::Rfc4309 => self.ccm(key, nonce, &aad, data, tag_len, dir),
        })
    }
}

/// The keyed hashes.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum Mc {
    /// `cmac(aes)`.
    Cmac,
    /// `xcbc(aes)`.
    Xcbc,
    /// `cbcmac(aes)`.
    Cbcmac,
    /// `ghash`.
    Ghash,
    /// `polyval`.
    Polyval,
}

struct Mac {
    kind: Mc,
    isa: Isa,
}

impl HashImpl for Mac {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let isa = self.isa;
        let out = match self.kind {
            Mc::Cmac => modes::new_key(isa, key).map(|k| {
                let (k1, k2) = modes::cmac_subkeys(isa, &k);
                modes::cmac(isa, &k, &k1, &k2, &data)
            }),
            Mc::Xcbc if key.len() == 16 => modes::xcbc(isa, key, &data),
            Mc::Xcbc => None,
            Mc::Cbcmac => modes::new_key(isa, key).map(|k| modes::cbcmac(isa, &k, &data)),
            Mc::Ghash | Mc::Polyval => <[u8; 16]>::try_from(key).ok().map(|h| {
                let h = Zeroizing::new(h);
                let hash = if self.kind == Mc::Ghash {
                    Hash::Ghash
                } else {
                    Hash::Polyval
                };
                modes::universal_hash(isa, hash, &h, &data)
            }),
        };
        ready(out.map(|t| t.to_vec()).ok_or(CryptoError::BadKey))
    }
}

/// What a table entry builds.
#[derive(Copy, Clone, Debug)]
pub(crate) enum Make {
    /// An skcipher.
    Sk(Sk),
    /// An AEAD.
    Ae(Ae),
    /// A keyed hash.
    Mc(Mc),
    /// The single-block cipher `aes`.
    Ci,
}

impl Make {
    fn imp(self, isa: Isa) -> Imp {
        match self {
            Make::Sk(mode) => Imp::Skcipher(Arc::new(Skcipher { mode, isa })),
            Make::Ae(kind) => Imp::Aead(Arc::new(Aead { kind, isa })),
            Make::Mc(kind) => Imp::Hash(Arc::new(Mac { kind, isa })),
            Make::Ci => Imp::Cipher(Arc::new(Cipher { isa })),
        }
    }
}

/// `aes-aesni`: the AES-NI block function as a single-block cipher, what
/// the mode templates (`lrw(aes)`'s tweak-free `ecb`, `xts`'s tweak,
/// `cbc(aes-aesni)` by driver name) build on.
struct Cipher {
    isa: Isa,
}

struct CipherKeyNi {
    key: alloc::boxed::Box<super::aesni::AesKey>,
    isa: Isa,
}

impl CipherImpl for Cipher {
    fn expand(&self, key: &[u8]) -> Result<alloc::boxed::Box<dyn CipherKey>, CryptoError> {
        let key = modes::new_key(self.isa, key).ok_or(CryptoError::BadKey)?;
        Ok(alloc::boxed::Box::new(CipherKeyNi { key, isa: self.isa }))
    }
}

impl CipherKey for CipherKeyNi {
    fn encrypt(&self, blocks: &mut [u8]) {
        modes::ecb(self.isa, &self.key, blocks, true);
    }

    fn decrypt(&self, blocks: &mut [u8]) {
        modes::ecb(self.isa, &self.key, blocks, false);
    }
}

/// One driver: algorithm, driver name, priority, level, construction.
pub(crate) type Entry = (&'static str, &'static str, u32, Level, Make);

/// Every driver, by level.
pub(crate) const DRIVERS: &[Entry] = &[
    ("aes", "aes-aesni", 400, Level::Ni, Make::Ci),
    (
        "ecb(aes)",
        "ecb-aes-aesni",
        400,
        Level::Ni,
        Make::Sk(Sk::Ecb),
    ),
    (
        "cbc(aes)",
        "cbc-aes-aesni",
        400,
        Level::Ni,
        Make::Sk(Sk::Cbc),
    ),
    (
        "cts(cbc(aes))",
        "cts-cbc-aes-aesni",
        400,
        Level::Ni,
        Make::Sk(Sk::Cts),
    ),
    (
        "ctr(aes)",
        "ctr-aes-aesni",
        400,
        Level::Ni,
        Make::Sk(Sk::Ctr),
    ),
    (
        "xctr(aes)",
        "xctr-aes-aesni",
        400,
        Level::Ni,
        Make::Sk(Sk::Xctr),
    ),
    (
        "xts(aes)",
        "xts-aes-aesni",
        401,
        Level::Ni,
        Make::Sk(Sk::Xts),
    ),
    (
        "hctr2(aes)",
        "hctr2-aes-aesni",
        400,
        Level::Ni,
        Make::Sk(Sk::Hctr2),
    ),
    (
        "essiv(cbc(aes),sha256)",
        "essiv-cbc-aes-sha256-aesni",
        400,
        Level::Ni,
        Make::Sk(Sk::Essiv),
    ),
    (
        "gcm(aes)",
        "generic-gcm-aesni",
        400,
        Level::Ni,
        Make::Ae(Ae::Gcm),
    ),
    (
        "rfc4106(gcm(aes))",
        "rfc4106-gcm-aesni",
        400,
        Level::Ni,
        Make::Ae(Ae::Rfc4106),
    ),
    (
        "rfc4543(gcm(aes))",
        "rfc4543-gcm-aesni",
        400,
        Level::Ni,
        Make::Ae(Ae::Rfc4543),
    ),
    (
        "ccm(aes)",
        "ccm-aes-aesni",
        400,
        Level::Ni,
        Make::Ae(Ae::Ccm),
    ),
    (
        "rfc4309(ccm(aes))",
        "rfc4309-ccm-aes-aesni",
        400,
        Level::Ni,
        Make::Ae(Ae::Rfc4309),
    ),
    (
        "cmac(aes)",
        "cmac-aes-aesni",
        400,
        Level::Ni,
        Make::Mc(Mc::Cmac),
    ),
    (
        "xcbc(aes)",
        "xcbc-aes-aesni",
        400,
        Level::Ni,
        Make::Mc(Mc::Xcbc),
    ),
    (
        "cbcmac(aes)",
        "cbcmac-aes-aesni",
        400,
        Level::Ni,
        Make::Mc(Mc::Cbcmac),
    ),
    (
        "ghash",
        "ghash-pclmulqdqni",
        400,
        Level::Ni,
        Make::Mc(Mc::Ghash),
    ),
    (
        "polyval",
        "polyval-clmulni",
        400,
        Level::Ni,
        Make::Mc(Mc::Polyval),
    ),
    (
        "ctr(aes)",
        "ctr-aes-vaes-avx2",
        600,
        Level::Avx2,
        Make::Sk(Sk::Ctr),
    ),
    (
        "xctr(aes)",
        "xctr-aes-vaes-avx2",
        600,
        Level::Avx2,
        Make::Sk(Sk::Xctr),
    ),
    (
        "xts(aes)",
        "xts-aes-vaes-avx2",
        600,
        Level::Avx2,
        Make::Sk(Sk::Xts),
    ),
    (
        "hctr2(aes)",
        "hctr2-aes-vaes-avx2",
        600,
        Level::Avx2,
        Make::Sk(Sk::Hctr2),
    ),
    (
        "gcm(aes)",
        "generic-gcm-vaes-avx2",
        600,
        Level::Avx2,
        Make::Ae(Ae::Gcm),
    ),
    (
        "rfc4106(gcm(aes))",
        "rfc4106-gcm-vaes-avx2",
        600,
        Level::Avx2,
        Make::Ae(Ae::Rfc4106),
    ),
    (
        "rfc4543(gcm(aes))",
        "rfc4543-gcm-vaes-avx2",
        600,
        Level::Avx2,
        Make::Ae(Ae::Rfc4543),
    ),
    (
        "ghash",
        "ghash-vpclmul-avx2",
        600,
        Level::Avx2,
        Make::Mc(Mc::Ghash),
    ),
    (
        "polyval",
        "polyval-vpclmul-avx2",
        600,
        Level::Avx2,
        Make::Mc(Mc::Polyval),
    ),
    (
        "ctr(aes)",
        "ctr-aes-vaes-avx512",
        800,
        Level::Avx512,
        Make::Sk(Sk::Ctr),
    ),
    (
        "xctr(aes)",
        "xctr-aes-vaes-avx512",
        800,
        Level::Avx512,
        Make::Sk(Sk::Xctr),
    ),
    (
        "xts(aes)",
        "xts-aes-vaes-avx512",
        800,
        Level::Avx512,
        Make::Sk(Sk::Xts),
    ),
    (
        "hctr2(aes)",
        "hctr2-aes-vaes-avx512",
        800,
        Level::Avx512,
        Make::Sk(Sk::Hctr2),
    ),
    (
        "gcm(aes)",
        "generic-gcm-vaes-avx512",
        800,
        Level::Avx512,
        Make::Ae(Ae::Gcm),
    ),
    (
        "rfc4106(gcm(aes))",
        "rfc4106-gcm-vaes-avx512",
        800,
        Level::Avx512,
        Make::Ae(Ae::Rfc4106),
    ),
    (
        "rfc4543(gcm(aes))",
        "rfc4543-gcm-vaes-avx512",
        800,
        Level::Avx512,
        Make::Ae(Ae::Rfc4543),
    ),
    (
        "ghash",
        "ghash-vpclmul-avx512",
        800,
        Level::Avx512,
        Make::Mc(Mc::Ghash),
    ),
    (
        "polyval",
        "polyval-vpclmul-avx512",
        800,
        Level::Avx512,
        Make::Mc(Mc::Polyval),
    ),
];

/// The implementation a table entry builds for this CPU, with its
/// description (the generic one's, renamed), or `None` when the CPU
/// lacks the level. For the host tests, which run the drivers without
/// the registry.
#[cfg(test)]
pub(crate) fn build(e: &Entry) -> Option<(crate::api::AlgInfo, Imp)> {
    let &(name, driver, priority, level, make) = e;
    let isa = Isa::new(level)?;
    let (mut info, _) = crate::api::generic::algorithms()
        .into_iter()
        .find(|(i, _)| i.name == name)?;
    info.driver = String::from(driver);
    info.priority = priority;
    Some((info, make.imp(isa)))
}

/// Register every driver this CPU runs; allow the library paths a wide
/// level once all of that level's drivers passed.
pub(crate) fn register_all() -> Vec<String> {
    let mut failed = Vec::new();
    let generic = crate::api::generic::algorithms();
    for level in [Level::Ni, Level::Avx2, Level::Avx512] {
        let Some(isa) = Isa::new(level) else {
            continue;
        };
        let before = failed.len();
        for &(name, driver, priority, _, make) in DRIVERS.iter().filter(|e| e.3 == level) {
            let Some((base, _)) = generic.iter().find(|(i, _)| i.name == name) else {
                continue;
            };
            let mut info = base.clone();
            info.driver = String::from(driver);
            info.priority = priority;
            super::super::register_cpu(info, make.imp(isa), &mut failed);
        }
        if failed.len() == before && level != Level::Ni {
            super::allow_lib_level(level);
        }
    }
    failed
}
