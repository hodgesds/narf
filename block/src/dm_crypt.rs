// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2003 Jana Saout <jana@saout.de>
// Copyright (C) 2004 Clemens Fruhwirth <clemens@endorphin.org>
// Copyright (C) 2006-2020 Red Hat, Inc. All rights reserved.
// Copyright (C) 2013-2020 Milan Broz <gmazyland@gmail.com>
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/md/dm-crypt.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/md/dm-crypt.c
//   Original authors: Jana Saout, Clemens Fruhwirth, Red Hat, Inc., Milan Broz
//   (crypt_ctr, crypt_ctr_optional, crypt_ctr_cipher_old/_new,
//   crypt_ctr_ivmode, crypt_set_key, crypt_set_keyring_key, crypt_status and
//   the plain/plain64/plain64be/essiv/benbi/null/eboiv/elephant/lmk/tcw IV
//   generators: argument order, error texts, key layout, IV construction)
// Related Linux source (v7.3-rc4):
//   Documentation/admin-guide/device-mapper/dm-crypt.rst, crypto/essiv.c.
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! dm-crypt on the crypto API: cipher specifications, IV generators, key
//! formats, `crypt` table arguments and their status line.
//!
//! A [`CryptEngine`] is what Linux's `struct crypt_config` holds for the
//! data path: the bulk skcipher transforms, allocated once by name through
//! [`narf_crypto::api`] (so the highest-priority tested driver serves them,
//! an AES-NI or VAES one where the CPU has it), keyed with the sub-keys of
//! a multi-key specification, and an IV generator. [`CryptEngine::crypt`]
//! transforms whole encryption sectors in place: it generates the IVs of a
//! run of sectors into a stack buffer and hands the run to the driver as
//! one multi-unit request ([`narf_crypto::api::SkcipherTfm::crypt_units_sync`]),
//! so a sector costs no allocation and the CPU drivers enter their SIMD
//! section once per run, not per sector.
//!
//! Both specification syntaxes Linux accepts are parsed:
//! `cipher[:keycount]-chainmode-ivmode[:ivopts]` (`aes-xts-plain64`,
//! `aes-cbc-essiv:sha256`, `aes:64-cbc-lmk`) and
//! `capi:<crypto API name>-ivmode[:ivopts]` (`capi:xts(aes)-plain64`). IV
//! generators: `plain`, `plain64`, `plain64be`, `essiv:<hash>`, `benbi`,
//! `null`, `eboiv`, `elephant`, `lmk` and `tcw`; `random` (and any AEAD or
//! `integrity:` table) parses but is refused with Linux's message for a
//! device without an integrity profile, which no NARF device has. ESSIV is
//! an IV generator here, not the `essiv(...)` crypto template: the IV is
//! `E(hash(subkey), le64(sector))` with `ecb(<cipher>)` from the registry.
//!
//! A refused table carries Linux's `ti->error` text and errno
//! ([`CtrError`]), checked in Linux's order (`crypt_ctr`), so `dmsetup`
//! and cryptsetup see the failure they would on Linux.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_crypto::api::{self, CryptoError, Dir, HashTfm, SkcipherTfm};
use narf_crypto::md5::Md5;
use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock};
use zeroize::Zeroizing;

use crate::dm_crypt_iv;
use crate::encrypted::{DmCryptError, DmCryptParams, EncryptedBlockDevice, KeyBytes, KeysScope};
use crate::registry::BlockDeviceSync;

/// Linux errno values a refused `crypt` table returns.
pub mod errno {
    /// No such algorithm.
    pub const ENOENT: i32 = 2;
    /// A size past what the format or the device holds.
    pub const E2BIG: i32 = 7;
    /// Allocation refused.
    pub const ENOMEM: i32 = 12;
    /// Permission denied.
    pub const EACCES: i32 = 13;
    /// No such device.
    pub const ENODEV: i32 = 19;
    /// Invalid argument.
    pub const EINVAL: i32 = 22;
    /// Read-only device.
    pub const EROFS: i32 = 30;
    /// Required key not available.
    pub const ENOKEY: i32 = 126;
    /// Key has been revoked.
    pub const EKEYREVOKED: i32 = 128;
}

/// A refused `crypt` target: Linux's `ti->error` text, which dm logs as
/// `device-mapper: table: <dev>: crypt: <message>`, and the errno the
/// table load fails with. Never contains key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CtrError {
    /// The message Linux sets.
    pub message: &'static str,
    /// Positive errno.
    pub errno: i32,
}

impl CtrError {
    /// An error with an explicit errno.
    pub const fn new(message: &'static str, errno: i32) -> Self {
        Self { message, errno }
    }

    const fn inval(message: &'static str) -> Self {
        Self::new(message, errno::EINVAL)
    }

    /// The cipher, or a transform its IV generator needs, is not in the
    /// crypto API ("Error allocating crypto tfm").
    pub fn is_missing_algorithm(&self) -> bool {
        self.message == ALLOC_TFM
    }

    /// The key does not fit the specification ("Error decoding and
    /// setting key").
    pub fn is_bad_key(&self) -> bool {
        self.message == SET_KEY
    }
}

impl core::fmt::Display for CtrError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.message)
    }
}

// `ti->error` texts, verbatim from Linux.
const NOT_ENOUGH_ARGS: &str = "Not enough arguments";
const KEY_SIZE: &str = "Cannot parse key size";
const FEATURE_COUNT: &str = "Invalid number of feature args";
const NOT_ENOUGH_FEATURES: &str = "Not enough feature arguments";
const INTEGRITY_ARGS: &str = "Invalid integrity arguments";
const INTEGRITY_PROFILE: &str = "Unknown integrity profile";
const INTEGRITY_KEY_SIZE: &str = "Invalid integrity_key_size argument";
const SECTOR_SIZE: &str = "Invalid feature value for sector_size";
const DEVICE_SIZE: &str = "Device size is not multiple of sector_size feature";
const FEATURES: &str = "Invalid feature arguments";
const BAD_SPEC: &str = "Bad cipher specification";
const KEY_COUNT: &str = "Bad cipher key count specification";
const IV_REQUIRED: &str = "IV mechanism required";
const ESSIV_DIGEST: &str = "Digest algorithm missing for ESSIV mode";
const CIPHER_STRINGS: &str = "Cannot allocate cipher strings";
const CIPHER_STRING: &str = "Cannot allocate cipher string";
const AEAD_SPEC: &str = "Invalid AEAD cipher spec";
const ALLOC_TFM: &str = "Error allocating crypto tfm";
const INVALID_IV: &str = "Invalid IV mode";
const SET_KEY: &str = "Error decoding and setting key";
const CREATE_IV: &str = "Error creating IV";
const INIT_IV: &str = "Error initialising IV";
const IV_OFFSET: &str = "Invalid iv_offset sector";
/// The message for a device the lookup callback cannot open.
pub const DEVICE_LOOKUP: &str = "Device lookup failed";
const DEVICE_SECTOR: &str = "Invalid device sector";
const INTEGRITY: &str = "Integrity profile not supported.";
/// dm core's default when a constructor fails without a message (Linux
/// does this for an `elephant` key over 64 bytes).
const UNKNOWN: &str = "Unknown error";
// dm-table's checks of the target against the device, as NARF words them.
const TOO_SMALL: &str = "Device too small for target";
const MISALIGNED: &str = "Target not aligned to the device's logical block size";

/// `CRYPTO_MAX_ALG_NAME`.
const MAX_ALG_NAME: usize = 128;
/// dm-crypt's `MAX_TAG_SIZE`.
const MAX_TAG_SIZE: u32 = 480;
/// Feature arguments `crypt_ctr_optional` accepts.
const MAX_FEATURES: u32 = 9;
/// `ELEPHANT_MAX_KEY_SIZE`.
const ELEPHANT_MAX_KEY: usize = 32;
/// `TCW_WHITENING_SIZE`.
const TCW_WHITENING: usize = 16;
/// `LMK_SEED_SIZE`: the seed buffer MD5 absorbs (16 key bytes, zero-padded).
const LMK_SEED: usize = 64;
/// Largest skcipher IV the generators build (HCTR2 takes 32).
const MAX_IV: usize = 64;
/// IV bytes generated per bulk request: 32 sectors of a 16-byte IV.
const IV_BATCH: usize = 512;
/// Most transforms one multi-key specification may ask for. Linux would
/// fail the allocation of a much larger array the same way.
const MAX_TFMS: u32 = 1024;

/// An IV generator (`crypt_iv_*_ops`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IvMode {
    /// Low 32 bits of the sector, little-endian.
    Plain,
    /// 64-bit sector, little-endian.
    Plain64,
    /// 64-bit sector, big-endian, at the end of the IV.
    Plain64Be,
    /// `E(hash(key), le64(sector))`.
    Essiv,
    /// Big-endian count of cipher blocks, from one (`benbi`).
    Benbi,
    /// All-zero IV.
    Null,
    /// The byte offset encrypted with the bulk key (BitLocker CBC).
    Eboiv,
    /// EBOIV plus the Elephant diffuser (older BitLocker).
    Elephant,
    /// loop-AES multi-key compatible MD5 IV.
    Lmk,
    /// TrueCrypt pre-4.1 CBC with whitening.
    Tcw,
    /// Random IV stored in integrity metadata.
    Random,
}

impl IvMode {
    /// The generator a specification names.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "plain" => Self::Plain,
            "plain64" => Self::Plain64,
            "plain64be" => Self::Plain64Be,
            "essiv" => Self::Essiv,
            "benbi" => Self::Benbi,
            "null" => Self::Null,
            "eboiv" => Self::Eboiv,
            "elephant" => Self::Elephant,
            "lmk" => Self::Lmk,
            "tcw" => Self::Tcw,
            "random" => Self::Random,
            _ => return None,
        })
    }

    /// Its name in a specification.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Plain64 => "plain64",
            Self::Plain64Be => "plain64be",
            Self::Essiv => "essiv",
            Self::Benbi => "benbi",
            Self::Null => "null",
            Self::Eboiv => "eboiv",
            Self::Elephant => "elephant",
            Self::Lmk => "lmk",
            Self::Tcw => "tcw",
            Self::Random => "random",
        }
    }
}

/// A parsed cipher specification (`crypt_ctr_cipher_old` / `_new`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CipherSpec<'a> {
    /// Crypto API name the bulk transforms are allocated by (`cbc(aes)`).
    /// For ESSIV this is the mode under the IV generator.
    pub api: String,
    /// Block cipher of the mode (`aes` of `xts(aes)`): the innermost
    /// parenthesised name, as Linux's ESSIV template finds it.
    pub cipher: Option<String>,
    /// IV generator name, unvalidated (`crypt_ctr_ivmode` checks it).
    pub ivmode: Option<&'a str>,
    /// IV generator options (the ESSIV hash).
    pub ivopts: Option<&'a str>,
    /// Number of transforms (the key count): a power of two.
    pub tfms_count: u32,
}

/// `strsep` on one delimiter: the text before it, and the rest after it
/// (`None` when it does not occur).
fn sep(s: &str, delim: char) -> (&str, Option<&str>) {
    match s.split_once(delim) {
        Some((head, rest)) => (head, Some(rest)),
        None => (s, None),
    }
}

/// `sscanf(s, "%u%c") == 1`: decimal digits and nothing else.
fn exact_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn exact_u32(s: &str) -> Option<u32> {
    exact_u64(s).and_then(|v| u32::try_from(v).ok())
}

/// The innermost parenthesised name: the last `(` to the first `)` after
/// it (Linux `essiv.c` `parse_cipher_name`).
fn innermost(api: &str) -> Option<String> {
    let open = api.rfind('(')?;
    let tail = &api[open + 1..];
    let close = tail.find(')')?;
    (close > 0).then(|| tail[..close].to_string())
}

/// Parse a cipher specification in either syntax. `aead` is set when the
/// table asks for authenticated encryption (`integrity:<n>:aead`), which
/// only the `capi:` syntax can name.
pub fn parse_cipher_spec(spec: &str, aead: bool) -> Result<CipherSpec<'_>, CtrError> {
    match spec.strip_prefix("capi:") {
        Some(rest) => parse_new(rest, aead),
        None => parse_old(spec, aead),
    }
}

fn parse_old(spec: &str, aead: bool) -> Result<CipherSpec<'_>, CtrError> {
    if spec.contains('(') || aead {
        return Err(CtrError::inval(BAD_SPEC));
    }
    // cipher[:keycount]-chainmode-ivmode[:ivopts]
    let (head, rest) = sep(spec, '-');
    let (cipher, keycount) = sep(head, ':');
    let tfms_count = match keycount {
        None => 1,
        Some(count) => exact_u32(count)
            .filter(|n| n.is_power_of_two())
            .ok_or(CtrError::inval(KEY_COUNT))?,
    };
    let (chainmode, rest) = match rest {
        Some(rest) => {
            let (mode, rest) = sep(rest, '-');
            (Some(mode), rest)
        }
        None => (None, None),
    };
    let (mut ivmode, ivopts) = match rest {
        Some(rest) => {
            let (mode, opts) = sep(rest, ':');
            (Some(mode), opts)
        }
        None => (None, None),
    };
    // A bare cipher name, or `cipher-plain`, is the original cbc-plain.
    let chainmode = match chainmode {
        Some(mode) if !(mode == "plain" && ivmode.is_none()) => mode,
        _ => {
            ivmode = Some("plain");
            "cbc"
        }
    };
    if chainmode != "ecb" && ivmode.is_none() {
        return Err(CtrError::inval(IV_REQUIRED));
    }
    let api = format!("{chainmode}({cipher})");
    let full = if ivmode == Some("essiv") {
        let Some(hash) = ivopts else {
            return Err(CtrError::inval(ESSIV_DIGEST));
        };
        format!("essiv({api},{hash})").len()
    } else {
        api.len()
    };
    if full >= MAX_ALG_NAME {
        return Err(CtrError::new(CIPHER_STRINGS, errno::ENOMEM));
    }
    Ok(CipherSpec {
        api,
        cipher: Some(cipher.to_string()),
        ivmode,
        ivopts,
        tfms_count,
    })
}

fn parse_new(rest: &str, aead: bool) -> Result<CipherSpec<'_>, CtrError> {
    // capi:cipher_api_spec-ivmode:ivopts; the options follow the last ':'
    // (a hash name may hold a '-'), the mode the last '-' before them.
    let (rest, ivopts) = match rest.rfind(':') {
        Some(at) => (&rest[..at], Some(&rest[at + 1..])),
        None => (rest, None),
    };
    let (api, ivmode) = match rest.rfind('-') {
        Some(at) => (&rest[..at], Some(&rest[at + 1..])),
        None => (rest, None),
    };
    if aead && api.starts_with("authenc(") {
        // `crypt_ctr_auth_cipher`: the MAC is the first argument.
        let start = api.find('(').map(|at| at + 1);
        let end = api.find(',');
        match (start, end) {
            (Some(start), Some(end)) if start < end => {}
            _ => return Err(CtrError::inval(AEAD_SPEC)),
        }
    }
    let tfms_count = if ivmode == Some("lmk") { 64 } else { 1 };
    if ivmode == Some("essiv") {
        let Some(hash) = ivopts else {
            return Err(CtrError::inval(ESSIV_DIGEST));
        };
        if format!("essiv({api},{hash})").len() >= MAX_ALG_NAME {
            return Err(CtrError::new(CIPHER_STRING, errno::ENOMEM));
        }
    }
    Ok(CipherSpec {
        api: api.to_string(),
        cipher: innermost(api),
        ivmode,
        ivopts,
        tfms_count,
    })
}

/// Encryption-sector geometry of an engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptOptions {
    /// Encryption sector (data unit) size: 512..=4096, a power of two.
    pub sector_size: u32,
    /// The IV counts encryption sectors instead of 512-byte sectors.
    pub iv_large_sectors: bool,
}

impl Default for CryptOptions {
    fn default() -> Self {
        Self {
            sector_size: 512,
            iv_large_sectors: false,
        }
    }
}

enum IvGen {
    None,
    Plain,
    Plain64,
    Plain64Be,
    Null,
    Essiv {
        hash: HashTfm,
        ecb: Vec<SkcipherTfm>,
    },
    /// `None`: the cipher's block size makes benbi impossible (refused
    /// when the key is set, as Linux's IV constructor runs then).
    Benbi(Option<u32>),
    Eboiv,
    Elephant(Option<SkcipherTfm>),
    Lmk(Option<Box<Zeroizing<[u8; LMK_SEED]>>>),
    Tcw(Option<Box<TcwKey>>),
    Random,
}

/// The key material of a `tcw` generator. In a box, like the `lmk` seed: the
/// engine itself is shared memory, the box is made in KEYS.
struct TcwKey {
    seed: Zeroizing<[u8; 16]>,
    whitening: Zeroizing<[u8; TCW_WHITENING]>,
}

/// The data path of one crypt target: transforms, key layout and IV
/// generator. Holds key material only inside the transforms and the IV
/// generator state, all of it KEYS memory: [`Self::set_key`], [`Self::crypt`]
/// and the drop enter KEYS by themselves. The engine is shared memory, for a
/// request may come from any domain and the last user may be in any.
pub struct CryptEngine {
    tfms: Vec<SkcipherTfm>,
    /// Bytes of IV the bulk transform takes.
    tfm_iv: usize,
    /// dm-crypt's IV buffer: at least 8 bytes when the cipher has an IV.
    iv_size: usize,
    block_size: usize,
    iv: IvGen,
    mode: Option<IvMode>,
    key_size: usize,
    key_parts: u32,
    key_extra: usize,
    sector_size: usize,
    sector_shift: u32,
    iv_large_sectors: bool,
    keyed: bool,
}

impl core::fmt::Debug for CryptEngine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CryptEngine")
            .field("driver", &self.driver())
            .field("tfms", &self.tfms.len())
            .field("iv", &self.mode)
            .field("key_size", &self.key_size)
            .field("sector_size", &self.sector_size)
            .finish_non_exhaustive()
    }
}

impl Drop for CryptEngine {
    /// The keys are wiped where they are, in KEYS. The transforms go with
    /// them; the lists that held them are the engine's own.
    fn drop(&mut self) {
        let _keys = KeysScope::enter();
        self.tfms.clear();
        self.iv = IvGen::None;
    }
}

impl CryptEngine {
    /// Allocate the transforms for `spec` and select its IV generator
    /// (`crypt_ctr_cipher` up to the key), for a key of `key_size` bytes.
    /// The engine encrypts nothing until [`Self::set_key`].
    pub fn prepare(spec: &str, key_size: usize, opts: CryptOptions) -> Result<Self, CtrError> {
        let parsed = parse_cipher_spec(spec, false)?;
        with_shared_alloc(|| Self::build(&parsed, key_size, opts, false))
    }

    /// An engine for a LUKS keyslot area, which cryptsetup encrypts in
    /// userspace (`crypto_storage.c`) rather than through dm-crypt: 512-byte
    /// sectors from IV 0, one key, the IV generators cryptsetup has
    /// (`plain`, `plain64`, `plain64be`, `essiv`, `benbi`, `null`, `eboiv`),
    /// and `benbi` counting blocks of the cipher, not of the mode.
    pub(crate) fn prepare_keyslot(spec: &str, key_size: usize) -> Result<Self, CtrError> {
        let parsed = parse_cipher_spec(spec, false)?;
        if parsed.tfms_count != 1 {
            return Err(CtrError::inval(BAD_SPEC));
        }
        with_shared_alloc(|| Self::build(&parsed, key_size, CryptOptions::default(), true))
    }

    fn build(
        spec: &CipherSpec<'_>,
        key_size: usize,
        opts: CryptOptions,
        keyslot: bool,
    ) -> Result<Self, CtrError> {
        let sector_size = opts.sector_size as usize;
        if !(512..=4096).contains(&sector_size) || !sector_size.is_power_of_two() {
            return Err(CtrError::inval(SECTOR_SIZE));
        }
        // crypt_alloc_tfms
        let alloc_error = |error: CryptoError| {
            CtrError::new(
                ALLOC_TFM,
                if error == CryptoError::NotFound {
                    errno::ENOENT
                } else {
                    errno::EINVAL
                },
            )
        };
        if spec.tfms_count > MAX_TFMS {
            return Err(CtrError::new(ALLOC_TFM, errno::ENOMEM));
        }
        let mut tfms = Vec::with_capacity(spec.tfms_count as usize);
        for _ in 0..spec.tfms_count {
            tfms.push(api::alloc_skcipher(&spec.api).map_err(alloc_error)?);
        }
        let tfm_iv = tfms[0].info().iv_size;
        let block_size = tfms[0].info().block_size;
        if tfm_iv > MAX_IV {
            return Err(CtrError::inval(ALLOC_TFM));
        }
        // The ESSIV template's transforms and checks (Linux allocates them
        // with the cipher, so a failure is a tfm allocation failure).
        let essiv = if spec.ivmode == Some("essiv") {
            let hash_name = spec.ivopts.unwrap_or_default();
            let hash = api::alloc_hash(hash_name).map_err(alloc_error)?;
            let cipher = spec.cipher.as_deref().ok_or(CtrError::inval(ALLOC_TFM))?;
            let ecb_name = format!("ecb({cipher})");
            let mut ecb = Vec::with_capacity(tfms.len());
            for _ in 0..tfms.len() {
                ecb.push(api::alloc_skcipher(&ecb_name).map_err(alloc_error)?);
            }
            // `essiv_supported_algorithms`: an unkeyed hash whose digest
            // lies in the cipher's key range (a size inside it that the
            // cipher still refuses fails at setkey), and a cipher block
            // the size of the mode's IV.
            let info = ecb[0].info();
            let digest = hash.digest_size();
            let min = info.key_sizes.iter().copied().min().unwrap_or(0);
            let max = info.key_sizes.iter().copied().max().unwrap_or(0);
            if !hash.info().key_sizes.is_empty()
                || !(min..=max).contains(&digest)
                || info.block_size != tfm_iv
            {
                return Err(CtrError::inval(ALLOC_TFM));
            }
            Some((hash, ecb))
        } else {
            None
        };

        // crypt_ctr_ivmode
        let iv_size = if tfm_iv > 0 { tfm_iv.max(8) } else { 0 };
        let mut ivmode = spec.ivmode;
        if iv_size == 0 && ivmode.is_some() {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "device-mapper: crypt: Selected cipher does not support IVs"
            );
            ivmode = None;
        }
        let mode = match ivmode {
            None => None,
            Some(name) => Some(IvMode::from_name(name).ok_or(CtrError::inval(INVALID_IV))?),
        };
        if keyslot
            && matches!(
                mode,
                Some(IvMode::Elephant | IvMode::Lmk | IvMode::Tcw | IvMode::Random)
            )
        {
            return Err(CtrError::inval(INVALID_IV));
        }
        let mut key_parts = spec.tfms_count;
        let mut key_extra = 0;
        match mode {
            Some(IvMode::Elephant) => {
                key_parts = 2;
                key_extra = key_size / 2;
                if key_extra > ELEPHANT_MAX_KEY {
                    return Err(CtrError::inval(UNKNOWN));
                }
            }
            Some(IvMode::Lmk) => {
                if key_size % key_parts as usize != 0 {
                    key_parts += 1;
                    key_extra = key_size / key_parts as usize;
                }
            }
            Some(IvMode::Tcw) => {
                key_parts += 2;
                key_extra = iv_size + TCW_WHITENING;
            }
            _ => {}
        }
        let iv = match mode {
            None => IvGen::None,
            Some(IvMode::Plain) => IvGen::Plain,
            Some(IvMode::Plain64) => IvGen::Plain64,
            Some(IvMode::Plain64Be) => IvGen::Plain64Be,
            Some(IvMode::Null) => IvGen::Null,
            Some(IvMode::Essiv) => match essiv {
                Some((hash, ecb)) => IvGen::Essiv { hash, ecb },
                None => return Err(CtrError::inval(ALLOC_TFM)),
            },
            Some(IvMode::Benbi) => {
                // dm-crypt counts blocks of the transform (one byte for a
                // stream mode); cryptsetup's keyslot code counts blocks of
                // the cipher under it.
                let bs = if keyslot {
                    let cipher = spec.cipher.as_deref().ok_or(CtrError::inval(ALLOC_TFM))?;
                    api::alloc_skcipher(&format!("ecb({cipher})"))
                        .map_err(alloc_error)?
                        .info()
                        .block_size
                } else {
                    block_size
                };
                IvGen::Benbi((bs.is_power_of_two() && bs <= 512).then(|| 9 - bs.trailing_zeros()))
            }
            Some(IvMode::Eboiv) => IvGen::Eboiv,
            Some(IvMode::Elephant) => IvGen::Elephant(None),
            Some(IvMode::Lmk) => IvGen::Lmk(None),
            Some(IvMode::Tcw) => IvGen::Tcw(None),
            Some(IvMode::Random) => IvGen::Random,
        };
        Ok(Self {
            tfms,
            tfm_iv,
            iv_size,
            block_size,
            iv,
            mode,
            key_size,
            key_parts,
            key_extra,
            sector_size,
            sector_shift: sector_size.trailing_zeros() - 9,
            iv_large_sectors: opts.iv_large_sectors,
            keyed: false,
        })
    }

    /// Key the engine (`crypt_set_key`, then the IV generator's
    /// constructor and initialisation). `key` is the whole table key: the
    /// sub-keys of a multi-key specification, then any IV-generator key
    /// (LMK seed, TCW seed and whitening, Elephant key). Safe to repeat
    /// with another key of the same size (a LUKS keyslot per candidate).
    /// `key` may be the caller's own memory.
    pub fn set_key(&mut self, key: &[u8]) -> Result<(), CtrError> {
        KeyBytes::copy_of(key).with(|key| self.set_key_in_keys(key))
    }

    /// [`Self::set_key`] in KEYS, where `key` is.
    fn set_key_in_keys(&mut self, key: &[u8]) -> Result<(), CtrError> {
        self.keyed = false;
        if key.len() != self.key_size {
            return Err(CtrError::inval(SET_KEY));
        }
        // crypt_setkey: sub-key i keys transform i.
        let count = self.tfms.len();
        let subkey = self
            .key_size
            .checked_sub(self.key_extra)
            .map(|bytes| bytes >> count.trailing_zeros())
            .ok_or(CtrError::inval(SET_KEY))?;
        for (index, tfm) in self.tfms.iter_mut().enumerate() {
            tfm.setkey(&key[index * subkey..(index + 1) * subkey])
                .map_err(|_| CtrError::inval(SET_KEY))?;
        }
        if let IvGen::Essiv { hash, ecb } = &mut self.iv {
            for (index, tfm) in ecb.iter_mut().enumerate() {
                let salt = Zeroizing::new(
                    hash.digest_sync(&key[index * subkey..(index + 1) * subkey])
                        .map_err(|_| CtrError::inval(SET_KEY))?,
                );
                tfm.setkey(&salt).map_err(|_| CtrError::inval(SET_KEY))?;
            }
        }
        self.iv_ctr()?;
        self.iv_init(key)?;
        self.keyed = true;
        Ok(())
    }

    /// The IV generators' constructors (`crypt_iv_*_ctr`); dm-crypt reports
    /// each failure as "Error creating IV".
    fn iv_ctr(&self) -> Result<(), CtrError> {
        let ok = match &self.iv {
            IvGen::Benbi(shift) => shift.is_some(),
            // NARF: the LMK and TCW IVs are 16 bytes (an MD5 state, a
            // seed of two 8-byte halves); Linux reads past them for more.
            IvGen::Lmk(_) => self.sector_size == 512 && self.iv_size <= 16,
            IvGen::Tcw(_) => {
                self.sector_size == 512
                    && self.iv_size <= 16
                    && self.key_size > self.iv_size + TCW_WHITENING
            }
            IvGen::Eboiv | IvGen::Elephant(_) => self.block_size == self.iv_size,
            _ => true,
        };
        if ok {
            Ok(())
        } else {
            Err(CtrError::inval(CREATE_IV))
        }
    }

    /// The IV generators' key setup (`crypt_iv_*_init`).
    fn iv_init(&mut self, key: &[u8]) -> Result<(), CtrError> {
        let init = CtrError::inval(INIT_IV);
        let tfms = self.tfms.len();
        match &mut self.iv {
            IvGen::Lmk(seed) => {
                *seed = None;
                if self.key_parts != tfms as u32 {
                    // The seed is the key after the 64 transform keys, all
                    // `key_size / key_parts` bytes.
                    let at = tfms * (self.key_size / self.key_parts as usize);
                    let bytes = key.get(at..at + 16).ok_or(init)?;
                    let mut buf = Box::new(Zeroizing::new([0u8; LMK_SEED]));
                    buf[..16].copy_from_slice(bytes);
                    *seed = Some(buf);
                }
            }
            IvGen::Tcw(slot) => {
                let at = self.key_size - self.iv_size - TCW_WHITENING;
                let mut tcw = Box::new(TcwKey {
                    seed: Zeroizing::new([0; 16]),
                    whitening: Zeroizing::new([0; TCW_WHITENING]),
                });
                tcw.seed[..self.iv_size].copy_from_slice(&key[at..at + self.iv_size]);
                tcw.whitening
                    .copy_from_slice(&key[at + self.iv_size..at + self.iv_size + TCW_WHITENING]);
                *slot = Some(tcw);
            }
            IvGen::Elephant(tfm) => {
                if tfm.is_none() {
                    *tfm = Some(api::alloc_skcipher("ecb(aes)").map_err(|_| init)?);
                }
                if let Some(tfm) = tfm {
                    tfm.setkey(&key[self.key_size - self.key_extra..])
                        .map_err(|_| init)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The selected bulk driver (`cra_driver_name`), e.g. `xts-aes-aesni`.
    pub fn driver(&self) -> &str {
        &self.tfms[0].info().driver
    }

    /// The IV generator in use (`None` for a cipher without an IV).
    pub fn iv_mode(&self) -> Option<IvMode> {
        self.mode
    }

    /// Key length in bytes the engine takes.
    pub fn key_size(&self) -> usize {
        self.key_size
    }

    /// Encryption sector size.
    pub fn sector_size(&self) -> usize {
        self.sector_size
    }

    /// Whether the table needs an integrity profile (the `random` IV).
    pub fn needs_integrity(&self) -> bool {
        matches!(self.iv, IvGen::Random)
    }

    /// Encrypt or decrypt whole encryption sectors in place. `cc_sector`
    /// is dm-crypt's sector of the first: the 512-byte sector number with
    /// the IV offset added (`cc_sector`), a multiple of the sector size in
    /// 512-byte units. `data` may be the caller's own memory.
    pub fn crypt(&self, dir: Dir, cc_sector: u64, data: &mut [u8]) -> Result<(), CryptoError> {
        if !self.keyed {
            return Err(CryptoError::NoKey);
        }
        if data.is_empty() || narf_memory::is_shared(data) {
            let _keys = KeysScope::enter();
            return self.crypt_in_keys(dir, cc_sector, data);
        }
        // The caller's domain keeps this buffer to itself, so KEYS cannot
        // work on it.
        let mut shared = Zeroizing::new(with_shared_alloc(|| data.to_vec()));
        {
            let _keys = KeysScope::enter();
            self.crypt_in_keys(dir, cc_sector, &mut shared)?;
        }
        data.copy_from_slice(&shared);
        Ok(())
    }

    /// [`Self::crypt`] in KEYS, on memory KEYS reaches.
    fn crypt_in_keys(&self, dir: Dir, cc_sector: u64, data: &mut [u8]) -> Result<(), CryptoError> {
        let ss = self.sector_size;
        if data.len() % ss != 0 {
            return Err(CryptoError::BadLength);
        }
        let step = (ss >> 9) as u64;
        let mask = (self.tfms.len() - 1) as u64;
        let per_batch = if self.tfm_iv == 0 {
            usize::MAX
        } else {
            IV_BATCH / self.tfm_iv
        };
        let units = data.len() / ss;
        let mut unit = 0;
        while unit < units {
            let first = cc_sector.wrapping_add(unit as u64 * step);
            let index = first & mask;
            let mut count = 1;
            while unit + count < units
                && count < per_batch
                && first.wrapping_add(count as u64 * step) & mask == index
            {
                count += 1;
            }
            self.crypt_run(
                dir,
                index as usize,
                first,
                &mut data[unit * ss..(unit + count) * ss],
            )?;
            unit += count;
        }
        Ok(())
    }

    /// One bulk request: `data` is consecutive sectors from `first`, all
    /// under transform `index`, at most [`IV_BATCH`] bytes of IVs.
    fn crypt_run(
        &self,
        dir: Dir,
        index: usize,
        first: u64,
        data: &mut [u8],
    ) -> Result<(), CryptoError> {
        let ss = self.sector_size;
        let step = (ss >> 9) as u64;
        let units = data.len() / ss;
        let write = dir == Dir::Encrypt;
        let mut iv_buf = Zeroizing::new([0u8; IV_BATCH]);
        let ivs = &mut iv_buf[..units * self.tfm_iv];
        for (k, unit) in data.chunks_exact_mut(ss).enumerate() {
            let cc = first.wrapping_add(k as u64 * step);
            let iv_sector = if self.iv_large_sectors {
                cc >> self.sector_shift
            } else {
                cc
            };
            // Before the cipher: TCW reads lose their whitening, Elephant
            // writes gain their diffusion.
            match &self.iv {
                IvGen::Tcw(Some(tcw)) if !write => {
                    dm_crypt_iv::tcw_whiten(&tcw.whitening, iv_sector, unit);
                }
                IvGen::Elephant(Some(tfm)) if write => {
                    let ks = self.elephant_key(tfm, iv_sector)?;
                    dm_crypt_iv::elephant(&ks, unit, true);
                }
                _ => {}
            }
            let iv = &mut ivs[k * self.tfm_iv..(k + 1) * self.tfm_iv];
            self.gen_iv(iv_sector, unit, write, iv);
        }
        // IVs that are themselves encrypted: one request for the run.
        match &self.iv {
            IvGen::Essiv { ecb, .. } => {
                let len = ivs.len();
                ecb[index].crypt_units_sync(&[], len, ivs, Dir::Encrypt)?;
            }
            IvGen::Eboiv | IvGen::Elephant(_) => {
                // E(K, 0) under IV = le64(byte offset), with transform 0
                // (`any_tfm`) whatever the sector's key index.
                let mut out = Zeroizing::new([0u8; IV_BATCH]);
                let out = &mut out[..ivs.len()];
                self.tfms[0].crypt_units_sync(ivs, self.tfm_iv, out, Dir::Encrypt)?;
                ivs.copy_from_slice(out);
            }
            _ => {}
        }
        self.tfms[index].crypt_units_sync(ivs, ss, data, dir)?;
        // After the cipher.
        for (k, unit) in data.chunks_exact_mut(ss).enumerate() {
            let cc = first.wrapping_add(k as u64 * step);
            let iv_sector = if self.iv_large_sectors {
                cc >> self.sector_shift
            } else {
                cc
            };
            match &self.iv {
                IvGen::Lmk(seed) if !write => {
                    let iv = lmk_iv(seed.as_deref().map(|s| &**s), iv_sector, unit);
                    for (byte, mask) in unit.iter_mut().zip(iv.iter().take(self.iv_size)) {
                        *byte ^= mask;
                    }
                }
                IvGen::Tcw(Some(tcw)) if write => {
                    dm_crypt_iv::tcw_whiten(&tcw.whitening, iv_sector, unit);
                }
                IvGen::Elephant(Some(tfm)) if !write => {
                    let ks = self.elephant_key(tfm, iv_sector)?;
                    dm_crypt_iv::elephant(&ks, unit, false);
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The Elephant sector key `E(Kd, e(s)) ‖ E(Kd, e'(s))`, `e(s)` the
    /// sector's byte offset (little-endian) and `e'(s)` the same with the
    /// last byte 0x80.
    fn elephant_key(
        &self,
        tfm: &SkcipherTfm,
        iv_sector: u64,
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let mut ks = Zeroizing::new([0u8; 32]);
        let offset = iv_sector
            .wrapping_mul(self.sector_size as u64)
            .to_le_bytes();
        ks[..8].copy_from_slice(&offset);
        ks[16..24].copy_from_slice(&offset);
        ks[31] = 0x80;
        tfm.crypt_units_sync(&[], 32, &mut ks[..], Dir::Encrypt)?;
        Ok(ks)
    }

    /// Fill `iv` (the transform's IV bytes) for sector `iv_sector`. `unit`
    /// is the sector's plaintext on a write (LMK hashes it).
    fn gen_iv(&self, iv_sector: u64, unit: &[u8], write: bool, iv: &mut [u8]) {
        let n = self.iv_size;
        let mut full = Zeroizing::new([0u8; MAX_IV]);
        match &self.iv {
            IvGen::None | IvGen::Null | IvGen::Random => {}
            IvGen::Plain => full[..4].copy_from_slice(&(iv_sector as u32).to_le_bytes()),
            IvGen::Plain64 | IvGen::Essiv { .. } => {
                full[..8].copy_from_slice(&iv_sector.to_le_bytes());
            }
            IvGen::Plain64Be => full[n - 8..n].copy_from_slice(&iv_sector.to_be_bytes()),
            IvGen::Benbi(shift) => {
                let blocks = (iv_sector << shift.unwrap_or(0)).wrapping_add(1);
                full[n - 8..n].copy_from_slice(&blocks.to_be_bytes());
            }
            IvGen::Eboiv | IvGen::Elephant(_) => {
                let offset = iv_sector.wrapping_mul(self.sector_size as u64);
                full[..8].copy_from_slice(&offset.to_le_bytes());
            }
            IvGen::Lmk(seed) => {
                if write {
                    let state = lmk_iv(seed.as_deref().map(|s| &**s), iv_sector, unit);
                    full[..16].copy_from_slice(&state[..]);
                }
            }
            // Never encrypts without its key: `crypt` refuses.
            IvGen::Tcw(None) => {}
            IvGen::Tcw(Some(tcw)) => {
                let sector = iv_sector.to_le_bytes();
                for (index, out) in full[..n].iter_mut().enumerate() {
                    *out = tcw.seed[index] ^ sector[index % 8];
                }
            }
        }
        iv.copy_from_slice(&full[..iv.len()]);
    }
}

/// The LMK IV of a 512-byte sector: the raw MD5 chaining state (no
/// padding) after the seed (if any), blocks 1..31 of the plaintext and the
/// sector trailer (`crypt_iv_lmk_one`).
fn lmk_iv(seed: Option<&[u8; LMK_SEED]>, iv_sector: u64, plain: &[u8]) -> Zeroizing<[u8; 16]> {
    let mut md5 = Md5::new();
    if let Some(seed) = seed {
        md5.update(seed);
    }
    md5.update(&plain[16..512]);
    let mut trailer = [0u8; 16];
    trailer[..4].copy_from_slice(&(iv_sector as u32).to_le_bytes());
    let high = ((iv_sector >> 32) as u32 & 0x00ff_ffff) | 0x8000_0000;
    trailer[4..8].copy_from_slice(&high.to_le_bytes());
    trailer[8..12].copy_from_slice(&4024u32.to_le_bytes());
    md5.update(&trailer);
    // 64 + 496 + 16 (or 496 + 16) bytes: whole blocks, so the state exists.
    Zeroizing::new(md5.chaining_state().unwrap_or([0; 16]))
}

// ── Table keys ──────────────────────────────────────────────────────

/// A key payload, wiped on drop.
pub type KeyPayload = Zeroizing<Vec<u8>>;

/// Kernel keyring lookup for `:<size>:<type>:<description>` table keys
/// (Linux `request_key`): the payload of the live key of that type and
/// description, or a positive errno (`ENOKEY`, `EKEYREVOKED`, ...).
pub type KeyringLookup = fn(key_type: &str, description: &str) -> Result<KeyPayload, i32>;

static KEYRING: IrqSafeSpinLock<Option<KeyringLookup>> = IrqSafeSpinLock::new(None);

/// Install the keyring NARF's `add_key` fills (`None` removes it),
/// returning the one installed before. Without one, a keyring key is
/// refused as by a Linux kernel without `CONFIG_KEYS`.
pub fn install_keyring_lookup(lookup: Option<KeyringLookup>) -> Option<KeyringLookup> {
    core::mem::replace(&mut *KEYRING.lock(), lookup)
}

fn keyring() -> Option<KeyringLookup> {
    *KEYRING.lock()
}

/// The key argument of a table line.
#[derive(Debug)]
enum KeyArg<'a> {
    /// Hex digits; the key is `len / 2` bytes (a trailing odd digit is
    /// ignored, as `hex2bin` ignores it). `-` is the empty key.
    Hex(&'a str),
    /// `:<size>:<type>:<description>`: `type:description` here.
    Keyring(&'a str),
}

/// `get_key_size`: the key length a key argument declares.
fn key_size(arg: &str) -> Result<(usize, KeyArg<'_>), CtrError> {
    let Some(rest) = arg.strip_prefix(':') else {
        return Ok((arg.len() / 2, KeyArg::Hex(arg)));
    };
    if keyring().is_none() {
        return Err(CtrError::inval(KEY_SIZE));
    }
    let (size, desc) = rest.split_once(':').ok_or(CtrError::inval(KEY_SIZE))?;
    let size = exact_u32(size).ok_or(CtrError::inval(KEY_SIZE))?;
    Ok((size as usize, KeyArg::Keyring(desc)))
}

/// The key of a key argument, in KEYS (`crypt_set_key` /
/// `crypt_set_keyring_key`). `arg` is the caller's memory, which KEYS does not
/// reach. Errors are "Error decoding and setting key".
fn key_material(size: usize, arg: &KeyArg<'_>) -> Result<KeyBytes, CtrError> {
    let fail = CtrError::inval(SET_KEY);
    match arg {
        KeyArg::Hex(hex) => {
            if size == 0 && *hex != "-" {
                return Err(fail);
            }
            KeyBytes::from_hex(size, hex).ok_or(fail)
        }
        KeyArg::Keyring(spec) => {
            let (key_type, desc) = spec.split_once(':').ok_or(fail)?;
            // Only the user-payload types: NARF has no encrypted or
            // trusted keys, which Linux refuses the same way without them.
            if desc.is_empty() || !matches!(key_type, "logon" | "user") {
                return Err(fail);
            }
            let lookup = keyring().ok_or(fail)?;
            // Not in KEYS: a key that has to be constructed is waited for, and
            // belongs to the keyrings of the caller.
            let payload = lookup(key_type, desc).map_err(|errno| CtrError::new(SET_KEY, errno))?;
            if payload.len() != size {
                return Err(fail);
            }
            Ok(KeyBytes::copy_of(&payload))
        }
    }
}

// ── Table features and status ──────────────────────────────────────

/// The optional arguments of a crypt table (`crypt_ctr_optional`). The
/// queueing flags change nothing here (NARF encrypts in the submitting
/// context) but are kept so the status line reports them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptFeatures {
    /// Forward discards to the device.
    pub allow_discards: bool,
    /// Encrypt on the submitting CPU.
    pub same_cpu_crypt: bool,
    /// High-priority crypt workqueues.
    pub high_priority: bool,
    /// Submit writes from the crypt CPUs.
    pub submit_from_crypt_cpus: bool,
    /// Decrypt reads without the workqueue.
    pub no_read_workqueue: bool,
    /// Encrypt writes without the workqueue.
    pub no_write_workqueue: bool,
    /// `integrity:<tag size>:<aead|none>` (always refused: no device has
    /// an integrity profile).
    pub integrity: Option<(u32, String)>,
    /// Encryption sector size.
    pub sector_size: u32,
    /// IVs count encryption sectors.
    pub iv_large_sectors: bool,
    /// `integrity_key_size:<bytes>`.
    pub integrity_key_size: Option<u32>,
}

impl Default for CryptFeatures {
    fn default() -> Self {
        Self {
            allow_discards: false,
            same_cpu_crypt: false,
            high_priority: false,
            submit_from_crypt_cpus: false,
            no_read_workqueue: false,
            no_write_workqueue: false,
            integrity: None,
            sector_size: 512,
            iv_large_sectors: false,
            integrity_key_size: None,
        }
    }
}

impl CryptFeatures {
    /// The features cryptsetup gives a LUKS mapping of `sector_size`:
    /// `sector_size:<n> iv_large_sectors` unless 512.
    pub fn luks(sector_size: u32) -> Self {
        Self {
            sector_size,
            iv_large_sectors: sector_size != 512,
            ..Self::default()
        }
    }

    /// Parse the feature group `args` (count first) for a target of
    /// `len_sectors`.
    pub fn parse(args: &[&str], len_sectors: u64) -> Result<Self, CtrError> {
        let mut features = Self::default();
        // dm_read_arg_group: a count of at most 9 and at most the rest.
        let count = args
            .first()
            .and_then(|count| exact_u32(count))
            .filter(|&n| n <= MAX_FEATURES && (n as usize) < args.len())
            .ok_or(CtrError::inval(FEATURE_COUNT))?;
        for index in 0..count as usize {
            let option = *args
                .get(index + 1)
                .ok_or(CtrError::inval(NOT_ENOUGH_FEATURES))?;
            let lower = option.to_ascii_lowercase();
            match lower.as_str() {
                "allow_discards" => features.allow_discards = true,
                "same_cpu_crypt" => features.same_cpu_crypt = true,
                "high_priority" => features.high_priority = true,
                "submit_from_crypt_cpus" => features.submit_from_crypt_cpus = true,
                "no_read_workqueue" => features.no_read_workqueue = true,
                "no_write_workqueue" => features.no_write_workqueue = true,
                "iv_large_sectors" => features.iv_large_sectors = true,
                _ => features.parse_valued(option, len_sectors)?,
            }
        }
        Ok(features)
    }

    /// The `name:value` features, matched case-sensitively as Linux's
    /// `sscanf` patterns are.
    fn parse_valued(&mut self, option: &str, len_sectors: u64) -> Result<(), CtrError> {
        if let Some(rest) = option.strip_prefix("integrity:") {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 {
                let tag = rest[..digits]
                    .parse::<u64>()
                    .ok()
                    .and_then(|v| u32::try_from(v).ok())
                    .filter(|&v| v != 0 && v <= MAX_TAG_SIZE)
                    .ok_or(CtrError::inval(INTEGRITY_ARGS))?;
                let profile = rest[digits..]
                    .strip_prefix(':')
                    .ok_or(CtrError::inval(INTEGRITY_PROFILE))?;
                if !profile.eq_ignore_ascii_case("aead") && !profile.eq_ignore_ascii_case("none") {
                    return Err(CtrError::inval(INTEGRITY_PROFILE));
                }
                self.integrity = Some((tag, profile.to_string()));
                return Ok(());
            }
        }
        if let Some(value) = option
            .strip_prefix("integrity_key_size:")
            .and_then(exact_u64)
        {
            let value = u32::try_from(value)
                .ok()
                .filter(|&v| v != 0)
                .ok_or(CtrError::inval(INTEGRITY_KEY_SIZE))?;
            self.integrity_key_size = Some(value);
            return Ok(());
        }
        if let Some(value) = option.strip_prefix("sector_size:").and_then(exact_u64) {
            if !(512..=4096).contains(&value) || !value.is_power_of_two() {
                return Err(CtrError::inval(SECTOR_SIZE));
            }
            if len_sectors & (value / 512 - 1) != 0 {
                return Err(CtrError::inval(DEVICE_SIZE));
            }
            self.sector_size = value as u32;
            return Ok(());
        }
        Err(CtrError::inval(FEATURES))
    }

    /// Whether the table asks for AEAD (`integrity:<n>:aead`).
    pub fn aead(&self) -> bool {
        self.integrity
            .as_ref()
            .is_some_and(|(_, profile)| profile.eq_ignore_ascii_case("aead"))
    }

    /// Append the feature group as `crypt_status` prints it: the count,
    /// then the set features in Linux's fixed order.
    pub fn write_status(&self, out: &mut String) {
        let mut words: Vec<String> = Vec::new();
        let flags = [
            (self.allow_discards, "allow_discards"),
            (self.same_cpu_crypt, "same_cpu_crypt"),
            (self.high_priority, "high_priority"),
            (self.submit_from_crypt_cpus, "submit_from_crypt_cpus"),
            (self.no_read_workqueue, "no_read_workqueue"),
            (self.no_write_workqueue, "no_write_workqueue"),
        ];
        words.extend(
            flags
                .iter()
                .filter(|(on, _)| *on)
                .map(|(_, w)| w.to_string()),
        );
        if let Some((tag, profile)) = &self.integrity {
            words.push(format!("integrity:{tag}:{profile}"));
        }
        if self.sector_size != 512 {
            words.push(format!("sector_size:{}", self.sector_size));
        }
        if self.iv_large_sectors {
            words.push("iv_large_sectors".to_string());
        }
        if let Some(size) = self.integrity_key_size {
            words.push(format!("integrity_key_size:{size}"));
        }
        if !words.is_empty() {
            out.push_str(&format!(" {} {}", words.len(), words.join(" ")));
        }
    }
}

/// What a crypt target's table status prints besides its geometry: no key
/// material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptTableInfo {
    /// The cipher specification, verbatim.
    pub cipher: String,
    /// Key length in bytes.
    pub key_size: usize,
    /// `type:description` of a keyring key.
    pub key_string: Option<String>,
    /// The optional arguments.
    pub features: CryptFeatures,
}

impl CryptTableInfo {
    /// `crypt_status(STATUSTYPE_TABLE)`: `<cipher> <key> <iv_offset>
    /// <device> <start>[ <count> <features>...]`. A hex key prints as that
    /// many zero digits (the length cryptsetup compares, never the key; Linux
    /// prints the key itself), a keyring key as `:<size>:<type>:<desc>`, no
    /// key as `-`.
    pub fn status(&self, iv_offset: u64, device: &str, start: u64) -> String {
        let key = match (&self.key_string, self.key_size) {
            (Some(desc), size) => format!(":{size}:{desc}"),
            (None, 0) => "-".to_string(),
            (None, size) => "0".repeat(size * 2),
        };
        let mut out = format!("{} {key} {iv_offset} {device} {start}", self.cipher);
        self.features.write_status(&mut out);
        out
    }
}

/// Construct a crypt target from its table arguments (Linux `crypt_ctr`):
/// `<cipher> <key> <iv_offset> <device> <start> [<#features> <feature>...]`
/// for a target of `len_sectors`. `lookup` opens the device argument
/// (`dm_get_device`), returning it with whatever the caller wants back; its
/// errors should carry [`DEVICE_LOOKUP`]. Checks run in Linux's order, so
/// the first problem reported is the one Linux reports. Trailing arguments
/// past the declared features are ignored, as Linux ignores them.
pub fn crypt_ctr<D>(
    params: &str,
    len_sectors: u64,
    lookup: impl FnOnce(&str) -> Result<(TcbArc<dyn BlockDeviceSync>, D), CtrError>,
) -> Result<(EncryptedBlockDevice, D), CtrError> {
    let argv: Vec<&str> = params.split_ascii_whitespace().collect();
    if argv.len() < 5 {
        return Err(CtrError::inval(NOT_ENOUGH_ARGS));
    }
    let (size, key_arg) = key_size(argv[1])?;
    let features = if argv.len() > 5 {
        CryptFeatures::parse(&argv[5..], len_sectors)?
    } else {
        CryptFeatures::default()
    };
    let engine = if features.aead() {
        check_aead(argv[0], size, &key_arg)?;
        None
    } else {
        let mut engine = CryptEngine::prepare(
            argv[0],
            size,
            CryptOptions {
                sector_size: features.sector_size,
                iv_large_sectors: features.iv_large_sectors,
            },
        )?;
        key_material(size, &key_arg)?.with(|key| engine.set_key(key))?;
        Some(engine)
    };
    let scale = u64::from(features.sector_size / 512);
    let iv_offset = exact_u64(argv[2])
        .filter(|offset| offset % scale == 0)
        .ok_or(CtrError::inval(IV_OFFSET))?;
    let (inner, extra) = lookup(argv[3])?;
    let start = exact_u64(argv[4]).ok_or(CtrError::inval(DEVICE_SECTOR))?;
    let engine = match engine {
        Some(engine) if !engine.needs_integrity() && features.integrity.is_none() => engine,
        _ => return Err(CtrError::inval(INTEGRITY)),
    };
    let params = DmCryptParams {
        data_offset_sectors: start,
        length_sectors: len_sectors,
        iv_offset_sectors: iv_offset,
        sector_size: features.sector_size,
        iv_large_sectors: features.iv_large_sectors,
    };
    let info = CryptTableInfo {
        cipher: argv[0].to_string(),
        key_size: size,
        key_string: match key_arg {
            KeyArg::Keyring(desc) => Some(desc.to_string()),
            KeyArg::Hex(_) => None,
        },
        features,
    };
    let device =
        EncryptedBlockDevice::from_engine(inner, engine, params, info).map_err(|e| match e {
            DmCryptError::OutOfRange => CtrError::inval(TOO_SMALL),
            _ => CtrError::inval(MISALIGNED),
        })?;
    Ok((device, extra))
}

/// The cipher and key checks of an AEAD table: the AEAD must exist and the
/// IV mode and key must parse. The table is refused afterwards anyway (no
/// integrity profile), so no AEAD is keyed.
fn check_aead(spec: &str, size: usize, key: &KeyArg<'_>) -> Result<(), CtrError> {
    let parsed = parse_cipher_spec(spec, true)?;
    if let Some(mac) = parsed
        .api
        .strip_prefix("authenc(")
        .and_then(|rest| rest.split(',').next())
    {
        api::alloc_hash(mac).map_err(|_| CtrError::new(AEAD_SPEC, errno::ENOENT))?;
    }
    let name = match (parsed.ivmode, parsed.ivopts) {
        (Some("essiv"), Some(hash)) => format!("essiv({},{hash})", parsed.api),
        _ => parsed.api.clone(),
    };
    let tfm = api::alloc_aead(&name).map_err(|_| CtrError::new(ALLOC_TFM, errno::ENOENT))?;
    if tfm.info().iv_size > 0 {
        if let Some(mode) = parsed.ivmode {
            IvMode::from_name(mode).ok_or(CtrError::inval(INVALID_IV))?;
        }
    }
    key_material(size, key).map(drop)
}

#[path = "dm_crypt_spec_tests.rs"]
mod spec_tests;
