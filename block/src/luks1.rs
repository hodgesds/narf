// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Read-only LUKS1 metadata parsing and passphrase-based keyslot unlock.
//!
//! This module deliberately does not format volumes or edit keyslots. Its
//! scope is opening an existing volume: the header's cipher specification
//! (`aes-xts-plain64`, `aes-cbc-essiv:sha256`, ...) through the dm-crypt
//! parser and the crypto API, both for the keyslot areas (as cryptsetup
//! encrypts them, [`CryptEngine::prepare_keyslot`]) and for the payload;
//! PBKDF2 and the anti-forensic diffusion with any hash the API has
//! (SHA-1/256/512 on dedicated PBKDF2 code).
//!
//! The on-disk structures (the `phdr` fields and offsets, keyslot layout,
//! anti-forensic split with its hash diffusion, master-key digest) follow
//! the LUKS1 On-Disk Format Specification, version 1.2.3, by Clemens
//! Fruhwirth. The payload sector/IV behaviour is cross-checked against
//! Linux `drivers/md/dm-crypt.c`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_crypto::api::{self, Dir};
use narf_crypto::pbkdf2::{pbkdf2_hmac_sha1, pbkdf2_hmac_sha256, pbkdf2_hmac_sha512};
use narf_crypto::pbkdf2_sha1::Sha1;
use narf_crypto::sha256::Sha256;
use narf_crypto::sha512::Sha512;
use narf_crypto::CryptoError;
use zeroize::{Zeroize, Zeroizing};

use crate::dm_crypt::{CryptEngine, CryptOptions, CtrError};
use crate::encrypted::VkBytes;
use crate::registry::{BlockDeviceSync, BlockIoError};

/// LUKS1 always addresses metadata and encrypted data in 512-byte sectors.
pub const SECTOR_BYTES: usize = 512;
/// Serialized LUKS1 fixed header, including all eight keyslot records.
pub const HEADER_BYTES: usize = 592;
/// Number of keyslots in a LUKS1 header.
pub const KEYSLOTS: usize = 8;
/// Current LUKS1 enabled-keyslot marker, stored big-endian on disk.
pub const KEY_ENABLED: u32 = 0x00ac_71f3;
/// Current LUKS1 disabled-keyslot marker, stored big-endian on disk.
pub const KEY_DISABLED: u32 = 0x0000_dead;
const KEY_ENABLED_OLD: u32 = 0x0000_cafe;
const KEY_DISABLED_OLD: u32 = 0;
const MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
const MAX_KEYSLOT_BYTES: usize = 16 * 1024 * 1024;

/// A hash name from LUKS metadata, stored inline: at most 31 bytes (the
/// LUKS1 field's limit) of letters, digits, `-` and `_`.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct HashName {
    bytes: [u8; 31],
    len: u8,
}

impl HashName {
    /// `name` if it can be a hash name.
    pub fn new(name: &str) -> Option<Self> {
        if name.is_empty()
            || name.len() > 31
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        let mut bytes = [0u8; 31];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Some(Self {
            bytes,
            len: name.len() as u8,
        })
    }

    /// The name as the metadata spells it.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or_default()
    }

    /// The crypto API's name for it: cryptsetup's names for a few hashes
    /// differ from the kernel's (`crypto_backend/crypto_kernel.c`).
    pub fn api_name(&self) -> &str {
        match self.as_str() {
            "ripemd160" => "rmd160",
            "whirlpool" => "wp512",
            "stribog256" => "streebog256",
            "stribog512" => "streebog512",
            other => other,
        }
    }
}

impl core::fmt::Debug for HashName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The PBKDF2 / anti-forensic hash of a LUKS header.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Luks1Hash {
    /// SHA-1, the original LUKS1 default.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
    /// Any other hash, through the crypto API (`sha384`, `sha3-256`, ...):
    /// usable when the API has it and its HMAC ([`Self::available`]).
    Named(HashName),
}

impl Luks1Hash {
    /// The hash a header names (`None` for something that cannot be one).
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "sha1" => Self::Sha1,
            "sha256" => Self::Sha256,
            "sha512" => Self::Sha512,
            other => Self::Named(HashName::new(other)?),
        })
    }

    pub(crate) fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
            Self::Named(name) => api::alloc_hash(name.api_name())
                .map(|h| h.digest_size())
                .unwrap_or(0),
        }
    }

    /// Whether the hash can be used: the three built in always; a named one
    /// when the crypto API has it unkeyed, with at most a 64-byte digest,
    /// and has its HMAC.
    pub fn available(self) -> bool {
        let Self::Named(name) = self else {
            return true;
        };
        let name = name.api_name();
        api::alloc_hash(name)
            .is_ok_and(|h| h.info().key_sizes.is_empty() && (1..=64).contains(&h.digest_size()))
            && api::alloc_hash(&format!("hmac({name})")).is_ok()
    }
}

/// One decoded LUKS1 keyslot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Luks1KeySlot {
    /// Whether cryptsetup marked the slot active.
    pub active: bool,
    /// PBKDF2 iteration count for the passphrase-derived key.
    pub iterations: u32,
    /// PBKDF2 salt.
    pub salt: [u8; 32],
    /// Start of encrypted anti-forensic key material, in 512-byte sectors.
    pub key_material_offset: u32,
    /// Number of anti-forensic stripes.
    pub stripes: u32,
}

/// Decoded, validated LUKS1 metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Luks1Header {
    /// First encrypted payload sector, relative to the containing partition.
    pub payload_offset: u32,
    /// Cipher name (`aes`).
    pub cipher_name: String,
    /// Cipher mode and IV generator (`xts-plain64`, `cbc-essiv:sha256`).
    pub cipher_mode: String,
    /// Volume-key length in bytes (1 to 64).
    pub key_bytes: u32,
    /// Hash used by both keyslot PBKDF2 and anti-forensic diffusion.
    pub hash: Luks1Hash,
    /// PBKDF2 digest of the correct recovered volume key.
    pub master_key_digest: [u8; 20],
    /// Salt for `master_key_digest`.
    pub master_key_digest_salt: [u8; 32],
    /// PBKDF2 iteration count for `master_key_digest`.
    pub master_key_digest_iterations: u32,
    /// LUKS UUID as stored in the fixed-width header field.
    pub uuid: String,
    /// All eight keyslots, in on-disk order.
    pub keyslots: [Luks1KeySlot; KEYSLOTS],
}

/// Failures while parsing or unlocking a LUKS1 volume.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Luks1Error {
    /// Underlying block I/O failed.
    Io(BlockIoError),
    /// No disk has blocks of the size the device reports, or the payload does
    /// not start at one.
    UnsupportedLogicalBlockSize,
    /// The header is shorter than 592 bytes.
    ShortHeader,
    /// The six-byte LUKS magic is absent.
    BadMagic,
    /// Only version 1 is supported.
    UnsupportedVersion,
    /// The cipher is not in the crypto API.
    UnsupportedCipher,
    /// The mode or IV generator is malformed or not supported.
    UnsupportedCipherMode,
    /// The named PBKDF2/diffusion hash is not in the crypto API.
    UnsupportedHash,
    /// The volume-key length does not fit the cipher (or exceeds 64 bytes).
    UnsupportedKeySize,
    /// A fixed-width string or numeric/range field is malformed.
    InvalidHeader,
    /// A header-controlled PBKDF2 count exceeds the caller's policy.
    WorkFactorTooLarge,
    /// The header has no enabled keyslot.
    NoActiveKeyslot,
    /// No enabled keyslot authenticated with the supplied passphrase.
    WrongPassphrase,
    /// The cap-gated AES-XTS primitive failed.
    Crypto(CryptoError),
}

impl From<BlockIoError> for Luks1Error {
    fn from(value: BlockIoError) -> Self {
        Self::Io(value)
    }
}

impl From<CryptoError> for Luks1Error {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

/// Resource policy for passphrase-based unlock.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Luks1UnlockPolicy {
    /// Maximum PBKDF2 iterations accepted for either a keyslot or the
    /// master-key digest. This bounds boot-time CPU denial of service by a
    /// corrupt or attacker-controlled header.
    pub max_pbkdf2_iterations: u32,
    /// Maximum sum of the PBKDF2 work of the keyslots actually tried,
    /// including one master-key digest check per slot.
    pub max_total_pbkdf2_iterations: u64,
}

/// The default per-PBKDF2 bound, for LUKS1 and LUKS2. cryptsetup sizes a
/// keyslot to its 2-second default iteration time on the machine that
/// formats it, with no upper limit: a ThinkPad P14s Gen 5 AMD (Ryzen 7 PRO
/// 8840HS) installer header has 10,880,166 iterations in slot 0. This leaves
/// room for about 4.5 times that.
pub const DEFAULT_MAX_PBKDF2_ITERATIONS: u32 = 50_000_000;
/// The default bound on the PBKDF2 work of one unlock: 2.5 times the
/// per-PBKDF2 bound, the ratio of the earlier 10M/25M defaults.
pub const DEFAULT_MAX_TOTAL_PBKDF2_ITERATIONS: u64 = 125_000_000;

impl Default for Luks1UnlockPolicy {
    fn default() -> Self {
        Self {
            max_pbkdf2_iterations: DEFAULT_MAX_PBKDF2_ITERATIONS,
            max_total_pbkdf2_iterations: DEFAULT_MAX_TOTAL_PBKDF2_ITERATIONS,
        }
    }
}

impl Luks1Header {
    /// Parse and validate a serialized LUKS1 fixed header.
    pub fn parse(bytes: &[u8]) -> Result<Self, Luks1Error> {
        if bytes.len() < HEADER_BYTES {
            return Err(Luks1Error::ShortHeader);
        }
        if &bytes[..6] != MAGIC {
            return Err(Luks1Error::BadMagic);
        }
        if be_u16(bytes, 6) != 1 {
            return Err(Luks1Error::UnsupportedVersion);
        }
        let cipher_name = String::from(fixed_string(bytes, 8, 32)?);
        let cipher_mode = String::from(fixed_string(bytes, 40, 32)?);
        if cipher_name.is_empty() || cipher_name.contains(['-', ':', '(']) {
            return Err(Luks1Error::UnsupportedCipher);
        }
        crate::dm_crypt::parse_cipher_spec(&format!("{cipher_name}-{cipher_mode}"), false)
            .map_err(|_| Luks1Error::UnsupportedCipherMode)?;
        let hash = Luks1Hash::from_name(fixed_string(bytes, 72, 32)?)
            .ok_or(Luks1Error::UnsupportedHash)?;

        let payload_offset = be_u32(bytes, 104);
        let key_bytes = be_u32(bytes, 108);
        if !(1..=64).contains(&key_bytes) {
            return Err(Luks1Error::UnsupportedKeySize);
        }
        if payload_offset < HEADER_BYTES.div_ceil(SECTOR_BYTES) as u32 {
            return Err(Luks1Error::InvalidHeader);
        }

        let mut master_key_digest = [0u8; 20];
        master_key_digest.copy_from_slice(&bytes[112..132]);
        let mut master_key_digest_salt = [0u8; 32];
        master_key_digest_salt.copy_from_slice(&bytes[132..164]);
        let master_key_digest_iterations = be_u32(bytes, 164);
        if master_key_digest_iterations == 0 {
            return Err(Luks1Error::InvalidHeader);
        }
        let uuid = String::from(fixed_string(bytes, 168, 40)?);

        let empty = Luks1KeySlot {
            active: false,
            iterations: 0,
            salt: [0; 32],
            key_material_offset: 0,
            stripes: 0,
        };
        let mut keyslots = [empty; KEYSLOTS];
        for (index, slot) in keyslots.iter_mut().enumerate() {
            let offset = 208 + index * 48;
            let marker = be_u32(bytes, offset);
            let active = match marker {
                KEY_ENABLED | KEY_ENABLED_OLD => true,
                KEY_DISABLED | KEY_DISABLED_OLD => false,
                _ => return Err(Luks1Error::InvalidHeader),
            };
            let iterations = be_u32(bytes, offset + 4);
            let mut salt = [0u8; 32];
            salt.copy_from_slice(&bytes[offset + 8..offset + 40]);
            let key_material_offset = be_u32(bytes, offset + 40);
            let stripes = be_u32(bytes, offset + 44);

            if active {
                validate_active_slot(
                    key_bytes,
                    payload_offset,
                    iterations,
                    key_material_offset,
                    stripes,
                )?;
            }
            *slot = Luks1KeySlot {
                active,
                iterations,
                salt,
                key_material_offset,
                stripes,
            };
        }

        Ok(Self {
            payload_offset,
            cipher_name,
            cipher_mode,
            key_bytes,
            hash,
            master_key_digest,
            master_key_digest_salt,
            master_key_digest_iterations,
            uuid,
            keyslots,
        })
    }
}

impl Luks1Header {
    /// The dm-crypt cipher specification: `<cipher>-<mode>`, as
    /// cryptsetup builds the table.
    pub fn cipher_spec(&self) -> String {
        format!("{}-{}", self.cipher_name, self.cipher_mode)
    }
}

/// The primitive-level error for a failed crypto API request.
pub(crate) fn api_crypto_error(error: api::CryptoError) -> CryptoError {
    match error {
        api::CryptoError::BadLength | api::CryptoError::BadIv => CryptoError::InvalidInput,
        api::CryptoError::NoKey | api::CryptoError::BadKey => CryptoError::KeyUnavailable,
        _ => CryptoError::BackendUnavailable,
    }
}

/// The LUKS1 error for a cipher specification the engine refused.
pub(crate) fn cipher_error(error: CtrError) -> Luks1Error {
    if error.is_missing_algorithm() {
        Luks1Error::UnsupportedCipher
    } else if error.is_bad_key() {
        Luks1Error::UnsupportedKeySize
    } else {
        Luks1Error::UnsupportedCipherMode
    }
}

/// Best-effort LUKS1 UUID probe for partition registration.
///
/// The UUID lies wholly within sector zero, so discovery can create the same
/// `/dev/disk/by-uuid` identity Linux uses before a passphrase is available.
/// Full parsing and all keyslot validation still happen in [`Luks1Header::parse`]
/// before unlock.
pub(crate) fn probe_uuid(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 208 || &bytes[..6] != MAGIC || be_u16(bytes, 6) != 1 {
        return None;
    }
    let uuid = fixed_string(bytes, 168, 40).ok()?;
    if uuid.len() != 36
        || uuid.bytes().enumerate().any(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte != b'-'
            } else {
                !byte.is_ascii_hexdigit()
            }
        })
    {
        return None;
    }
    Some(String::from(uuid))
}

fn validate_active_slot(
    key_bytes: u32,
    payload_offset: u32,
    iterations: u32,
    key_material_offset: u32,
    stripes: u32,
) -> Result<(), Luks1Error> {
    if iterations == 0 || stripes == 0 || key_material_offset < 2 {
        return Err(Luks1Error::InvalidHeader);
    }
    let material_bytes = (key_bytes as usize)
        .checked_mul(stripes as usize)
        .ok_or(Luks1Error::InvalidHeader)?;
    if material_bytes == 0 || material_bytes > MAX_KEYSLOT_BYTES {
        return Err(Luks1Error::InvalidHeader);
    }
    let material_sectors = material_bytes.div_ceil(SECTOR_BYTES) as u32;
    let end = key_material_offset
        .checked_add(material_sectors)
        .ok_or(Luks1Error::InvalidHeader)?;
    if end > payload_offset {
        return Err(Luks1Error::InvalidHeader);
    }
    Ok(())
}

fn fixed_string(bytes: &[u8], offset: usize, len: usize) -> Result<&str, Luks1Error> {
    let field = &bytes[offset..offset + len];
    let end = field
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(Luks1Error::InvalidHeader)?;
    core::str::from_utf8(&field[..end]).map_err(|_| Luks1Error::InvalidHeader)
}

fn be_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn be_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

pub(crate) struct UnlockedLuks1 {
    pub(crate) header: Luks1Header,
    pub(crate) volume_key: VkBytes,
    /// The payload's engine, allocated and checked before any PBKDF2 work,
    /// not yet keyed.
    pub(crate) engine: CryptEngine,
    /// 512-byte sectors in a block of the device, of which the payload's
    /// offset is a multiple.
    pub(crate) block_sectors: u64,
}

pub(crate) fn unlock(
    inner: TcbArc<dyn BlockDeviceSync>,
    passphrase: &[u8],
    policy: Luks1UnlockPolicy,
) -> Result<UnlockedLuks1, Luks1Error> {
    if !crate::is_valid_block_size(inner.lba_size()) {
        return Err(Luks1Error::UnsupportedLogicalBlockSize);
    }
    let block_sectors = u64::from(inner.lba_size()) / SECTOR_BYTES as u64;
    let sectors = inner.capacity().saturating_mul(block_sectors);
    let mut serialized = [0u8; SECTOR_BYTES * 2];
    crate::read_bytes(&*inner, 0, &mut serialized)?;
    let header = Luks1Header::parse(&serialized)?;
    if u64::from(header.payload_offset) >= sectors {
        return Err(Luks1Error::InvalidHeader);
    }
    // dm-crypt: "start not aligned to h/w logical block size".
    if u64::from(header.payload_offset) % block_sectors != 0 {
        return Err(Luks1Error::UnsupportedLogicalBlockSize);
    }
    if header.master_key_digest_iterations > policy.max_pbkdf2_iterations {
        return Err(Luks1Error::WorkFactorTooLarge);
    }

    if !header.keyslots.iter().any(|slot| slot.active) {
        return Err(Luks1Error::NoActiveKeyslot);
    }
    // Everything the unlock needs must exist before any PBKDF2 runs: the
    // hash, the keyslot cipher (cryptsetup's userspace encryption) and the
    // payload cipher (dm-crypt's), with a key of this length.
    if !header.hash.available() {
        return Err(Luks1Error::UnsupportedHash);
    }
    let key_bytes = header.key_bytes as usize;
    let spec = header.cipher_spec();
    let mut keyslot = CryptEngine::prepare_keyslot(&spec, key_bytes).map_err(cipher_error)?;
    let mut engine =
        CryptEngine::prepare(&spec, key_bytes, CryptOptions::default()).map_err(cipher_error)?;
    {
        // Check the key length against both before spending PBKDF2 time
        // (the payload engine is keyed again with the volume key).
        let probe = Zeroizing::new(alloc::vec![0u8; key_bytes]);
        keyslot.set_key(&probe).map_err(cipher_error)?;
        engine.set_key(&probe).map_err(cipher_error)?;
    }

    // Slots are tried in order and the first that opens wins, as cryptsetup's
    // `LUKS_open_key_with_hdr` does. Only the slots actually tried count
    // against the budget, as in the LUKS2 path: summing every enabled slot up
    // front would refuse a correct passphrase in slot 0 for slot 1's cost.
    let mut work = 0u64;
    for slot in header.keyslots.iter().filter(|slot| slot.active) {
        work = charge_attempt(
            policy,
            work,
            slot.iterations,
            header.master_key_digest_iterations,
        )?;

        let material_bytes = key_bytes * slot.stripes as usize;
        let material_sectors = material_bytes.div_ceil(SECTOR_BYTES);
        if material_sectors > u16::MAX as usize
            || u64::from(slot.key_material_offset) + material_sectors as u64 > sectors
        {
            return Err(Luks1Error::InvalidHeader);
        }

        // Read the encrypted keyslot before spending CPU on its KDF. An I/O
        // failure is final, and needs no passphrase-derived material to detect.
        let mut material = Zeroizing::new(alloc::vec![0u8; material_sectors * SECTOR_BYTES]);
        let offset = u64::from(slot.key_material_offset) * SECTOR_BYTES as u64;
        crate::read_bytes(&*inner, offset, &mut material)?;

        let derived = pbkdf2(
            header.hash,
            passphrase,
            &slot.salt,
            slot.iterations,
            key_bytes,
        );
        keyslot.set_key(&derived).map_err(cipher_error)?;

        // cryptsetup encrypts/decrypts the complete 512-byte-aligned AF area,
        // starting its IV sector at zero regardless of the keyslot's
        // physical offset. AF_merge consumes only key_bytes * stripes.
        keyslot
            .crypt(Dir::Decrypt, 0, &mut material)
            .map_err(api_crypto_error)?;

        let master_key = af_merge(
            header.hash,
            &material[..material_bytes],
            key_bytes,
            slot.stripes as usize,
        )?;
        let digest = pbkdf2(
            header.hash,
            &master_key,
            &header.master_key_digest_salt,
            header.master_key_digest_iterations,
            header.master_key_digest.len(),
        );
        if constant_time_eq(&digest, &header.master_key_digest) {
            let volume_key =
                VkBytes::from_slice(&master_key).map_err(|_| Luks1Error::UnsupportedKeySize)?;
            return Ok(UnlockedLuks1 {
                header,
                volume_key,
                engine,
                block_sectors,
            });
        }
    }

    Err(Luks1Error::WrongPassphrase)
}

/// Charge one keyslot attempt, its PBKDF2 plus the master-key digest check,
/// to the unlock budget before running it. Returns the work spent so far,
/// this attempt included.
fn charge_attempt(
    policy: Luks1UnlockPolicy,
    spent: u64,
    slot_iterations: u32,
    digest_iterations: u32,
) -> Result<u64, Luks1Error> {
    if slot_iterations > policy.max_pbkdf2_iterations {
        return Err(Luks1Error::WorkFactorTooLarge);
    }
    let spent = spent
        .checked_add(u64::from(slot_iterations))
        .and_then(|work| work.checked_add(u64::from(digest_iterations)))
        .ok_or(Luks1Error::WorkFactorTooLarge)?;
    if spent > policy.max_total_pbkdf2_iterations {
        return Err(Luks1Error::WorkFactorTooLarge);
    }
    Ok(spent)
}

#[cfg(test)]
mod derivation_test_count {
    extern crate std;
    std::thread_local! {
        pub(super) static CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }
}

pub(crate) fn pbkdf2(
    hash: Luks1Hash,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output_len: usize,
) -> Zeroizing<Vec<u8>> {
    #[cfg(test)]
    derivation_test_count::CALLS.with(|calls| calls.set(calls.get() + 1));
    debug_assert!(iterations > 0);
    let mut output = Zeroizing::new(alloc::vec![0u8; output_len]);
    match hash {
        Luks1Hash::Sha1 => pbkdf2_hmac_sha1(password, salt, iterations, &mut output),
        Luks1Hash::Sha256 => pbkdf2_hmac_sha256(password, salt, iterations, &mut output),
        Luks1Hash::Sha512 => pbkdf2_hmac_sha512(password, salt, iterations, &mut output),
        Luks1Hash::Named(name) => {
            // Callers check `available()` first; a failure here leaves an
            // empty key, which no digest or cipher accepts.
            if pbkdf2_api(name.api_name(), password, salt, iterations, &mut output).is_err() {
                output.clear();
            }
        }
    }
    output
}

/// PBKDF2 (RFC 8018 §5.2) over the crypto API's `hmac(<name>)`.
fn pbkdf2_api(
    name: &str,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output: &mut [u8],
) -> Result<(), api::CryptoError> {
    let mut mac = api::alloc_hash(&format!("hmac({name})"))?;
    mac.setkey(password)?;
    let h_len = mac.digest_size();
    if h_len == 0 {
        return Err(api::CryptoError::NotFound);
    }
    let mut first = Zeroizing::new(Vec::with_capacity(salt.len() + 4));
    for (index, chunk) in output.chunks_mut(h_len).enumerate() {
        first.clear();
        first.extend_from_slice(salt);
        first.extend_from_slice(&(index as u32 + 1).to_be_bytes());
        let mut u = Zeroizing::new(mac.digest_sync(&first)?);
        let mut t = u.clone();
        for _ in 1..iterations {
            u = Zeroizing::new(mac.digest_sync(&u)?);
            xor_in_place(&mut t, &u);
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
    Ok(())
}

fn hash_into(hash: Luks1Hash, prefix: &[u8], data: &[u8], out: &mut [u8; 64]) {
    out.zeroize();
    match hash {
        Luks1Hash::Sha1 => {
            let mut hasher = Sha1::new();
            hasher.update(prefix);
            hasher.update(data);
            let digest = Zeroizing::new(hasher.finalize());
            out[..20].copy_from_slice(&digest[..]);
        }
        Luks1Hash::Sha256 => {
            let mut hasher = Sha256::new();
            hasher.update(prefix);
            hasher.update(data);
            let digest = Zeroizing::new(hasher.finalize());
            out[..32].copy_from_slice(&digest[..]);
        }
        Luks1Hash::Sha512 => {
            let mut hasher = Sha512::new();
            hasher.update(prefix);
            hasher.update(data);
            let digest = Zeroizing::new(hasher.finalize());
            out.copy_from_slice(&digest[..]);
        }
        Luks1Hash::Named(name) => {
            let mut input = Zeroizing::new(Vec::with_capacity(prefix.len() + data.len()));
            input.extend_from_slice(prefix);
            input.extend_from_slice(data);
            if let Ok(digest) = api::alloc_hash(name.api_name()).and_then(|h| h.digest_sync(&input))
            {
                let digest = Zeroizing::new(digest);
                let len = digest.len().min(out.len());
                out[..len].copy_from_slice(&digest[..len]);
            }
        }
    }
}

pub(crate) fn af_merge(
    hash: Luks1Hash,
    material: &[u8],
    key_bytes: usize,
    stripes: usize,
) -> Result<Zeroizing<Vec<u8>>, Luks1Error> {
    if stripes == 0 || material.len() != key_bytes.saturating_mul(stripes) {
        return Err(Luks1Error::InvalidHeader);
    }
    let mut state = Zeroizing::new(alloc::vec![0u8; key_bytes]);
    let mut diffused = Zeroizing::new(alloc::vec![0u8; key_bytes]);
    for stripe in material.chunks_exact(key_bytes).take(stripes - 1) {
        xor_in_place(&mut state, stripe);
        diffuse(hash, &state, &mut diffused);
        core::mem::swap(&mut state, &mut diffused);
        // `Zeroize for Vec<T>` also clears the Vec's length. The AF loop needs
        // this scratch allocation on every stripe, so wipe its bytes without
        // changing its shape. Clearing here made any slot with >2 stripes
        // panic on the next diffuse (real LUKS uses 4000).
        diffused.fill(0);
    }
    xor_in_place(
        &mut state,
        &material[(stripes - 1) * key_bytes..stripes * key_bytes],
    );
    Ok(state)
}

fn diffuse(hash: Luks1Hash, input: &[u8], output: &mut [u8]) {
    let digest_len = hash.digest_len();
    for (index, chunk) in input.chunks(digest_len).enumerate() {
        let mut digest = Zeroizing::new([0u8; 64]);
        hash_into(hash, &(index as u32).to_be_bytes(), chunk, &mut digest);
        let offset = index * digest_len;
        output[offset..offset + chunk.len()].copy_from_slice(&digest[..chunk.len()]);
    }
}

fn xor_in_place(left: &mut [u8], right: &[u8]) {
    for (left, right) in left.iter_mut().zip(right.iter()) {
        *left ^= *right;
    }
}

pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (&left, &right) in left.iter().zip(right.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

pub(crate) mod tests {
    use super::*;
    use narf_capabilities::{Cap, Grant};
    use narf_crypto::{AesXts256, Key};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn header_fixture() -> [u8; 1024] {
        let mut bytes = [0u8; 1024];
        bytes[..6].copy_from_slice(MAGIC);
        bytes[6..8].copy_from_slice(&1u16.to_be_bytes());
        bytes[8..11].copy_from_slice(b"aes");
        bytes[40..51].copy_from_slice(b"xts-plain64");
        bytes[72..78].copy_from_slice(b"sha256");
        bytes[104..108].copy_from_slice(&4096u32.to_be_bytes());
        bytes[108..112].copy_from_slice(&64u32.to_be_bytes());
        bytes[164..168].copy_from_slice(&1000u32.to_be_bytes());
        bytes[168..204].copy_from_slice(b"01234567-89ab-cdef-0123-456789abcdef");
        bytes[208..212].copy_from_slice(&KEY_ENABLED.to_be_bytes());
        bytes[212..216].copy_from_slice(&2000u32.to_be_bytes());
        bytes[248..252].copy_from_slice(&8u32.to_be_bytes());
        bytes[252..256].copy_from_slice(&4000u32.to_be_bytes());
        for index in 1..KEYSLOTS {
            let offset = 208 + index * 48;
            bytes[offset..offset + 4].copy_from_slice(&KEY_DISABLED.to_be_bytes());
        }
        bytes
    }

    fn smoke_luks1_header_parse() -> TestResult {
        let fixture = header_fixture();
        let header = match Luks1Header::parse(&fixture) {
            Ok(header) => header,
            Err(_) => return TestResult::Fail("valid LUKS1 header rejected"),
        };
        if header.payload_offset != 4096
            || header.key_bytes != 64
            || header.hash != Luks1Hash::Sha256
            || header.uuid != "01234567-89ab-cdef-0123-456789abcdef"
            || !header.keyslots[0].active
            || header.keyslots[0].key_material_offset != 8
            || header.keyslots[0].stripes != 4000
        {
            return TestResult::Fail("LUKS1 header fields decoded incorrectly");
        }
        if probe_uuid(&fixture[..SECTOR_BYTES]).as_deref()
            != Some("01234567-89ab-cdef-0123-456789abcdef")
        {
            return TestResult::Fail("LUKS1 UUID probe disagreed with full parser");
        }
        TestResult::Pass
    }
    kernel_test_in!("block/luks1", smoke_luks1_header_parse);

    fn smoke_luks1_rejects_keyslot_past_payload() -> TestResult {
        let mut bytes = header_fixture();
        bytes[248..252].copy_from_slice(&4000u32.to_be_bytes());
        match Luks1Header::parse(&bytes) {
            Err(Luks1Error::InvalidHeader) => TestResult::Pass,
            _ => TestResult::Fail("overlapping LUKS1 keyslot accepted"),
        }
    }
    kernel_test_in!("block/luks1", smoke_luks1_rejects_keyslot_past_payload);

    fn smoke_luks1_pbkdf2_sha256_vector() -> TestResult {
        let derived = pbkdf2(Luks1Hash::Sha256, b"password", b"salt", 1, 32);
        let expected = [
            0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4,
            0xf8, 0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c,
            0xb7, 0x0b, 0xe1, 0x7b,
        ];
        if derived.as_slice() == expected {
            TestResult::Pass
        } else {
            TestResult::Fail("PBKDF2-HMAC-SHA256 vector mismatch")
        }
    }
    kernel_test_in!("block/luks1", smoke_luks1_pbkdf2_sha256_vector);

    fn smoke_luks1_pbkdf2_sha512_vector() -> TestResult {
        let derived = pbkdf2(Luks1Hash::Sha512, b"password", b"salt", 1, 64);
        let expected = [
            0x86, 0x7f, 0x70, 0xcf, 0x1a, 0xde, 0x02, 0xcf, 0xf3, 0x75, 0x25, 0x99, 0xa3, 0xa5,
            0x3d, 0xc4, 0xaf, 0x34, 0xc7, 0xa6, 0x69, 0x81, 0x5a, 0xe5, 0xd5, 0x13, 0x55, 0x4e,
            0x1c, 0x8c, 0xf2, 0x52, 0xc0, 0x2d, 0x47, 0x0a, 0x28, 0x5a, 0x05, 0x01, 0xba, 0xd9,
            0x99, 0xbf, 0xe9, 0x43, 0xc0, 0x8f, 0x05, 0x02, 0x35, 0xd7, 0xd6, 0x8b, 0x1d, 0xa5,
            0x5e, 0x63, 0xf7, 0x3b, 0x60, 0xa5, 0x7f, 0xce,
        ];
        if derived.as_slice() == expected {
            TestResult::Pass
        } else {
            TestResult::Fail("PBKDF2-HMAC-SHA512 vector mismatch")
        }
    }
    kernel_test_in!("block/luks1", smoke_luks1_pbkdf2_sha512_vector);

    fn smoke_luks1_af_merge_vector() -> TestResult {
        let merged = af_merge(
            Luks1Hash::Sha256,
            &[1, 2, 3, 4, 0xaa, 0xbb, 0xcc, 0xdd],
            4,
            2,
        )
        .expect("valid AF stripes");
        if merged.as_slice() == [0x2c, 0x7f, 0x66, 0x0f] {
            TestResult::Pass
        } else {
            TestResult::Fail("LUKS1 AF merge vector mismatch")
        }
    }
    kernel_test_in!("block/luks1", smoke_luks1_af_merge_vector);

    /// A read-only in-memory volume on a disk with blocks of the given size.
    struct Image(Vec<u8>, usize);

    impl BlockDeviceSync for Image {
        fn lba_size(&self) -> u32 {
            self.1 as u32
        }
        fn capacity(&self) -> u64 {
            (self.0.len() / self.1) as u64
        }
        fn read(&self, lba: u64, blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
            let start = lba as usize * self.1;
            let len = usize::from(blocks) * self.1;
            let bytes = self
                .0
                .get(start..start + len)
                .ok_or(BlockIoError::OutOfRange)?;
            out.get_mut(..len)
                .ok_or(BlockIoError::OutOfRange)?
                .copy_from_slice(bytes);
            Ok(())
        }
        fn write(&self, _: u64, _: u16, _: &[u8]) -> Result<(), BlockIoError> {
            Err(BlockIoError::OutOfRange)
        }
    }

    const PASSPHRASE: &[u8] = b"correct horse battery staple";
    /// Slot 0's PBKDF2 iterations, and the master-key digest's. The digest's
    /// is lower, so a bound between them refuses the slot, not the digest.
    const SLOT0_ITERATIONS: u32 = 1000;
    const DIGEST_ITERATIONS: u32 = 500;

    /// An unreadable keyslot must fail before deriving any candidate key.
    #[cfg(test)]
    #[test]
    fn unreadable_keyslot_does_not_derive_a_key() {
        struct UnreadableKeyslot(Image);
        impl BlockDeviceSync for UnreadableKeyslot {
            fn lba_size(&self) -> u32 {
                SECTOR_BYTES as u32
            }
            fn capacity(&self) -> u64 {
                8192
            }
            fn read(&self, lba: u64, blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
                self.0.read(lba, blocks, out)
            }
            fn write(&self, _: u64, _: u16, _: &[u8]) -> Result<(), BlockIoError> {
                Err(BlockIoError::OutOfRange)
            }
        }
        let disk = TcbArc::new(UnreadableKeyslot(Image(
            header_fixture().to_vec(),
            SECTOR_BYTES,
        )));
        derivation_test_count::CALLS.with(|calls| calls.set(0));
        assert!(matches!(
            unlock(disk, PASSPHRASE, Luks1UnlockPolicy::default()),
            Err(Luks1Error::Io(BlockIoError::OutOfRange))
        ));
        derivation_test_count::CALLS.with(|calls| assert_eq!(calls.get(), 0));
    }

    /// A two-slot LUKS1 volume, as CachyOS's installer writes one (the
    /// passphrase, then GRUB's keyfile). Slot 0 opens with [`PASSPHRASE`]
    /// with `slot0_iterations`. Slot 1 is enabled with `slot1_iterations`
    /// but no passphrase opens it.
    fn two_slot_volume(
        slot0_iterations: u32,
        slot1_iterations: u32,
    ) -> TcbArc<dyn BlockDeviceSync> {
        TcbArc::new(Image(
            two_slot_image(slot0_iterations, slot1_iterations),
            SECTOR_BYTES,
        ))
    }

    fn two_slot_image(slot0_iterations: u32, slot1_iterations: u32) -> Vec<u8> {
        const STRIPES: usize = 4;
        let mut header = header_fixture();
        header[104..108].copy_from_slice(&16u32.to_be_bytes()); // payload sector
        let master_key: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ 0x5c);
        let digest_salt = [0x33u8; 32];
        let digest = pbkdf2(
            Luks1Hash::Sha256,
            &master_key,
            &digest_salt,
            DIGEST_ITERATIONS,
            20,
        );
        header[112..132].copy_from_slice(&digest);
        header[132..164].copy_from_slice(&digest_salt);
        header[164..168].copy_from_slice(&DIGEST_ITERATIONS.to_be_bytes());
        for (slot, iterations, salt, sector) in [
            (0usize, slot0_iterations, 0x22u8, 8u32),
            (1, slot1_iterations, 0x44, 9),
        ] {
            let at = 208 + slot * 48;
            header[at..at + 4].copy_from_slice(&KEY_ENABLED.to_be_bytes());
            header[at + 4..at + 8].copy_from_slice(&iterations.to_be_bytes());
            header[at + 8..at + 40].fill(salt);
            header[at + 40..at + 44].copy_from_slice(&sector.to_be_bytes());
            header[at + 44..at + 48].copy_from_slice(&(STRIPES as u32).to_be_bytes());
        }

        // AF split, the inverse of `af_merge`: stripes of filler diffused
        // into a state, then a last stripe of state XOR the master key.
        let mut material = [0u8; SECTOR_BYTES];
        let mut state = [0u8; 64];
        for stripe in 0..STRIPES - 1 {
            let bytes = &mut material[stripe * 64..(stripe + 1) * 64];
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = (index as u8).wrapping_mul(7).wrapping_add(stripe as u8);
            }
            xor_in_place(&mut state, bytes);
            let mut diffused = [0u8; 64];
            diffuse(Luks1Hash::Sha256, &state, &mut diffused);
            state = diffused;
        }
        xor_in_place(&mut state, &master_key);
        material[(STRIPES - 1) * 64..STRIPES * 64].copy_from_slice(&state);
        let slot_key = pbkdf2(
            Luks1Hash::Sha256,
            PASSPHRASE,
            &[0x22u8; 32],
            slot0_iterations,
            64,
        );
        let slot_key: &[u8; 64] = slot_key.as_slice().try_into().expect("64-byte key");
        narf_crypto::aes_xts_256_encrypt(
            &Cap::<Key<AesXts256>, Grant>::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)"),
            slot_key,
            0,
            &mut material,
        )
        .expect("keyslot encryption");

        let mut image = alloc::vec![0u8; 32 * SECTOR_BYTES];
        image[..header.len()].copy_from_slice(&header);
        image[8 * SECTOR_BYTES..9 * SECTOR_BYTES].copy_from_slice(&material);
        // Slot 1's sector stays zero: it decrypts to garbage that fails the
        // digest, as a keyslot the passphrase does not belong to does.
        image
    }

    /// A header and key material that are not at a block's start open on a
    /// disk with larger blocks, if the payload is at one.
    fn smoke_luks1_opens_on_large_blocks() -> TestResult {
        let image = two_slot_image(SLOT0_ITERATIONS, SLOT0_ITERATIONS);
        for block in [4096, 8192] {
            let volume = TcbArc::new(Image(image.clone(), block));
            match unlock(volume, PASSPHRASE, Luks1UnlockPolicy::default()) {
                Ok(open) if open.block_sectors as usize * SECTOR_BYTES == block => {}
                _ => return TestResult::Fail("a volume on large blocks did not open"),
            }
        }
        // The payload starts at 8 KiB, inside this disk's first block.
        let volume = TcbArc::new(Image(image, 16384));
        match unlock(volume, PASSPHRASE, Luks1UnlockPolicy::default()) {
            Err(Luks1Error::UnsupportedLogicalBlockSize) => TestResult::Pass,
            _ => TestResult::Fail("a payload inside a block was accepted"),
        }
    }
    kernel_test_in!("block/luks1", smoke_luks1_opens_on_large_blocks);

    /// The unlock budget counts only the slots it tries, as cryptsetup tries
    /// them: slot 1 costing 40 times the budget must not refuse a passphrase
    /// slot 0 opens. A wrong passphrase still stops at the budget, before
    /// slot 1's PBKDF2 runs.
    fn smoke_luks1_budget_counts_only_the_slots_tried() -> TestResult {
        let policy = Luks1UnlockPolicy {
            max_pbkdf2_iterations: 1_000_000,
            max_total_pbkdf2_iterations: 3000,
        };
        let volume = two_slot_volume(SLOT0_ITERATIONS, 120_000);
        match unlock(volume.clone(), PASSPHRASE, policy) {
            Ok(_) => {}
            Err(Luks1Error::WorkFactorTooLarge) => {
                return TestResult::Fail("slot 1's cost refused a passphrase slot 0 opens")
            }
            Err(_) => return TestResult::Fail("slot 0 did not open with its passphrase"),
        }
        match unlock(volume, b"not the passphrase", policy) {
            Err(Luks1Error::WorkFactorTooLarge) => TestResult::Pass,
            Err(Luks1Error::WrongPassphrase) => {
                TestResult::Fail("slot 1 ran although the budget does not cover it")
            }
            _ => TestResult::Fail("a wrong passphrase did not stop at the budget"),
        }
    }
    kernel_test_in!(
        "block/luks1",
        smoke_luks1_budget_counts_only_the_slots_tried
    );

    /// A slot over the per-PBKDF2 bound is refused before its PBKDF2 runs,
    /// even with the right passphrase, and one at the bound is tried.
    fn smoke_luks1_slot_over_the_iteration_bound_is_refused() -> TestResult {
        let at_bound = Luks1UnlockPolicy {
            max_pbkdf2_iterations: SLOT0_ITERATIONS,
            max_total_pbkdf2_iterations: 1_000_000,
        };
        let volume = two_slot_volume(SLOT0_ITERATIONS, SLOT0_ITERATIONS);
        if unlock(volume.clone(), PASSPHRASE, at_bound).is_err() {
            return TestResult::Fail("a slot at the iteration bound was refused");
        }
        let below = Luks1UnlockPolicy {
            max_pbkdf2_iterations: SLOT0_ITERATIONS - 1,
            ..at_bound
        };
        match unlock(volume, PASSPHRASE, below) {
            Err(Luks1Error::WorkFactorTooLarge) => TestResult::Pass,
            _ => TestResult::Fail("a slot over the iteration bound was tried"),
        }
    }
    kernel_test_in!(
        "block/luks1",
        smoke_luks1_slot_over_the_iteration_bound_is_refused
    );

    /// The default policy opens a stock cryptsetup header from a 2024 laptop:
    /// the ThinkPad P14s Gen 5 AMD's (slot 0 10,880,166 iterations, slot 1
    /// 9,686,614, master-key digest 302,357), which the earlier 10M bound
    /// refused. It covers a wrong passphrase reaching slot 1 too, and the
    /// bounds still hold just past their limits.
    fn smoke_luks1_default_policy_admits_cryptsetup_headers() -> TestResult {
        let policy = Luks1UnlockPolicy::default();
        let both = charge_attempt(policy, 0, 10_880_166, 302_357)
            .and_then(|spent| charge_attempt(policy, spent, 9_686_614, 302_357));
        if both.is_err() {
            return TestResult::Fail("the default policy refuses a stock two-slot header");
        }
        if charge_attempt(policy, 0, DEFAULT_MAX_PBKDF2_ITERATIONS + 1, 0)
            != Err(Luks1Error::WorkFactorTooLarge)
        {
            return TestResult::Fail("the per-PBKDF2 bound no longer holds");
        }
        if charge_attempt(policy, DEFAULT_MAX_TOTAL_PBKDF2_ITERATIONS, 1, 0)
            != Err(Luks1Error::WorkFactorTooLarge)
        {
            return TestResult::Fail("the unlock work bound no longer holds");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "block/luks1",
        smoke_luks1_default_policy_admits_cryptsetup_headers
    );
}
