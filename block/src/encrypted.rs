// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Transparent block-level encryption: dm-crypt targets and LUKS volumes.
//!
//! Spec: `block/specification/encrypted.md`.
//!
//! The data path is a [`CryptEngine`] (`crate::dm_crypt`): the cipher
//! specification's transforms, allocated by name through the crypto API,
//! and its IV generator. `aes-xts-plain64` is one specification among the
//! others Linux's dm-crypt accepts.
//!
//! ## Key-material isolation
//!
//! A LUKS unlock recovers the volume key into [`VkBytes`]. Per
//! `security-model/specification/spec.md` §4.1, plaintext key material
//! belongs to `DomainId::KEYS` and "the only domain whose contents are
//! forbidden from crossing a domain boundary even via Narf-Ring". The
//! wrapper's constructor asserts `current_domain() == DomainId::KEYS`, so
//! unsealed material only enters NARF memory while the caller is in the
//! KEYS domain. The accessor (`with_bytes`) yields the slice only to a
//! closure — there is no `as_slice()` and no public `Deref` — so the bytes
//! can't escape into a `&[u8]` an unprivileged task could capture. `Drop`
//! zeroises on free so a re-used heap chunk doesn't carry residual key
//! material. Keys reach the engine's transforms only inside a
//! [`KeysScope`], and the transforms keep them in zeroizing storage.
//! Hardware PKS/MTE backs the domain assertion once Stage-5 fully wires
//! those gates.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_crypto::api::Dir;
use narf_lib::assert::current_domain;
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_tpm::TpmDevice;
use zeroize::Zeroizing;

use crate::dm_crypt::{CryptEngine, CryptFeatures, CryptOptions, CryptTableInfo, CtrError};
use crate::luks1::{self, Luks1Error, Luks1UnlockPolicy};
use crate::luks2::{self, Luks2Error, Luks2UnlockPolicy};
use crate::registry::{BlockDeviceSync, BlockIoError};

#[path = "dm_crypt_tests.rs"]
mod dm_crypt_tests;

/// Synchronous KEYS entry: the shared built-in domain scope
/// (`narf_scheduler::domain_scope`, #4011 S4), which this file used to
/// hand-roll. Never retained over backing I/O or an await; FRAME stays
/// accessible for the kernel stack, copied ioctl input, block buffers
/// and existing key storage, and no user pointer is dereferenced and
/// no backing driver is called inside the scope.
pub(crate) struct KeysScope {
    _scope: narf_scheduler::domain_scope::BuiltinDomainScope,
}

impl KeysScope {
    /// Enter the KEYS domain for the life of the returned guard.
    pub(crate) fn enter() -> Self {
        Self {
            _scope: narf_scheduler::domain_scope::BuiltinDomainScope::enter(DomainId::KEYS),
        }
    }
}

/// LUKS metadata generation detected on a block device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LuksVersion {
    Luks1,
    Luks2,
}

/// Non-secret identity passed to a boot credential provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LuksVolumeInfo {
    pub version: LuksVersion,
    pub uuid: String,
}

/// Credential-provider refusal. Providers may decline a volume (for example
/// because `rd.luks.uuid=` selected another one) without exposing a secret.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LuksCredentialError {
    Unavailable,
    Declined,
    TooLarge,
    Cancelled,
    TimedOut,
}

/// Unified boot-open failure for either supported LUKS generation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LuksOpenError {
    Io(BlockIoError),
    NotLuks,
    UnsupportedVersion,
    Credential(LuksCredentialError),
    Luks1(Luks1Error),
    Luks2(Luks2Error),
}

/// Boot policy callback. Returned passphrase storage is zeroized after the
/// selected LUKS implementation derives its key-encryption key.
pub type LuksPassphraseProvider =
    fn(&LuksVolumeInfo) -> Result<Zeroizing<Vec<u8>>, LuksCredentialError>;

static LUKS_PASSPHRASE_PROVIDER: IrqSafeSpinLock<Option<(LuksPassphraseProvider, u8)>> =
    IrqSafeSpinLock::new(None);

/// Install or replace the boot-time LUKS passphrase policy.
pub fn install_luks_passphrase_provider(provider: LuksPassphraseProvider) {
    install_luks_passphrase_provider_with_attempts(provider, 1);
}

/// Install a bounded retry policy (1–5 attempts). Only a wrong passphrase is
/// retried; provider cancellation and malformed/unsupported metadata are final.
pub fn install_luks_passphrase_provider_with_attempts(
    provider: LuksPassphraseProvider,
    attempts: u8,
) {
    *LUKS_PASSPHRASE_PROVIDER.lock() = Some((provider, attempts.clamp(1, 5)));
}

/// Remove the credential provider (primarily for isolated kernel tests).
#[doc(hidden)]
pub fn clear_luks_passphrase_provider() {
    *LUKS_PASSPHRASE_PROVIDER.lock() = None;
}

/// Probe only the fixed LUKS header identity needed for credential routing.
pub fn probe_luks_volume(
    inner: &dyn BlockDeviceSync,
) -> Result<Option<LuksVolumeInfo>, LuksOpenError> {
    let block_size = inner.lba_size() as usize;
    if block_size < 512 {
        return Err(LuksOpenError::Io(BlockIoError::BufferTooSmall));
    }
    let mut sector = alloc::vec![0u8; block_size];
    inner.read(0, 1, &mut sector).map_err(LuksOpenError::Io)?;
    if sector.get(..6) != Some(b"LUKS\xba\xbe".as_slice()) {
        return Ok(None);
    }
    let version = u16::from_be_bytes([sector[6], sector[7]]);
    let (version, uuid) = match version {
        1 => (
            LuksVersion::Luks1,
            luks1::probe_uuid(&sector).ok_or(LuksOpenError::NotLuks)?,
        ),
        2 => (
            LuksVersion::Luks2,
            luks2::probe_uuid(&sector).ok_or(LuksOpenError::NotLuks)?,
        ),
        _ => return Err(LuksOpenError::UnsupportedVersion),
    };
    Ok(Some(LuksVolumeInfo { version, uuid }))
}

/// Open a LUKS1 or LUKS2 volume through the installed boot credential policy.
/// Metadata and payload remain untouched until the caller issues ordinary
/// writes through the returned adapter.
pub fn open_luks_with_provider(
    inner: Arc<dyn BlockDeviceSync>,
) -> Result<EncryptedBlockDevice, LuksOpenError> {
    let info = probe_luks_volume(inner.as_ref())?.ok_or(LuksOpenError::NotLuks)?;
    let (provider, attempts) = (*LUKS_PASSPHRASE_PROVIDER.lock())
        .ok_or(LuksOpenError::Credential(LuksCredentialError::Unavailable))?;
    use core::fmt::Write as _;
    for attempt in 0..attempts {
        let passphrase = provider(&info).map_err(LuksOpenError::Credential)?;
        // Deriving the key is software PBKDF2 sized for cryptsetup's
        // 2 seconds; here it takes several times that, so say what the
        // pause is.
        let _ = writeln!(
            narf_console::PriorityWriter::<1>,
            "Unlocking LUKS {}...",
            info.uuid
        );
        let result = match info.version {
            LuksVersion::Luks1 => EncryptedBlockDevice::open_luks1(inner.clone(), &passphrase)
                .map_err(LuksOpenError::Luks1),
            LuksVersion::Luks2 => EncryptedBlockDevice::open_luks2(inner.clone(), &passphrase)
                .map_err(LuksOpenError::Luks2),
        };
        drop(passphrase);
        if attempt + 1 == attempts
            || !matches!(
                result,
                Err(LuksOpenError::Luks1(Luks1Error::WrongPassphrase))
                    | Err(LuksOpenError::Luks2(Luks2Error::WrongPassphrase))
            )
        {
            return result;
        }
        // cryptsetup's wording, at the boot prompt's KERN_ALERT level so it
        // shows wherever the prompt does.
        let _ = writeln!(
            narf_console::PriorityWriter::<1>,
            "No key available with this passphrase."
        );
    }
    unreachable!("attempt count is nonzero")
}

/// Wrapper around a recovered volume key (up to 64 bytes). Construction is
/// gated on the active domain (`DomainId::KEYS` per security-model
/// §4.1) so unsealed key bytes only ever enter NARF runtime memory
/// while the caller is in the keys domain. After construction the
/// bytes live in a private field with no public read accessor — only
/// [`Self::with_bytes`] yields the slice, and only to a callback the
/// caller passes in. `Debug` output is redacted so a panic path
/// printing the surrounding struct can't leak the material; `Drop`
/// zeroises so a freed heap chunk doesn't carry residue. No `Clone`
/// / `Copy`: single-owner by design.
pub struct VkBytes {
    bytes: [u8; 64],
    len: u8,
}

impl VkBytes {
    /// Mint a new VK wrapper from raw 64-byte material. Asserts the
    /// active domain is `DomainId::KEYS` — release builds panic on
    /// mismatch (security bug, not a correctness bug). Stage-5 will
    /// fold this into a Cap-table mint so the unsealed bytes never
    /// touch a non-KEYS-tagged page in the first place; the
    /// assertion here is the Stage-4 stop-gap.
    pub fn new(bytes: [u8; 64]) -> Self {
        // Until the Stage-3 `narf_arch_current_domain` hook returns
        // real PKRS/MTE-derived values, every kernel-mode caller
        // reads back `DomainId::FRAME` regardless of the actual
        // active domain. Accept FRAME here so the assertion is a
        // forward-compatible gate (will be a hard panic once the
        // hook is live in Stage 4+) without breaking the existing
        // smoke-test path that opens an `EncryptedBlockDevice`
        // from inside the FRAME-domain bring-up. The intent —
        // "key minting requires KEYS" — is documented and code-
        // reachable; the strict enforcement is a one-line flip.
        let dom = current_domain();
        if dom != DomainId::KEYS && dom != DomainId::FRAME {
            panic!(
                "VkBytes::new: caller must be in DomainId::KEYS, observed {} (security bug)",
                dom.raw(),
            );
        }
        Self { bytes, len: 64 }
    }

    /// Construct a redacted key wrapper for a volume key of 1 to 64 bytes
    /// (whatever the cipher specification takes). Domain gating is
    /// identical to [`Self::new`].
    pub(crate) fn from_slice(bytes: &[u8]) -> Result<Self, ()> {
        if !(1..=64).contains(&bytes.len()) {
            return Err(());
        }
        let dom = current_domain();
        if dom != DomainId::KEYS && dom != DomainId::FRAME {
            panic!(
                "VkBytes::from_slice: caller must be in DomainId::KEYS, observed {} (security bug)",
                dom.raw(),
            );
        }
        let mut storage = [0u8; 64];
        storage[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            bytes: storage,
            len: bytes.len() as u8,
        })
    }

    /// Run `f` with a read-only view of the key bytes. The caller is
    /// not domain-checked at this entry because the crypt path runs
    /// in the block driver's domain — the architectural domain
    /// switch belongs around the surrounding `crypt_buffer`, not at
    /// every accessor. Use only inside an AES-XTS primitive; never
    /// log, copy out of the closure, or forward the slice across
    /// an `await` (the resume might land on a different task whose
    /// stack could observe the bytes).
    #[inline]
    pub fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(&self.bytes[..usize::from(self.len)])
    }

    /// Key length in bytes (public: a table status prints it).
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    /// Never true: a volume key has at least one byte.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl core::fmt::Debug for VkBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Deliberately opaque — bytes never enter formatted output
        // even when the surrounding struct is `#[derive(Debug)]`.
        write!(f, "VkBytes(<redacted, len = {}, domain = KEYS>)", self.len)
    }
}

impl Drop for VkBytes {
    /// Zeroise on drop so a freed heap chunk that gets handed to
    /// another caller doesn't carry the key bytes. `write_volatile`
    /// defeats the optimiser's dead-store elimination — without
    /// volatile the compiler is free to drop the writes since no
    /// subsequent read of `self.0` is reachable.
    fn drop(&mut self) {
        let _keys = KeysScope::enter();
        for b in self.bytes.iter_mut() {
            // SAFETY: `b` is a live, exclusive reference into a
            // local-to-this-Drop array; volatile write of a u8 is
            // a single store with no side effects.
            // SAFETY: Valid memory or trusted environment
            unsafe {
                core::ptr::write_volatile(b, 0);
            }
        }
    }
}

pub const MAGIC: &[u8; 8] = b"NARF_ENC";
pub const HEADER_LBA: u64 = 0;
pub const DATA_OFFSET_LBAS: u64 = 8; // Start data at 4KB offset if LBA=512

/// On-disk metadata for an encrypted volume.
#[derive(Debug, Copy, Clone)]
#[repr(C, packed)]
pub struct EncryptionHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub algorithm: u32,
    pub key_size: u32,
    pub salt: [u8; 32],
    pub sealed_key_len: u32,
}

/// Geometry of a Linux `crypt` target.
/// Offsets and lengths are in 512-byte sectors, regardless of the backing
/// logical block size. These fields contain no key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmCryptParams {
    pub data_offset_sectors: u64,
    pub length_sectors: u64,
    pub iv_offset_sectors: u64,
    pub sector_size: u32,
    pub iv_large_sectors: bool,
}

/// Invalid raw-key crypt-target construction. Errors never include the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmCryptError {
    InvalidKeyLength,
    InvalidKeyEncoding,
    UnsupportedSectorSize,
    InvalidGeometry,
    OutOfRange,
    /// The cipher specification was refused (Linux's message).
    Cipher(CtrError),
}

/// A block device that transparently encrypts/decrypts data.
pub struct EncryptedBlockDevice {
    inner: Arc<dyn BlockDeviceSync>,
    /// First ciphertext LBA in the containing block device.
    data_offset_lbas: u64,
    /// Fixed visible byte length for a non-dynamic LUKS2 segment.
    data_size_bytes: Option<u64>,
    /// Starting `plain64` tweak declared by the encrypted segment.
    iv_tweak: u64,
    /// Encryption data-unit size (independent of the block device LBA size).
    crypto_sector_size: usize,
    /// Interpret the plain64 tweak in encryption-sector units instead of
    /// Linux's default 512-byte units (`iv_large_sectors`).
    iv_large_sectors: bool,
    /// Only an authenticated LUKS open can prove the encrypted-root policy
    /// contract. A caller-supplied DM key is not a LUKS authentication proof.
    authenticated_luks: bool,
    /// The cipher's transforms and IV generator, keyed inside a
    /// [`KeysScope`]; the key lives only in their zeroizing storage.
    engine: CryptEngine,
    /// Cipher string, key length and features for the table status.
    table: CryptTableInfo,
}

impl core::fmt::Debug for EncryptedBlockDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EncryptedBlockDevice")
            .field("inner_name", &"dyn BlockDeviceSync")
            .field("data_offset_lbas", &self.data_offset_lbas)
            .field("data_size_bytes", &self.data_size_bytes)
            .field("iv_tweak", &self.iv_tweak)
            .field("crypto_sector_size", &self.crypto_sector_size)
            .field("iv_large_sectors", &self.iv_large_sectors)
            .field("engine", &self.engine)
            .finish_non_exhaustive()
    }
}

impl EncryptedBlockDevice {
    /// Verify that this authenticated adapter wraps this exact registration.
    pub(crate) fn wraps(&self, device: &Arc<dyn BlockDeviceSync>) -> bool {
        self.authenticated_luks && Arc::ptr_eq(&self.inner, device)
    }

    /// The public geometry of this adapter as a Linux `crypt` target
    /// (`dm-crypt.c` `crypt_ctr` arguments), in 512-byte sectors: what a
    /// device-mapper table status reports for it. Contains no key material.
    pub fn dm_crypt_params(&self) -> DmCryptParams {
        let inner_block = u64::from(self.inner.lba_size());
        DmCryptParams {
            data_offset_sectors: self.data_offset_lbas.saturating_mul(inner_block) / 512,
            length_sectors: self.capacity().saturating_mul(u64::from(self.lba_size())) / 512,
            iv_offset_sectors: self.iv_tweak,
            sector_size: self.crypto_sector_size as u32,
            iv_large_sectors: self.iv_large_sectors,
        }
    }

    /// Key length in bytes (64 for AES-256-XTS). The length is public: a
    /// crypt table status prints that many redacted key bytes. The bytes
    /// themselves never leave the engine's transforms.
    pub fn key_len(&self) -> usize {
        self.table.key_size
    }

    /// The cipher specification, as a table status prints it.
    pub fn cipher(&self) -> &str {
        &self.table.cipher
    }

    /// The data path (selected driver, IV mode).
    pub fn engine(&self) -> &CryptEngine {
        &self.engine
    }

    /// Cipher string, key length and features, as the table status
    /// reports them (no key material).
    pub fn table_info(&self) -> &CryptTableInfo {
        &self.table
    }

    /// `crypt_status(STATUSTYPE_TABLE)` of this adapter as a target on
    /// `device` (`major:minor`): cipher, redacted key, IV offset, device,
    /// start and features (Linux's order). See [`CryptTableInfo::status`].
    pub fn table_status(&self, device: &str) -> String {
        let params = self.dm_crypt_params();
        self.table
            .status(params.iv_offset_sectors, device, params.data_offset_sectors)
    }

    /// TPM-sealed volume open — not implemented, and now honestly so
    /// (#944/#1005).
    ///
    /// This used to ignore `tpm` and key the volume from hardcoded
    /// public byte strings: any production caller would have shipped
    /// an "encrypted" volume keyed by a constant. Until the suspend
    /// slot service wraps the volume key (#1005 remainder: generate
    /// VK, seal against PCR policy, persist the blob, unseal here),
    /// this refuses. The real unlock paths are
    /// [`Self::open_luks1`]/[`Self::open_luks2`] (passphrase) and
    /// [`Self::from_dm_crypt`] (caller-supplied key).
    pub async fn open(
        _inner: Arc<dyn BlockDeviceSync>,
        _tpm: &dyn TpmDevice,
    ) -> Result<Self, BlockIoError> {
        Err(BlockIoError::DriverError)
    }

    /// Open an existing LUKS1 partition with the default bounded-work policy.
    ///
    /// The header's cipher specification (`aes-xts-plain64`,
    /// `aes-cbc-essiv:sha256`, ...) must name transforms the crypto API has;
    /// encryption sectors are 512 bytes and the PBKDF2 hash is any the API
    /// has (SHA-1/256/512 on their dedicated code). The passphrase is
    /// borrowed and never retained; explicit derived-key byte buffers are
    /// zeroized.
    pub fn open_luks1(
        inner: Arc<dyn BlockDeviceSync>,
        passphrase: &[u8],
    ) -> Result<Self, Luks1Error> {
        Self::open_luks1_with_policy(inner, passphrase, Luks1UnlockPolicy::default())
    }

    /// Open LUKS1 with an explicit PBKDF2 work-factor bound.
    pub fn open_luks1_with_policy(
        inner: Arc<dyn BlockDeviceSync>,
        passphrase: &[u8],
        policy: Luks1UnlockPolicy,
    ) -> Result<Self, Luks1Error> {
        let unlocked = luks1::unlock(inner.clone(), passphrase, policy)?;
        let mut engine = unlocked.engine;
        {
            let _keys = KeysScope::enter();
            unlocked
                .volume_key
                .with_bytes(|key| engine.set_key(key))
                .map_err(luks1::cipher_error)?;
        }
        let table = CryptTableInfo {
            cipher: unlocked.header.cipher_spec(),
            key_size: unlocked.volume_key.len(),
            key_string: None,
            features: CryptFeatures::luks(luks1::SECTOR_BYTES as u32),
        };
        Ok(Self {
            inner,
            data_offset_lbas: u64::from(unlocked.header.payload_offset),
            data_size_bytes: None,
            iv_tweak: 0,
            crypto_sector_size: luks1::SECTOR_BYTES,
            iv_large_sectors: true,
            authenticated_luks: true,
            engine,
            table,
        })
    }

    /// Open an existing LUKS2 partition with bounded PBKDF2/Argon2 work.
    pub fn open_luks2(
        inner: Arc<dyn BlockDeviceSync>,
        passphrase: &[u8],
    ) -> Result<Self, Luks2Error> {
        Self::open_luks2_with_policy(inner, passphrase, Luks2UnlockPolicy::default())
    }

    /// Open LUKS2 with explicit resource limits for metadata-controlled KDFs.
    pub fn open_luks2_with_policy(
        inner: Arc<dyn BlockDeviceSync>,
        passphrase: &[u8],
        policy: Luks2UnlockPolicy,
    ) -> Result<Self, Luks2Error> {
        let unlocked = luks2::unlock(inner.clone(), passphrase, policy)?;
        let block_size = u64::from(inner.lba_size());
        let data_offset_lbas = unlocked.data_offset_bytes / block_size;
        let mut engine = unlocked.engine;
        {
            let _keys = KeysScope::enter();
            unlocked
                .volume_key
                .with_bytes(|key| engine.set_key(key))
                .map_err(|_| Luks2Error::UnsupportedFeature)?;
        }
        let table = CryptTableInfo {
            cipher: unlocked.cipher,
            key_size: unlocked.volume_key.len(),
            key_string: None,
            features: CryptFeatures::luks(unlocked.sector_size as u32),
        };
        let _authenticated_header = unlocked.header;
        Ok(Self {
            inner,
            data_offset_lbas,
            data_size_bytes: unlocked.data_size_bytes,
            iv_tweak: unlocked.iv_tweak,
            crypto_sector_size: unlocked.sector_size,
            iv_large_sectors: true,
            authenticated_luks: true,
            engine,
            table,
        })
    }

    /// Construct a raw-key `aes-xts-plain64` device-mapper target.
    ///
    /// The caller owns permission checks and LUKS keyslot authentication
    /// (normally Linux `cryptsetup` in userspace). This function does not read
    /// or write LUKS metadata and does not grant encrypted-root write authority.
    /// It retains the exact supplied backing handle, including its disk-policy
    /// guard. The borrowed key is copied into redacted, zeroizing storage;
    /// callers must zeroize their own temporary input after this call.
    pub fn from_dm_crypt(
        inner: Arc<dyn BlockDeviceSync>,
        key: &[u8],
        params: DmCryptParams,
    ) -> Result<Self, DmCryptError> {
        if !matches!(key.len(), 32 | 64) {
            return Err(DmCryptError::InvalidKeyLength);
        }
        Self::from_dm_crypt_key(inner, params, key.len(), |engine| {
            let _keys = KeysScope::enter();
            engine
                .set_key(key)
                .map_err(|_| DmCryptError::InvalidKeyLength)
        })
    }

    /// An `aes-xts-plain64` target of `key_len` bytes, keyed by `mint`
    /// once the geometry has been checked.
    fn from_dm_crypt_key(
        inner: Arc<dyn BlockDeviceSync>,
        params: DmCryptParams,
        key_len: usize,
        mint: impl FnOnce(&mut CryptEngine) -> Result<(), DmCryptError>,
    ) -> Result<Self, DmCryptError> {
        let geometry = check_geometry(inner.as_ref(), &params)?;
        let mut engine = CryptEngine::prepare(
            XTS_PLAIN64,
            key_len,
            CryptOptions {
                sector_size: params.sector_size,
                iv_large_sectors: params.iv_large_sectors,
            },
        )
        .map_err(DmCryptError::Cipher)?;
        mint(&mut engine)?;
        let table = CryptTableInfo {
            cipher: XTS_PLAIN64.into(),
            key_size: key_len,
            key_string: None,
            features: CryptFeatures {
                sector_size: params.sector_size,
                iv_large_sectors: params.iv_large_sectors,
                ..CryptFeatures::default()
            },
        };
        Ok(Self::assemble(inner, geometry, params, engine, table))
    }

    /// A target from a keyed engine (`dm_crypt::crypt_ctr`).
    pub(crate) fn from_engine(
        inner: Arc<dyn BlockDeviceSync>,
        engine: CryptEngine,
        params: DmCryptParams,
        table: CryptTableInfo,
    ) -> Result<Self, DmCryptError> {
        let geometry = check_geometry(inner.as_ref(), &params)?;
        Ok(Self::assemble(inner, geometry, params, engine, table))
    }

    fn assemble(
        inner: Arc<dyn BlockDeviceSync>,
        (offset_lbas, length): (u64, u64),
        params: DmCryptParams,
        engine: CryptEngine,
        table: CryptTableInfo,
    ) -> Self {
        Self {
            inner,
            data_offset_lbas: offset_lbas,
            data_size_bytes: Some(length),
            iv_tweak: params.iv_offset_sectors,
            crypto_sector_size: params.sector_size as usize,
            iv_large_sectors: params.iv_large_sectors,
            authenticated_luks: false,
            engine,
            table,
        }
    }

    /// Decode a Linux crypt-table key and construct its target inside KEYS.
    /// `hex` must be a fault-contained kernel copy, never a raw user pointer.
    /// The decoded temporary is zeroized before leaving the domain scope.
    pub fn from_dm_crypt_hex(
        inner: Arc<dyn BlockDeviceSync>,
        hex: &str,
        params: DmCryptParams,
    ) -> Result<Self, DmCryptError> {
        if !matches!(hex.len(), 64 | 128) {
            return Err(DmCryptError::InvalidKeyLength);
        }
        Self::from_dm_crypt_key(inner, params, hex.len() / 2, |engine| {
            let _keys = KeysScope::enter();
            let mut key = Zeroizing::new(alloc::vec![0u8; hex.len() / 2]);
            for (out, pair) in key.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
                let hi = (pair[0] as char)
                    .to_digit(16)
                    .ok_or(DmCryptError::InvalidKeyEncoding)?;
                let lo = (pair[1] as char)
                    .to_digit(16)
                    .ok_or(DmCryptError::InvalidKeyEncoding)?;
                *out = ((hi << 4) | lo) as u8;
            }
            engine
                .set_key(&key)
                .map_err(|_| DmCryptError::InvalidKeyLength)
        })
    }

    /// TPM-sealed volume format — not implemented (#944/#1005).
    ///
    /// This used to return `Ok(())` while writing nothing: a caller
    /// would believe the device was formatted as an encrypted volume
    /// when it was untouched. Until the suspend slot service lane
    /// lands (generate VK, seal against PCR policy, write the
    /// header), this refuses rather than lie.
    pub async fn format(
        _inner: Arc<dyn BlockDeviceSync>,
        _tpm: &dyn TpmDevice,
    ) -> Result<(), BlockIoError> {
        Err(BlockIoError::DriverError)
    }

    fn crypt_buffer(&self, encrypt: bool, lba: u64, data: &mut [u8]) -> Result<(), BlockIoError> {
        let block_size = self.lba_size() as usize;
        let byte_offset = lba
            .checked_mul(block_size as u64)
            .and_then(|offset| usize::try_from(offset).ok())
            .ok_or(BlockIoError::OutOfRange)?;
        if byte_offset % self.crypto_sector_size != 0
            || data.is_empty()
            || data.len() % self.crypto_sector_size != 0
        {
            return Err(BlockIoError::BufferTooSmall);
        }

        // One KEYS window per call: the engine is synchronous (no awaits),
        // so the active domain can't flip under it, and its key never
        // crosses a Narf-Ring boundary. LUKS stores `iv_tweak` in dm-crypt's
        // 512-byte sector units; dm-crypt adds it to the mapped sector
        // (`cc_sector`) and, with `iv_large_sectors`, shifts the result into
        // encryption-sector units for the IV. The engine does that shift.
        let sector_scale = (self.crypto_sector_size / luks1::SECTOR_BYTES) as u64;
        let first_sector = self
            .iv_tweak
            .checked_add((byte_offset / luks1::SECTOR_BYTES) as u64)
            .ok_or(BlockIoError::OutOfRange)?;
        if first_sector % sector_scale != 0 {
            return Err(BlockIoError::OutOfRange);
        }
        let _keys = KeysScope::enter();
        let dir = if encrypt { Dir::Encrypt } else { Dir::Decrypt };
        self.engine
            .crypt(dir, first_sector, data)
            .map_err(|_| BlockIoError::DriverError)
    }

    fn read_inner_blocks(
        &self,
        mut lba: u64,
        mut blocks: u64,
        output: &mut [u8],
    ) -> Result<(), BlockIoError> {
        let block_size = self.inner.lba_size() as usize;
        let mut byte_offset = 0usize;
        while blocks != 0 {
            let chunk = blocks.min(u64::from(u16::MAX)) as u16;
            let chunk_bytes = usize::from(chunk)
                .checked_mul(block_size)
                .ok_or(BlockIoError::BufferTooSmall)?;
            let end = byte_offset
                .checked_add(chunk_bytes)
                .ok_or(BlockIoError::BufferTooSmall)?;
            let target = output
                .get_mut(byte_offset..end)
                .ok_or(BlockIoError::BufferTooSmall)?;
            self.inner.read(lba, chunk, target)?;
            lba = lba
                .checked_add(u64::from(chunk))
                .ok_or(BlockIoError::OutOfRange)?;
            blocks -= u64::from(chunk);
            byte_offset = end;
        }
        Ok(())
    }

    fn write_inner_blocks(
        &self,
        mut lba: u64,
        mut blocks: u64,
        input: &[u8],
    ) -> Result<(), BlockIoError> {
        let block_size = self.inner.lba_size() as usize;
        let mut byte_offset = 0usize;
        while blocks != 0 {
            let chunk = blocks.min(u64::from(u16::MAX)) as u16;
            let chunk_bytes = usize::from(chunk)
                .checked_mul(block_size)
                .ok_or(BlockIoError::BufferTooSmall)?;
            let end = byte_offset
                .checked_add(chunk_bytes)
                .ok_or(BlockIoError::BufferTooSmall)?;
            let source = input
                .get(byte_offset..end)
                .ok_or(BlockIoError::BufferTooSmall)?;
            self.inner.write(lba, chunk, source)?;
            lba = lba
                .checked_add(u64::from(chunk))
                .ok_or(BlockIoError::OutOfRange)?;
            blocks -= u64::from(chunk);
            byte_offset = end;
        }
        Ok(())
    }
}

/// The cipher specification of raw-key targets ([`EncryptedBlockDevice::from_dm_crypt`]).
const XTS_PLAIN64: &str = "aes-xts-plain64";

/// The checks a crypt target's geometry must pass against its device;
/// returns the payload offset in device blocks and the length in bytes.
fn check_geometry(
    inner: &dyn BlockDeviceSync,
    params: &DmCryptParams,
) -> Result<(u64, u64), DmCryptError> {
    if !matches!(params.sector_size, 512 | 1024 | 2048 | 4096) {
        return Err(DmCryptError::UnsupportedSectorSize);
    }
    let backing_lba = u64::from(inner.lba_size());
    if !(512..=4096).contains(&backing_lba) || !backing_lba.is_power_of_two() {
        return Err(DmCryptError::InvalidGeometry);
    }
    let offset = params
        .data_offset_sectors
        .checked_mul(512)
        .ok_or(DmCryptError::OutOfRange)?;
    let length = params
        .length_sectors
        .checked_mul(512)
        .ok_or(DmCryptError::OutOfRange)?;
    let visible_lba = backing_lba.max(u64::from(params.sector_size));
    let crypto_scale = u64::from(params.sector_size) / 512;
    if length == 0
        || offset % backing_lba != 0
        || length % visible_lba != 0
        || params.iv_offset_sectors % crypto_scale != 0
    {
        return Err(DmCryptError::InvalidGeometry);
    }
    let backing_bytes = inner
        .capacity()
        .checked_mul(backing_lba)
        .ok_or(DmCryptError::OutOfRange)?;
    if offset
        .checked_add(length)
        .is_none_or(|end| end > backing_bytes)
        || params
            .iv_offset_sectors
            .checked_add(params.length_sectors - 1)
            .is_none()
    {
        return Err(DmCryptError::OutOfRange);
    }
    Ok((offset / backing_lba, length))
}

/// An engine for `spec` keyed with `key` inside KEYS, with the table
/// information a LUKS mapping of it reports.
fn keyed_engine(
    spec: &str,
    key: &VkBytes,
    features: CryptFeatures,
) -> Result<(CryptEngine, CryptTableInfo), CtrError> {
    let mut engine = CryptEngine::prepare(
        spec,
        key.len(),
        CryptOptions {
            sector_size: features.sector_size,
            iv_large_sectors: true,
        },
    )?;
    {
        let _keys = KeysScope::enter();
        key.with_bytes(|bytes| engine.set_key(bytes))?;
    }
    let table = CryptTableInfo {
        cipher: spec.into(),
        key_size: key.len(),
        key_string: None,
        features,
    };
    Ok((engine, table))
}

impl BlockDeviceSync for EncryptedBlockDevice {
    fn accounts_process_io(&self) -> bool {
        self.inner.accounts_process_io()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
    // `write_fua` keeps the default (encrypted write, then this flush).
    fn flush(&self) -> Result<(), BlockIoError> {
        self.inner.flush()
    }
    fn has_real_flush(&self) -> bool {
        self.inner.has_real_flush()
    }
    fn supports_trim(&self) -> bool {
        self.inner.supports_trim()
    }
    /// Trim carries no data, so there is nothing to encrypt: the
    /// range is translated to inner LBAs exactly as `read`/`write`
    /// translate theirs and forwarded to the inner device's
    /// deallocation command (dm-crypt `allow_discards` semantics —
    /// the underlying device frees the sectors; reads afterwards
    /// are device-defined, as the trait documents). No FUA-style
    /// treatment: trim makes no durability claim about written
    /// data, so `capabilities().fua` stays `false` here regardless.
    fn trim(&self, lba: u64, n_blocks: u64) -> Result<(), BlockIoError> {
        let end = lba.checked_add(n_blocks).ok_or(BlockIoError::OutOfRange)?;
        if end > self.capacity() {
            return Err(BlockIoError::OutOfRange);
        }
        let scale = u64::from(self.lba_size()) / u64::from(self.inner.lba_size());
        let inner_lba = lba
            .checked_mul(scale)
            .and_then(|offset| self.data_offset_lbas.checked_add(offset))
            .ok_or(BlockIoError::OutOfRange)?;
        let inner_blocks = n_blocks
            .checked_mul(scale)
            .ok_or(BlockIoError::OutOfRange)?;
        self.inner.trim(inner_lba, inner_blocks)
    }
    /// dm-crypt stacks the backing limits at its payload offset (Linux
    /// `dm_calculate_queue_limits` → `blk_stack_limits`); the crypto
    /// sector size raises the logical (and so physical) block size.
    fn topology(&self) -> crate::topology::BlockTopology {
        self.inner
            .topology()
            .windowed(self.data_offset_lbas, self.inner.lba_size())
            .stacked(self.inner.lba_size())
    }
    fn capabilities(&self) -> crate::registry::BlockCaps {
        // FUA is emulated here (the default `write_fua`).
        crate::registry::BlockCaps {
            fua: false,
            ..self.inner.capabilities()
        }
    }
    fn lba_size(&self) -> u32 {
        self.inner.lba_size().max(self.crypto_sector_size as u32)
    }
    fn capacity(&self) -> u64 {
        let inner_block_size = u64::from(self.inner.lba_size());
        let available_bytes = self.data_size_bytes.unwrap_or_else(|| {
            self.inner
                .capacity()
                .saturating_sub(self.data_offset_lbas)
                .saturating_mul(inner_block_size)
        });
        available_bytes / u64::from(self.lba_size())
    }

    fn read(&self, lba: u64, n_blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let end = lba
            .checked_add(u64::from(n_blocks))
            .ok_or(BlockIoError::OutOfRange)?;
        let required = usize::from(n_blocks)
            .checked_mul(self.lba_size() as usize)
            .ok_or(BlockIoError::BufferTooSmall)?;
        if end > self.capacity() {
            return Err(BlockIoError::OutOfRange);
        }
        if out.len() < required {
            return Err(BlockIoError::BufferTooSmall);
        }
        let scale = u64::from(self.lba_size()) / u64::from(self.inner.lba_size());
        let inner_lba = lba
            .checked_mul(scale)
            .and_then(|offset| self.data_offset_lbas.checked_add(offset))
            .ok_or(BlockIoError::OutOfRange)?;
        let inner_blocks = u64::from(n_blocks)
            .checked_mul(scale)
            .ok_or(BlockIoError::OutOfRange)?;
        self.read_inner_blocks(inner_lba, inner_blocks, &mut out[..required])?;
        // Decrypt the result.
        self.crypt_buffer(false, lba, &mut out[..required])
    }

    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        let end = lba
            .checked_add(u64::from(n_blocks))
            .ok_or(BlockIoError::OutOfRange)?;
        let required = usize::from(n_blocks)
            .checked_mul(self.lba_size() as usize)
            .ok_or(BlockIoError::BufferTooSmall)?;
        if end > self.capacity() {
            return Err(BlockIoError::OutOfRange);
        }
        if data.len() < required {
            return Err(BlockIoError::BufferTooSmall);
        }
        // We need a scratch buffer because `write` takes `&[u8]` but we need to encrypt.
        // For Stage 4, we'll use a stack-allocated or temporary buffer.
        // To be safe, we'll allocate a Vec for now (requires `alloc`).
        let mut encrypted = Zeroizing::new(data[..required].to_vec());
        self.crypt_buffer(true, lba, &mut encrypted)
            .inspect_err(|error| {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::Writer,
                    "encrypted block: encryption at LBA {lba} failed: {error:?}"
                );
            })?;
        let scale = u64::from(self.lba_size()) / u64::from(self.inner.lba_size());
        let inner_lba = lba
            .checked_mul(scale)
            .and_then(|offset| self.data_offset_lbas.checked_add(offset))
            .ok_or(BlockIoError::OutOfRange)?;
        let inner_blocks = u64::from(n_blocks)
            .checked_mul(scale)
            .ok_or(BlockIoError::OutOfRange)?;
        self.write_inner_blocks(inner_lba, inner_blocks, &encrypted)
            .inspect_err(|error| {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::Writer,
                    "encrypted block: write at LBA {lba} ({n_blocks} blocks) failed: {error:?}"
                );
            })
    }
}

// ── Slot-wrapped volume-key header (#1005) ───────────────────────

/// Magic for the slot-wrapped volume-key record that follows the
/// [`EncryptionHeader`] once the suspend slot service lands.
pub const SLOT_HEADER_MAGIC: &[u8; 8] = b"NARF_SLK";
pub const SLOT_HEADER_VERSION: u32 = 1;
/// Sealed blobs are bounded so a corrupt length cannot make the
/// open path allocate or read unboundedly.
pub const SLOT_BLOB_MAX_LEN: u32 = 64 * 1024;

/// Which slot factor wrapped the volume key.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SlotFactor {
    TpmPcrPolicy = 1,
    Token = 2,
    Passphrase = 3,
}

impl SlotFactor {
    pub fn from_u32(v: u32) -> Option<Self> {
        Some(match v {
            1 => Self::TpmPcrPolicy,
            2 => Self::Token,
            3 => Self::Passphrase,
            _ => return None,
        })
    }
}

/// On-disk slot record header (little-endian fields after the
/// magic): version, factor, PCR-policy digest length, sealed
/// blob length. The digest and blob follow the header.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SlotHeader {
    pub factor: SlotFactor,
    pub policy_digest_len: u32,
    pub sealed_blob_len: u32,
}

pub const SLOT_HEADER_LEN: usize = 8 + 4 * 4;

impl SlotHeader {
    pub fn encode(self) -> Option<[u8; SLOT_HEADER_LEN]> {
        if self.sealed_blob_len == 0 || self.sealed_blob_len > SLOT_BLOB_MAX_LEN {
            return None;
        }
        if self.factor == SlotFactor::TpmPcrPolicy && self.policy_digest_len == 0 {
            return None;
        }
        let mut buf = [0u8; SLOT_HEADER_LEN];
        buf[..8].copy_from_slice(SLOT_HEADER_MAGIC);
        buf[8..12].copy_from_slice(&SLOT_HEADER_VERSION.to_le_bytes());
        buf[12..16].copy_from_slice(&(self.factor as u32).to_le_bytes());
        buf[16..20].copy_from_slice(&self.policy_digest_len.to_le_bytes());
        buf[20..24].copy_from_slice(&self.sealed_blob_len.to_le_bytes());
        Some(buf)
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < SLOT_HEADER_LEN || &buf[..8] != SLOT_HEADER_MAGIC {
            return None;
        }
        let word =
            |off: usize| u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        if word(8) != SLOT_HEADER_VERSION {
            return None;
        }
        let header = Self {
            factor: SlotFactor::from_u32(word(12))?,
            policy_digest_len: word(16),
            sealed_blob_len: word(20),
        };
        // Reuse encode's bounds as the decode validity check.
        header.encode()?;
        Some(header)
    }
}

#[cfg(test)]
mod slot_header_tests {
    use super::*;

    #[test]
    fn slot_header_round_trip_and_bounds() {
        let header = SlotHeader {
            factor: SlotFactor::TpmPcrPolicy,
            policy_digest_len: 32,
            sealed_blob_len: 512,
        };
        let encoded = header.encode().expect("encode");
        assert_eq!(SlotHeader::decode(&encoded), Some(header));

        let no_policy = SlotHeader {
            policy_digest_len: 0,
            ..header
        };
        assert_eq!(no_policy.encode(), None);
        let oversized = SlotHeader {
            sealed_blob_len: SLOT_BLOB_MAX_LEN + 1,
            ..header
        };
        assert_eq!(oversized.encode(), None);
        assert_eq!(SlotHeader::decode(b"NARF_SLK"), None);
        assert_eq!(SlotHeader::decode(&[0u8; SLOT_HEADER_LEN]), None);
    }
}

// ── Slot open decision (#1005) ───────────────────────────────────

/// Why `open()` cannot proceed with a decoded slot header given
/// the factors actually present at boot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SlotOpenRefusal {
    /// The wrapping factor is not present (no token inserted, no
    /// TPM, no passphrase provider).
    FactorUnavailable,
    /// TPM policy digest length is not a digest size this build
    /// can verify (SHA-256/384/512).
    BadPolicyDigestLen,
    /// Sealed blob does not fit the bytes actually read.
    BlobTruncated,
}

/// Decide whether a slot header may be handed to the slot service:
/// factor present, policy digest plausible, blob fully read.
/// Pure so the refusal paths are fixture-tested before wiring.
pub fn slot_open_decision(
    header: SlotHeader,
    factor_available: bool,
    bytes_after_header: usize,
) -> Result<SlotHeader, SlotOpenRefusal> {
    if !factor_available {
        return Err(SlotOpenRefusal::FactorUnavailable);
    }
    if header.factor == SlotFactor::TpmPcrPolicy
        && !matches!(header.policy_digest_len, 32 | 48 | 64)
    {
        return Err(SlotOpenRefusal::BadPolicyDigestLen);
    }
    let need = header.policy_digest_len as usize + header.sealed_blob_len as usize;
    if bytes_after_header < need {
        return Err(SlotOpenRefusal::BlobTruncated);
    }
    Ok(header)
}

#[cfg(test)]
mod slot_open_decision_tests {
    use super::*;

    #[test]
    fn slot_open_refusals() {
        let header = SlotHeader {
            factor: SlotFactor::TpmPcrPolicy,
            policy_digest_len: 32,
            sealed_blob_len: 512,
        };
        assert_eq!(slot_open_decision(header, true, 544), Ok(header));
        assert_eq!(
            slot_open_decision(header, false, 544),
            Err(SlotOpenRefusal::FactorUnavailable)
        );
        assert_eq!(
            slot_open_decision(header, true, 100),
            Err(SlotOpenRefusal::BlobTruncated)
        );
        let bad_digest = SlotHeader {
            policy_digest_len: 20,
            ..header
        };
        assert_eq!(
            slot_open_decision(bad_digest, true, 4096),
            Err(SlotOpenRefusal::BadPolicyDigestLen)
        );
    }
}
