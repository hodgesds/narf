// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2015, Google, Inc.
// Copyright 2019 Google LLC
// Linux sources for portions of this file:
// - fs/crypto/keyring.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/keyring.c
//   Original authors: Google LLC
// - include/uapi/linux/fscrypt.h (GPL-2.0 WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/fscrypt.h
//   Original authors: the Linux fscrypt developers (the header names none)
// - fs/crypto/block.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/block.c
//   Original authors: Google LLC
// - fs/crypto/fscrypt_private.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/fscrypt_private.h
//   Original authors: Michael Halcrow, Ildar Muslukhov, Uday Savagaonkar; Google, Inc.
// Related Linux source (v7.3-rc4): Documentation/filesystems/fscrypt.rst.
// Modified for NARF, 2026-12-15. The key specifier layout, the per-user claims, the two-step
// removal and the key status values follow those files; the keyring is
// a per-superblock table here, not a Linux keyring. Hardware-wrapped keys
// (software-secret KDF, separate identifier context) and the inline-crypt
// prepared keys follow keyring.c and block.c. Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! The per-superblock master-key keyring (fscrypt.rst "Adding keys",
//! "Removing keys", "Getting key status").
//!
//! Each master key is identified by a [`KeySpec`]: an 8-byte descriptor
//! (v1 policies, chosen by userspace, CAP_SYS_ADMIN to add or remove) or a
//! 16-byte identifier the kernel derives from the key with HKDF (v2
//! policies). A v2 key records which users (by fsuid) added it; removal
//! by one user only drops that user's claim until no claim is left. Each
//! claim counts as a key in that user's key quota (`add_master_key_user`).
//!
//! Removing the key wipes the secret and every key derived from it held
//! here, then asks the filesystem to lock the inodes that were unlocked
//! with it. Every unlocked inode holds an *active reference* on its master
//! key (Linux `mk_active_refs`, one per `fscrypt_inode_info`); while one
//! is left after the filesystem evicted what it could, the key object
//! stays in the keyring, secret-less, as "incompletely removed"
//! (`FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY`). The busy inodes keep
//! their keys and work on; a later removal retries locking them, and the
//! key leaves the keyring by itself once the last of them goes
//! (`fscrypt_put_master_key_activeref`).
//!
//! A hardware-wrapped master key (`FSCRYPT_ADD_KEY_FLAG_HW_WRAPPED`) is
//! kept as the wrapped blob; its HKDF state comes from the software secret
//! the inline encryption hardware derives from it
//! (`blk_crypto_derive_sw_secret`), which needs a `-o inlinecrypt` mount
//! ([`Keyring::set_inline_crypt`]) on a device whose profile supports
//! wrapped keys.
//!
//! All secrets are `Zeroizing`: dropping the last reference wipes them.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use narf_block::blk_crypto::{self, BlkCryptoError, CryptoProfile, SW_SECRET_SIZE};
use narf_crypto::api::SkcipherTfm;
use narf_lib::sync::IrqSafeSpinLock;
use zeroize::Zeroizing;

use super::kdf::{self, Hkdf, SipKey};
use super::policy::{KEY_DESCRIPTOR_SIZE, KEY_IDENTIFIER_SIZE};
use crate::procfs::keys::HeldKey;
use crate::FsError;

/// `FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR`.
pub const KEY_SPEC_TYPE_DESCRIPTOR: u32 = 1;
/// `FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER`.
pub const KEY_SPEC_TYPE_IDENTIFIER: u32 = 2;
/// `sizeof(struct fscrypt_key_specifier)`.
pub const KEY_SPEC_SIZE: usize = 40;
/// `FSCRYPT_MIN_KEY_SIZE`.
pub const MIN_KEY_SIZE: usize = 16;
/// `FSCRYPT_MAX_RAW_KEY_SIZE`.
pub const MAX_KEY_SIZE: usize = 64;
/// `FSCRYPT_MAX_HW_WRAPPED_KEY_SIZE`.
pub const MAX_HW_WRAPPED_KEY_SIZE: usize = blk_crypto::MAX_HW_WRAPPED_KEY_SIZE;

/// `FSCRYPT_KEY_STATUS_*`.
pub mod status {
    pub const ABSENT: u32 = 1;
    pub const PRESENT: u32 = 2;
    pub const INCOMPLETELY_REMOVED: u32 = 3;
    /// `FSCRYPT_KEY_STATUS_FLAG_ADDED_BY_SELF`.
    pub const FLAG_ADDED_BY_SELF: u32 = 1;
}

/// `FSCRYPT_KEY_REMOVAL_STATUS_FLAG_*`.
pub mod removal {
    pub const FILES_BUSY: u32 = 1;
    pub const OTHER_USERS: u32 = 2;
}

/// Which master key (`struct fscrypt_key_specifier`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeySpec {
    Descriptor([u8; KEY_DESCRIPTOR_SIZE]),
    Identifier([u8; KEY_IDENTIFIER_SIZE]),
}

impl KeySpec {
    /// `valid_key_spec` + decode: `__reserved` must be zero and the type
    /// known (`EINVAL` otherwise).
    pub fn from_uapi(b: &[u8]) -> Result<Self, FsError> {
        if b.len() < KEY_SPEC_SIZE {
            return Err(FsError::InvalidData);
        }
        let kind = u32::from_ne_bytes(b[0..4].try_into().unwrap());
        if b[4..8] != [0; 4] {
            return Err(FsError::InvalidData);
        }
        match kind {
            KEY_SPEC_TYPE_DESCRIPTOR => Ok(Self::Descriptor(b[8..16].try_into().unwrap())),
            KEY_SPEC_TYPE_IDENTIFIER => Ok(Self::Identifier(b[8..24].try_into().unwrap())),
            _ => Err(FsError::InvalidData),
        }
    }

    /// The uapi struct.
    pub fn to_uapi(&self) -> [u8; KEY_SPEC_SIZE] {
        let mut out = [0u8; KEY_SPEC_SIZE];
        match self {
            Self::Descriptor(d) => {
                out[0..4].copy_from_slice(&KEY_SPEC_TYPE_DESCRIPTOR.to_ne_bytes());
                out[8..16].copy_from_slice(d);
            }
            Self::Identifier(i) => {
                out[0..4].copy_from_slice(&KEY_SPEC_TYPE_IDENTIFIER.to_ne_bytes());
                out[8..24].copy_from_slice(i);
            }
        }
        out
    }
}

/// A present master key's secret, with its HKDF state for v2 keys.
pub struct Secret {
    /// The key, or for a hardware-wrapped key the ephemerally-wrapped blob.
    pub raw: Zeroizing<Vec<u8>>,
    /// The KDF: from `raw`, or from the hardware-derived software secret.
    pub hkdf: Option<Hkdf>,
    /// `is_hw_wrapped`.
    pub hw_wrapped: bool,
}

/// A blk-crypto failure as the fscrypt caller sees it.
pub(crate) fn blk_err(e: BlkCryptoError) -> FsError {
    match e {
        BlkCryptoError::InvalidArgument => FsError::InvalidData,
        BlkCryptoError::NotSupported | BlkCryptoError::NoPackage => FsError::OperationNotSupported,
        BlkCryptoError::Busy => FsError::Busy,
        BlkCryptoError::Overflow => FsError::Overflow,
        BlkCryptoError::Fault => FsError::BadAddress,
        BlkCryptoError::BadMessage => FsError::BadChecksum,
        BlkCryptoError::Io => FsError::Io(narf_block::BlockError::IOError),
    }
}

/// A key prepared for one encryption implementation
/// (`struct fscrypt_prepared_key`): a crypto-API transform, or a
/// blk-crypto key for inline encryption.
#[derive(Clone)]
pub enum PreparedKey {
    Tfm(Arc<SkcipherTfm>),
    Inline(Arc<InlineKey>),
}

impl core::fmt::Debug for PreparedKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Tfm(_) => f.write_str("PreparedKey::Tfm"),
            Self::Inline(k) => f.debug_tuple("PreparedKey::Inline").field(k).finish(),
        }
    }
}

impl PreparedKey {
    fn is_inline(&self) -> bool {
        matches!(self, Self::Inline(_))
    }
}

/// A blk-crypto key in use on the filesystem's device
/// (`fscrypt_prepare_inline_crypt_key`), evicted from it when the last
/// user drops it (`fscrypt_destroy_inline_crypt_key`).
pub struct InlineKey {
    pub key: Arc<blk_crypto::BlkCryptoKey>,
    profile: Option<Arc<CryptoProfile>>,
}

impl core::fmt::Debug for InlineKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InlineKey")
            .field("key", &self.key)
            .field("native", &self.profile.is_some())
            .finish()
    }
}

impl InlineKey {
    /// `blk_crypto_init_key` + `blk_crypto_start_using_key` on the device.
    pub(crate) fn new(
        bytes: &[u8],
        key_type: blk_crypto::KeyType,
        mode: blk_crypto::CryptoMode,
        dun_bytes: u32,
        data_unit_size: u32,
        dev: &InlineCryptDev,
    ) -> Result<Self, FsError> {
        let key = blk_crypto::BlkCryptoKey::new(
            bytes,
            key_type,
            mode,
            dun_bytes,
            data_unit_size,
            blk_crypto::CFG_ALLOW_HW,
        )
        .map_err(blk_err)?;
        blk_crypto::start_using_key(dev.profile.as_deref(), &key).map_err(blk_err)?;
        Ok(Self {
            key: narf_lib::sync::shared_arc(key),
            profile: dev.profile.clone(),
        })
    }
}

impl Drop for InlineKey {
    fn drop(&mut self) {
        // A key still in a keyslot is unlinked even when busy; nothing
        // more can be done for it here.
        let _ = blk_crypto::evict_key(self.profile.as_deref(), &self.key);
    }
}

/// `SB_INLINECRYPT` (`-o inlinecrypt`): the filesystem's file contents go
/// through blk-crypto on its block device, natively when the device's
/// inline encryption profile supports the configuration, else through
/// the blk-crypto fallback.
#[derive(Clone, Debug, Default)]
pub struct InlineCryptDev {
    /// The device's profile; `None` when it has no inline encryption.
    pub profile: Option<Arc<CryptoProfile>>,
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Secret")
            .field("len", &self.raw.len())
            .finish_non_exhaustive()
    }
}

/// A key derived from a master key and shared by every inode of a policy
/// that has no per-file keys (DIRECT_KEY, IV_INO_LBLK_*): cached by
/// `(HKDF context, mode, data-unit bits, inline)` (`struct
/// fscrypt_mode_key`).
struct ModeKey {
    context: u8,
    mode: u8,
    du_bits: u8,
    key: PreparedKey,
}

impl ModeKey {
    fn is(&self, context: u8, mode: u8, du_bits: u8, inline: bool) -> bool {
        self.context == context
            && self.mode == mode
            && self.du_bits == du_bits
            && self.key.is_inline() == inline
    }
}

#[derive(Default)]
struct MkState {
    /// `mk_present`: the secret, or `None` once removal started.
    secret: Option<Arc<Secret>>,
    /// `mk_users`: fsuids holding a claim (v2 keys only), each with its
    /// share of that user's quota.
    users: crate::tcb_map::TcbMap<u32, HeldKey>,
    mode_keys: narf_lib::tcb_arena::TcbVec<ModeKey>,
    ino_hash_key: Option<SipKey>,
    /// Unlocked inodes using this key (`mk_active_refs` less the one the
    /// key's presence holds): one per live [`super::InodeKey`].
    active: usize,
}

impl MkState {
    /// Still in the keyring: present, or removed with inodes left
    /// (`mk_active_refs > 0`).
    fn live(&self) -> bool {
        self.secret.is_some() || self.active > 0
    }
}

/// `add_master_key_user`: the claim of `uid` on a v2 key. The key of Linux
/// that stands for it is named `<identifier>.uid.<uid>` and charges
/// `FSCRYPT_MAX_RAW_KEY_SIZE` for its contents.
fn claim(uid: u32) -> Result<HeldKey, FsError> {
    let digits = uid.checked_ilog10().unwrap_or(0) as usize + 1;
    let name = 2 * KEY_IDENTIFIER_SIZE + ".uid.".len() + digits;
    HeldKey::new(uid, name + 1 + MAX_KEY_SIZE)
}

/// The keys of a superblock. This lock is taken before a key's own.
type KeyMap = IrqSafeSpinLock<crate::tcb_map::TcbMap<KeySpec, Arc<MasterKey>>>;

/// One master key (`struct fscrypt_master_key`).
pub struct MasterKey {
    pub spec: KeySpec,
    /// The keyring that holds this key.
    ring: Weak<KeyMap>,
    state: IrqSafeSpinLock<MkState>,
}

impl core::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MasterKey")
            .field("spec", &self.spec)
            .finish_non_exhaustive()
    }
}

impl MasterKey {
    /// The secret, while the key is present.
    pub fn secret(&self) -> Option<Arc<Secret>> {
        self.state.lock().secret.clone()
    }

    /// Whether the secret is present (not removed).
    pub fn present(&self) -> bool {
        self.state.lock().secret.is_some()
    }

    /// Unlocked inodes still using this key.
    pub fn active_inodes(&self) -> usize {
        self.state.lock().active
    }

    /// Take an active reference for a newly unlocked inode; `false` once
    /// removal has started (the inode then stays locked). Pairs with
    /// [`Self::release_active`].
    pub(crate) fn acquire_active(&self) -> bool {
        let mut st = self.state.lock();
        if st.secret.is_none() {
            return false;
        }
        st.active += 1;
        true
    }

    /// Drop an inode's active reference (`fscrypt_put_master_key_activeref`).
    /// The last one of a removed key drops what was derived from it and takes
    /// the key out of the keyring.
    pub(crate) fn release_active(&self) {
        let mut st = self.state.lock();
        st.active = st.active.saturating_sub(1);
        if st.active == 0 && st.secret.is_none() {
            st.mode_keys.clear();
            if let Some(mut k) = st.ino_hash_key.take() {
                zeroize::Zeroize::zeroize(&mut k);
            }
            drop(st);
            self.leave_ring();
        }
    }

    /// Take the key out of its keyring, unless it is in use (again).
    fn leave_ring(&self) {
        let Some(ring) = self.ring.upgrade() else {
            return;
        };
        // The last reference goes after the lock.
        let _gone = {
            let mut keys = ring.lock();
            match keys.get(&self.spec) {
                Some(mk) if core::ptr::eq(&**mk, self) && !mk.state.lock().live() => {
                    keys.remove(&self.spec)
                }
                _ => None,
            }
        };
    }

    /// The cached per-mode key for `(context, mode, du_bits, inline)`,
    /// prepared with `make` (outside the lock) on a miss; `make` must
    /// return an inline key exactly when `inline` is set.
    pub(crate) fn mode_key(
        &self,
        context: u8,
        mode: u8,
        du_bits: u8,
        inline: bool,
        make: impl FnOnce(&Secret) -> Result<PreparedKey, FsError>,
    ) -> Result<Option<PreparedKey>, FsError> {
        let secret = {
            let st = self.state.lock();
            if let Some(k) = st
                .mode_keys
                .iter()
                .find(|k| k.is(context, mode, du_bits, inline))
            {
                return Ok(Some(k.key.clone()));
            }
            match &st.secret {
                Some(s) => s.clone(),
                None => return Ok(None),
            }
        };
        let key = make(&secret)?;
        let mut st = self.state.lock();
        if st.secret.is_none() {
            return Ok(None);
        }
        if let Some(k) = st
            .mode_keys
            .iter()
            .find(|k| k.is(context, mode, du_bits, inline))
        {
            return Ok(Some(k.key.clone()));
        }
        st.mode_keys.push(ModeKey {
            context,
            mode,
            du_bits,
            key: key.clone(),
        });
        Ok(Some(key))
    }

    /// The IV_INO_LBLK_32 inode-number hash key, derived on first use.
    pub(crate) fn ino_hash_key(&self) -> Result<Option<SipKey>, FsError> {
        let secret = {
            let st = self.state.lock();
            if let Some(k) = st.ino_hash_key {
                return Ok(Some(k));
            }
            match &st.secret {
                Some(s) => s.clone(),
                None => return Ok(None),
            }
        };
        let hkdf = secret.hkdf.as_ref().ok_or(FsError::InvalidData)?;
        let key = hkdf.siphash_key(kdf::ctx::INODE_HASH_KEY, &[])?;
        let mut st = self.state.lock();
        if st.secret.is_none() {
            return Ok(None);
        }
        Ok(Some(*st.ino_hash_key.get_or_insert(key)))
    }
}

/// What [`Keyring::begin_remove`] left to do.
#[derive(Debug)]
pub enum RemoveStep {
    /// Only the caller's claim went; others still hold the key
    /// (`FSCRYPT_KEY_REMOVAL_STATUS_FLAG_OTHER_USERS`).
    OtherUsers,
    /// The secret is wiped; lock the inodes that used this key.
    Lock(Arc<MasterKey>),
}

/// What [`Keyring::status`] reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyStatus {
    pub status: u32,
    pub status_flags: u32,
    pub user_count: u32,
}

/// A superblock's keyring (`sb->s_master_keys`), with the superblock's
/// `SB_INLINECRYPT` state.
pub struct Keyring {
    keys: Arc<KeyMap>,
    inline: IrqSafeSpinLock<Option<InlineCryptDev>>,
}

impl core::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keyring")
            .field("keys", &self.keys.lock().len())
            .finish()
    }
}

impl Default for Keyring {
    fn default() -> Self {
        Self::new()
    }
}

impl Keyring {
    pub fn new() -> Self {
        Self {
            keys: Arc::new(IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new())),
            inline: IrqSafeSpinLock::new(None),
        }
    }

    /// `fscrypt_find_master_key`: a present key, or one incompletely
    /// removed.
    pub fn find(&self, spec: &KeySpec) -> Option<Arc<MasterKey>> {
        let mk = self.keys.lock().get(spec).cloned()?;
        // One without either is on its way out (`leave_ring`).
        let live = mk.state.lock().live();
        live.then_some(mk)
    }

    /// Mount with (`Some`) or without `-o inlinecrypt`. Keys prepared
    /// afterwards follow the new state; inodes already unlocked keep theirs.
    pub fn set_inline_crypt(&self, dev: Option<InlineCryptDev>) {
        *self.inline.lock() = dev;
    }

    /// The superblock's `SB_INLINECRYPT` state: `Some` with the device's
    /// profile when mounted `-o inlinecrypt`.
    pub fn inline_crypt(&self) -> Option<InlineCryptDev> {
        self.inline.lock().clone()
    }

    /// `add_master_key`: install `raw` (16..=64 bytes, checked by the
    /// caller) under `spec`, or for a v2 key re-add it / add a claim for
    /// `uid`. A v2 spec's identifier is an output: it is derived from the
    /// key and returned.
    pub fn add(&self, spec: KeySpec, raw: &[u8], uid: u32) -> Result<KeySpec, FsError> {
        let (spec, hkdf) = match spec {
            KeySpec::Descriptor(_) => (spec, None),
            KeySpec::Identifier(_) => {
                let hkdf = Hkdf::new(raw)?;
                let id = kdf::key_identifier(&hkdf)?;
                (KeySpec::Identifier(id), Some(hkdf))
            }
        };
        let secret = Arc::new(Secret {
            raw: Zeroizing::new(raw.to_vec()),
            hkdf,
            hw_wrapped: false,
        });
        self.insert(spec, secret, uid)
    }

    /// `add_master_key` for a hardware-wrapped v2 key (16..=128 bytes,
    /// checked by the caller): the device derives the software secret the
    /// KDF is keyed with (`fscrypt_derive_sw_secret`, `EOPNOTSUPP` without
    /// `-o inlinecrypt` or wrapped-key support), and the identifier comes
    /// from its own HKDF context so it never equals a raw key's.
    pub fn add_hw_wrapped(&self, wrapped: &[u8], uid: u32) -> Result<KeySpec, FsError> {
        let dev = self.inline_crypt().ok_or(FsError::OperationNotSupported)?;
        let mut sw_secret = Zeroizing::new([0u8; SW_SECRET_SIZE]);
        blk_crypto::derive_sw_secret(dev.profile.as_deref(), wrapped, &mut sw_secret)
            .map_err(blk_err)?;
        let hkdf = Hkdf::new(&sw_secret[..])?;
        let id = kdf::key_identifier_for_hw_wrapped(&hkdf)?;
        let secret = Arc::new(Secret {
            raw: Zeroizing::new(wrapped.to_vec()),
            hkdf: Some(hkdf),
            hw_wrapped: true,
        });
        self.insert(KeySpec::Identifier(id), secret, uid)
    }

    /// `do_add_master_key`.
    fn insert(&self, spec: KeySpec, secret: Arc<Secret>, uid: u32) -> Result<KeySpec, FsError> {
        let claimed = matches!(spec, KeySpec::Identifier(_));
        let mut keys = self.keys.lock();
        if let Some(mk) = keys.get(&spec) {
            // `add_existing_master_key`: a new claim, and an incompletely
            // removed key becomes present again; its busy inodes keep
            // their keys.
            let mut st = mk.state.lock();
            if st.live() {
                if claimed && !st.users.contains_key(&uid) {
                    st.users.insert(uid, claim(uid)?);
                }
                if st.secret.is_none() {
                    st.secret = Some(secret);
                }
                return Ok(spec);
            }
        }
        // `add_new_master_key`.
        let mut st = MkState::default();
        if claimed {
            st.users.insert(uid, claim(uid)?);
        }
        st.secret = Some(secret);
        let mk = Arc::new(MasterKey {
            spec,
            ring: Arc::downgrade(&self.keys),
            state: IrqSafeSpinLock::new(st),
        });
        let replaced = keys.insert(spec, mk);
        drop(keys);
        drop(replaced);
        Ok(spec)
    }

    /// `fscrypt_verify_key_added` without the CAP_FOWNER override (the
    /// caller applies it): the v2 key is present and `uid` holds a claim.
    pub fn verify_added(&self, identifier: &[u8; KEY_IDENTIFIER_SIZE], uid: Option<u32>) -> bool {
        self.find(&KeySpec::Identifier(*identifier))
            .is_some_and(|mk| {
                let st = mk.state.lock();
                uid.is_some_and(|u| st.users.contains_key(&u))
            })
    }

    /// The first half of `do_remove_key`: drop `uid`'s claim (or, with
    /// `all_users`, every claim) and, once no claim is left, wipe the
    /// secret and every key derived from it here. `NoKey` when the key is
    /// not in the keyring, or (not `all_users`) when `uid` has no claim on
    /// a key others hold. An incompletely removed key has no claims left:
    /// any caller may retry its removal. The caller then locks the inodes
    /// unlocked with the key and reports to [`Self::finish_remove`].
    pub fn begin_remove(
        &self,
        spec: &KeySpec,
        uid: Option<u32>,
        all_users: bool,
    ) -> Result<RemoveStep, FsError> {
        let mk = self.find(spec).ok_or(FsError::NoKey)?;
        // Many claims go after the lock.
        let mut claims = crate::tcb_map::TcbMap::new();
        let mut st = mk.state.lock();
        if !st.users.is_empty() {
            if all_users {
                core::mem::swap(&mut claims, &mut st.users);
            } else {
                uid.and_then(|u| st.users.remove(&u))
                    .ok_or(FsError::NoKey)?;
            }
            if !st.users.is_empty() {
                return Ok(RemoveStep::OtherUsers);
            }
        }
        // `fscrypt_initiate_key_removal`: the secret goes now. Inodes keep
        // only what they already hold; the shared per-mode keys go with the
        // last of them (`release_active`), and new inodes find no secret.
        st.secret = None;
        if st.active == 0 {
            st.mode_keys.clear();
            if let Some(mut k) = st.ino_hash_key.take() {
                zeroize::Zeroize::zeroize(&mut k);
            }
        }
        drop(st);
        Ok(RemoveStep::Lock(mk))
    }

    /// The second half, after the filesystem locked what it could of the
    /// inodes unlocked with `mk` (`check_for_busy_inodes`): with none left
    /// the key leaves the keyring; otherwise it stays "incompletely
    /// removed" and `FILES_BUSY` is returned. Returns
    /// `removal_status_flags`.
    pub fn finish_remove(&self, mk: &Arc<MasterKey>) -> u32 {
        let st = mk.state.lock();
        if st.active > 0 && st.secret.is_none() {
            return removal::FILES_BUSY;
        }
        drop(st);
        // Gone, or a re-add between the halves made it present again (it
        // then stays).
        mk.leave_ring();
        0
    }

    /// `fscrypt_ioctl_get_key_status` for `spec`, seen by `uid`.
    pub fn status(&self, spec: &KeySpec, uid: Option<u32>) -> KeyStatus {
        let Some(mk) = self.find(spec) else {
            return KeyStatus {
                status: status::ABSENT,
                status_flags: 0,
                user_count: 0,
            };
        };
        let st = mk.state.lock();
        if st.secret.is_none() {
            // Raced with the last inode going: absent.
            let status = if st.active > 0 {
                status::INCOMPLETELY_REMOVED
            } else {
                status::ABSENT
            };
            return KeyStatus {
                status,
                status_flags: 0,
                user_count: 0,
            };
        }
        let mut flags = 0;
        if uid.is_some_and(|u| st.users.contains_key(&u)) {
            flags |= status::FLAG_ADDED_BY_SELF;
        }
        KeyStatus {
            status: status::PRESENT,
            status_flags: flags,
            user_count: st.users.len() as u32,
        }
    }

    /// `fscrypt_destroy_keyring` (unmount): drop and wipe every key.
    pub fn clear(&self) {
        let keys = core::mem::take(&mut *self.keys.lock());
        for mk in keys.into_values() {
            let mut claims = crate::tcb_map::TcbMap::new();
            let mut st = mk.state.lock();
            core::mem::swap(&mut claims, &mut st.users);
            st.secret = None;
            st.mode_keys.clear();
            st.ino_hash_key = None;
        }
    }

    /// Number of keys present or incompletely removed.
    pub fn len(&self) -> usize {
        self.keys.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
