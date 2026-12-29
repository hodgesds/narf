// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2019 Google LLC
// Copyright 2021 Google LLC
// Linux sources for portions of this file:
// - block/blk-crypto-profile.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/block/blk-crypto-profile.c
//   Original authors: Google LLC
// - include/linux/blk-crypto-profile.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/linux/blk-crypto-profile.h
//   Original authors: Google LLC
// - block/blk-crypto-sysfs.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/block/blk-crypto-sysfs.c
//   Original authors: Google LLC
// Related Linux source (v7.3-rc4): Documentation/block/inline-encryption.rst.
// Modified for NARF. Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! `struct blk_crypto_profile`: an inline encryption device's capabilities,
//! its keyslot manager and its key operations.
//!
//! A driver builds a [`CryptoProfile`] from its [`CryptoCaps`] and its
//! [`CryptoLlOps`] and returns it from [`crate::BlockDevice::crypto_profile`].
//! With keyslots, the profile hands each request a [`Keyslot`] programmed
//! with its key: a slot already holding the key is shared (reference
//! counted), otherwise the least recently used idle slot is reprogrammed,
//! and with none idle the request waits for one. A slot keeps its key when
//! its last request completes, so the next request with that key needs no
//! programming, until the key is evicted or its slot reused.

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::task::{Poll, Waker};
use narf_lib::tcb_arena::{TcbDeque, TcbVec};
use narf_lib::tcb_map::TcbChunks;

use narf_lib::sync::{shared_arc, IrqSafeSpinLock};

use super::{BlkCryptoError, BlkCryptoKey, CryptoMode, KeyType, ENCRYPTION_MODE_MAX};
use super::{MAX_HW_WRAPPED_KEY_SIZE, SW_SECRET_SIZE};

/// `struct blk_crypto_ll_ops`: what the driver does for the profile. They
/// run with the profile's lock held (Linux holds `profile->lock` across
/// them), so they must not sleep or call back into the profile.
pub trait CryptoLlOps: Send + Sync {
    /// Program `key` into keyslot `slot`.
    fn keyslot_program(&self, key: &BlkCryptoKey, slot: u32) -> Result<(), BlkCryptoError>;
    /// Evict `key` from keyslot `slot` (`None` for a profile without
    /// keyslots).
    fn keyslot_evict(&self, key: &BlkCryptoKey, slot: Option<u32>) -> Result<(), BlkCryptoError> {
        let _ = (key, slot);
        Ok(())
    }
    /// Derive the software secret from an ephemerally-wrapped key.
    fn derive_sw_secret(
        &self,
        eph_key: &[u8],
        sw_secret: &mut [u8; SW_SECRET_SIZE],
    ) -> Result<(), BlkCryptoError> {
        let _ = (eph_key, sw_secret);
        Err(BlkCryptoError::NotSupported)
    }
    /// Wrap `raw_key` into a long-term wrapped key; its size.
    fn import_key(
        &self,
        raw_key: &[u8],
        lt_key: &mut [u8; MAX_HW_WRAPPED_KEY_SIZE],
    ) -> Result<usize, BlkCryptoError> {
        let _ = (raw_key, lt_key);
        Err(BlkCryptoError::NotSupported)
    }
    /// Generate a new key in hardware, long-term wrapped; its size.
    fn generate_key(
        &self,
        lt_key: &mut [u8; MAX_HW_WRAPPED_KEY_SIZE],
    ) -> Result<usize, BlkCryptoError> {
        let _ = lt_key;
        Err(BlkCryptoError::NotSupported)
    }
    /// Re-wrap a long-term wrapped key ephemerally; its size.
    fn prepare_key(
        &self,
        lt_key: &[u8],
        eph_key: &mut [u8; MAX_HW_WRAPPED_KEY_SIZE],
    ) -> Result<usize, BlkCryptoError> {
        let _ = (lt_key, eph_key);
        Err(BlkCryptoError::NotSupported)
    }
}

/// The capability fields of `struct blk_crypto_profile`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoCaps {
    /// Largest DUN, in bytes, the device can take.
    pub max_dun_bytes_supported: u32,
    /// [`KeyType`] bits.
    pub key_types_supported: u32,
    /// Per mode number, the supported data unit sizes as a bitmask of the
    /// sizes themselves (bit 12 set: 4096-byte data units).
    pub modes_supported: [u32; ENCRYPTION_MODE_MAX],
}

#[derive(Debug, Default)]
struct Slot {
    /// The key programmed here (by identity) while it may still be.
    key: Option<(u64, Weak<BlkCryptoKey>)>,
    /// Requests using the slot.
    refs: u32,
}

#[derive(Debug)]
struct Slots {
    slots: TcbVec<Slot>,
    /// Idle slots, least recently used first.
    idle: TcbDeque<u32>,
    /// Requests waiting for a slot to go idle.
    waiters: TcbChunks<Waker>,
}

/// `struct blk_crypto_profile`.
pub struct CryptoProfile {
    caps: CryptoCaps,
    num_slots: u32,
    ll_ops: Arc<dyn CryptoLlOps>,
    slots: IrqSafeSpinLock<Slots>,
}

impl core::fmt::Debug for CryptoProfile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CryptoProfile")
            .field("caps", &self.caps)
            .field("num_slots", &self.num_slots)
            .finish_non_exhaustive()
    }
}

/// A request's reference to a programmed keyslot
/// (`struct blk_crypto_keyslot`); dropping it releases the slot
/// (`blk_crypto_put_keyslot`).
#[derive(Debug)]
pub struct Keyslot {
    profile: Arc<CryptoProfile>,
    slot: Option<u32>,
}

impl Keyslot {
    /// The slot index; `None` for a profile without keyslots.
    pub fn index(&self) -> Option<u32> {
        self.slot
    }
}

impl Drop for Keyslot {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            self.profile.put_keyslot(slot);
        }
    }
}

impl CryptoProfile {
    /// `blk_crypto_profile_init` with `num_slots` keyslots (0: the device
    /// takes the key with each request) and the driver's capabilities.
    pub fn new(ll_ops: Arc<dyn CryptoLlOps>, num_slots: u32, caps: CryptoCaps) -> Arc<Self> {
        // Reached through the disk by whoever submits to it.
        narf_memory::debug_assert_shared(&*ll_ops);
        let slots: TcbVec<Slot> = (0..num_slots).map(|_| Slot::default()).collect();
        shared_arc(Self {
            caps,
            num_slots,
            ll_ops,
            slots: IrqSafeSpinLock::new(Slots {
                slots,
                idle: {
                    let mut idle = TcbDeque::new();
                    for slot in 0..num_slots {
                        idle.push_back(slot);
                    }
                    idle
                },
                waiters: TcbChunks::new(),
            }),
        })
    }

    pub fn caps(&self) -> &CryptoCaps {
        &self.caps
    }

    pub fn num_slots(&self) -> u32 {
        self.num_slots
    }

    /// The slot programmed with `key`, if any.
    fn find(slots: &Slots, key: &BlkCryptoKey) -> Option<u32> {
        slots
            .slots
            .iter()
            .position(|s| s.key.as_ref().is_some_and(|(id, _)| *id == key.id()))
            .map(|i| i as u32)
    }

    /// One attempt of `blk_crypto_get_keyslot`: `Ok(None)` when every slot
    /// is in use, after registering `waker` to hear of the next idle one.
    fn try_get_keyslot(
        &self,
        key: &Arc<BlkCryptoKey>,
        waker: &Waker,
    ) -> Result<Option<u32>, BlkCryptoError> {
        let mut slots = self.slots.lock();
        // `blk_crypto_find_and_grab_keyslot`.
        if let Some(index) = Self::find(&slots, key) {
            let slot = &mut slots.slots[index as usize];
            slot.refs += 1;
            if slot.refs == 1 {
                slots.idle.retain(|&i| i != index);
            }
            return Ok(Some(index));
        }
        let Some(index) = slots.idle.front().copied() else {
            if !slots.waiters.iter().any(|w| w.will_wake(waker)) {
                slots.waiters.push(waker.clone());
            }
            return Ok(None);
        };
        if let Err(error) = self.ll_ops.keyslot_program(key, index) {
            let waiters = core::mem::take(&mut slots.waiters);
            drop(slots);
            waiters.into_iter().for_each(Waker::wake);
            return Err(error);
        }
        slots.idle.pop_front();
        let slot = &mut slots.slots[index as usize];
        slot.key = Some((key.id(), Arc::downgrade(key)));
        slot.refs = 1;
        Ok(Some(index))
    }

    /// `blk_crypto_get_keyslot`: a keyslot programmed with `key`, waiting
    /// for one to go idle when all are in use. A profile without keyslots
    /// needs none.
    pub async fn get_keyslot(
        self: &Arc<Self>,
        key: &Arc<BlkCryptoKey>,
    ) -> Result<Keyslot, BlkCryptoError> {
        if self.num_slots == 0 {
            return Ok(Keyslot {
                profile: self.clone(),
                slot: None,
            });
        }
        let index = core::future::poll_fn(|cx| match self.try_get_keyslot(key, cx.waker()) {
            Ok(Some(index)) => Poll::Ready(Ok(index)),
            Ok(None) => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        })
        .await?;
        Ok(Keyslot {
            profile: self.clone(),
            slot: Some(index),
        })
    }

    /// `blk_crypto_put_keyslot`: the last request on a slot makes it the
    /// most recently used idle slot; it keeps its key.
    fn put_keyslot(&self, index: u32) {
        let mut slots = self.slots.lock();
        let slot = &mut slots.slots[index as usize];
        slot.refs = slot.refs.saturating_sub(1);
        if slot.refs != 0 {
            return;
        }
        slots.idle.push_back(index);
        let waiters = core::mem::take(&mut slots.waiters);
        drop(slots);
        waiters.into_iter().for_each(Waker::wake);
    }

    /// `__blk_crypto_evict_key`. Not programmed anywhere is not an error;
    /// a slot still in use is `Busy` (a caller bug), and the key is
    /// unlinked from its slot even then.
    pub fn evict_key(&self, key: &BlkCryptoKey) -> Result<(), BlkCryptoError> {
        let mut slots = self.slots.lock();
        if self.num_slots == 0 {
            return self.ll_ops.keyslot_evict(key, None);
        }
        let Some(index) = Self::find(&slots, key) else {
            return Ok(());
        };
        let slot = &mut slots.slots[index as usize];
        let result = if slot.refs != 0 {
            Err(BlkCryptoError::Busy)
        } else {
            self.ll_ops.keyslot_evict(key, Some(index))
        };
        slots.slots[index as usize].key = None;
        result
    }

    /// `blk_crypto_reprogram_all_keys`: for hardware that lost its keys
    /// (a reset), program every slot's key again. A key dropped without
    /// eviction is forgotten instead.
    pub fn reprogram_all_keys(&self) -> Result<(), BlkCryptoError> {
        let mut slots = self.slots.lock();
        let mut result = Ok(());
        for index in 0..self.num_slots {
            let slot = &mut slots.slots[index as usize];
            let Some((_, weak)) = &slot.key else {
                continue;
            };
            match weak.upgrade() {
                Some(key) => {
                    if let Err(error) = self.ll_ops.keyslot_program(&key, index) {
                        result = Err(error);
                    }
                }
                None => slot.key = None,
            }
        }
        result
    }

    /// Whether wrapped-key operations are offered
    /// (`key_types_supported & BLK_CRYPTO_KEY_TYPE_HW_WRAPPED`).
    fn wrapped(&self) -> Result<(), BlkCryptoError> {
        if self.caps.key_types_supported & KeyType::HwWrapped as u32 == 0 {
            return Err(BlkCryptoError::NotSupported);
        }
        Ok(())
    }

    /// `blk_crypto_derive_sw_secret` on this profile.
    pub fn derive_sw_secret(
        &self,
        eph_key: &[u8],
        sw_secret: &mut [u8; SW_SECRET_SIZE],
    ) -> Result<(), BlkCryptoError> {
        self.wrapped()?;
        let _hw = self.slots.lock();
        self.ll_ops.derive_sw_secret(eph_key, sw_secret)
    }

    /// `blk_crypto_import_key`.
    pub fn import_key(
        &self,
        raw_key: &[u8],
        lt_key: &mut [u8; MAX_HW_WRAPPED_KEY_SIZE],
    ) -> Result<usize, BlkCryptoError> {
        self.wrapped()?;
        let _hw = self.slots.lock();
        self.ll_ops.import_key(raw_key, lt_key)
    }

    /// `blk_crypto_generate_key`.
    pub fn generate_key(
        &self,
        lt_key: &mut [u8; MAX_HW_WRAPPED_KEY_SIZE],
    ) -> Result<usize, BlkCryptoError> {
        self.wrapped()?;
        let _hw = self.slots.lock();
        self.ll_ops.generate_key(lt_key)
    }

    /// `blk_crypto_prepare_key`.
    pub fn prepare_key(
        &self,
        lt_key: &[u8],
        eph_key: &mut [u8; MAX_HW_WRAPPED_KEY_SIZE],
    ) -> Result<usize, BlkCryptoError> {
        self.wrapped()?;
        let _hw = self.slots.lock();
        self.ll_ops.prepare_key(lt_key, eph_key)
    }

    /// `/sys/block/<disk>/queue/crypto/` (`blk_crypto_attr_group`): the
    /// visible attributes and their contents. `hw_wrapped_keys` and
    /// `raw_keys` exist only for a supported key type.
    pub fn sysfs_attrs(&self) -> Vec<(&'static str, String)> {
        let mut attrs = Vec::new();
        if self.caps.key_types_supported & KeyType::HwWrapped as u32 != 0 {
            attrs.push(("hw_wrapped_keys", String::from("supported\n")));
        }
        attrs.push((
            "max_dun_bits",
            alloc::format!("{}\n", 8 * self.caps.max_dun_bytes_supported),
        ));
        attrs.push(("num_keyslots", alloc::format!("{}\n", self.num_slots)));
        if self.caps.key_types_supported & KeyType::Raw as u32 != 0 {
            attrs.push(("raw_keys", String::from("supported\n")));
        }
        attrs
    }

    /// `queue/crypto/modes/` (`blk_crypto_modes_attr_group`): one file per
    /// mode with any supported data unit size, holding the size bitmask.
    pub fn sysfs_modes(&self) -> Vec<(&'static str, String)> {
        CryptoMode::ALL
            .iter()
            .filter(|m| self.caps.modes_supported[**m as usize] != 0)
            .map(|m| {
                (
                    m.info().name,
                    alloc::format!("{:#x}\n", self.caps.modes_supported[*m as usize]),
                )
            })
            .collect()
    }
}
