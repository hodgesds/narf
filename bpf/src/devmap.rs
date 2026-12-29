// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `BPF_MAP_TYPE_DEVMAP` (`kernel/bpf/devmap.c`): slots that hold a network device.
//!
//! A program that updates the map through `bpf(2)` names the device by its ifindex
//! in its own network namespace (`dev_map_update_elem`). The slot keeps the device,
//! so a redirect through it goes to that device whatever namespace the XDP program's
//! own device is in, and is empty from the moment the device ends or moves to
//! another namespace (`dev_map_notification`).

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};
use narf_net::iface::{self, DevUid};
use narf_net::netdev_notifier as nn;

use crate::map::{check_update_flags, BpfMapOps, MapAttr, MapError, BPF_NOEXIST};

/// Every devmap, for [`dev_map_notification`] (`dev_map_list`).
static DEV_MAPS: IrqSafeSpinLock<Vec<Weak<DevMap>>> = IrqSafeSpinLock::new(Vec::new());

/// `struct bpf_dtab`.
#[derive(Debug)]
pub struct DevMap {
    attr: MapAttr,
    /// `dtab->netdev_map`: the number that was written (`val.ifindex`) in the low half
    /// and [`DevUid::raw`] of the device in the high one, so that both change at once.
    /// 0 is an empty slot. One without a device was not written through `bpf(2)`: a
    /// redirect looks its number up in the namespace of the receiving device.
    slots: crate::storage::KeyedVec<AtomicU64>,
}

impl DevMap {
    /// `dev_map_alloc`, for a shape that [`crate::map`] checked.
    ///
    /// # Errors
    ///
    /// [`MapError::NoMemory`] if the heap cannot satisfy it.
    pub fn new(attr: MapAttr) -> Result<Arc<Self>, MapError> {
        let n = attr.max_entries as usize;
        let slots = crate::storage::KeyedVec::<AtomicU64>::zeroed(n)?;
        ensure_notifier();
        let map = Arc::new(Self { attr, slots });
        let mut maps = lock_with_spare(|| DEV_MAPS.lock(), 1);
        maps.retain(|map| map.strong_count() != 0);
        maps.try_reserve(1).map_err(|_| MapError::NoMemory)?;
        maps.push(Arc::downgrade(&map));
        drop(maps);
        Ok(map)
    }

    /// The slot of a 4-byte key, or `None` if it is past `max_entries`.
    fn slot(&self, key: &[u8]) -> Result<Option<&AtomicU64>, MapError> {
        let key: [u8; 4] = key.try_into().map_err(|_| MapError::Invalid)?;
        Ok(self.slots.get(u32::from_le_bytes(key) as usize))
    }

    /// The checks of `__dev_map_update_elem`: the slot and the number.
    fn check_update(
        &self,
        key: &[u8],
        value: &[u8],
        flags: u64,
    ) -> Result<(&AtomicU64, u32), MapError> {
        check_update_flags(flags)?;
        let value: [u8; 4] = value.try_into().map_err(|_| MapError::Invalid)?;
        let slot = self.slot(key)?.ok_or(MapError::TooBig)?;
        if flags == BPF_NOEXIST {
            return Err(MapError::Exists);
        }
        Ok((slot, u32::from_le_bytes(value)))
    }

    /// `dev_map_update_elem` for a caller in network namespace `net_ns_id`: the slot
    /// gets the device that has the number `value` there, or none for 0.
    ///
    /// # Errors
    ///
    /// [`MapError::Invalid`] for a number that no device has there, else as
    /// [`BpfMapOps::update`].
    pub fn update_dev(
        &self,
        net_ns_id: u64,
        key: &[u8],
        value: &[u8],
        flags: u64,
    ) -> Result<(), MapError> {
        let (slot, ifindex) = self.check_update(key, value, flags)?;
        if ifindex == 0 {
            let _storage = crate::storage::enter_storage();
            slot.store(0, Ordering::Release);
            return Ok(());
        }
        // No device changes its namespace between the lookup and the store.
        // Device resolution runs outside the storage scope (it touches
        // net state); only the slot store is mediated.
        let _rtnl = narf_net::rtnl::rtnl_lock();
        let dev = iface::by_index_in(net_ns_id, ifindex).ok_or(MapError::Invalid)?;
        let entry = (u64::from(dev.uid.raw()) << 32) | u64::from(ifindex);
        {
            let _storage = crate::storage::enter_storage();
            slot.store(entry, Ordering::Release);
        }
        // One that ended meanwhile may have been notified before the store.
        if iface::lookup_uid(dev.uid).is_none() {
            let _storage = crate::storage::enter_storage();
            forget(slot, entry);
        }
        Ok(())
    }

    /// `__dev_map_lookup_elem`: the device in slot `key` as
    /// [`iface::lookup_port`] takes it, `None` for an empty slot.
    #[must_use]
    pub fn port(&self, key: u32) -> Option<u32> {
        let entry = {
            let _storage = crate::storage::enter_storage();
            self.slots.get(key as usize)?.load(Ordering::Acquire)
        };
        match (DevUid::from_raw((entry >> 32) as u32), entry as u32) {
            (DevUid::NONE, 0) => None,
            // A number is at most `INT_MAX`; above it no device has one.
            (DevUid::NONE, number) => (number <= i32::MAX as u32).then_some(number),
            (dev, _) => Some(dev.port()),
        }
    }
}

/// Empty `slot` if it still holds `entry`.
fn forget(slot: &AtomicU64, entry: u64) {
    let _ = slot.compare_exchange(entry, 0, Ordering::AcqRel, Ordering::Relaxed);
}

/// `dev_map_notification`: a device that ends, or moves to another network
/// namespace, leaves every map.
fn dev_map_notification(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    if event == nn::NETDEV_UNREGISTER {
        let maps: Vec<Arc<DevMap>> = {
            narf_lib::sync::snapshot_pre_reserved(
                || DEV_MAPS.lock(),
                |maps| maps.len(),
                |maps, live| live.extend(maps.iter().filter_map(Weak::upgrade)),
            )
        };
        for map in maps {
            let _storage = crate::storage::enter_storage();
            for slot in map.slots.iter() {
                let entry = slot.load(Ordering::Acquire);
                if (entry >> 32) as u32 == info.dev.uid.raw() {
                    forget(slot, entry);
                }
            }
        }
    }
    nn::NOTIFY_OK
}

/// `register_netdevice_notifier(&dev_map_notifier)` (`dev_map_init`), done when the
/// first map is made.
fn ensure_notifier() {
    static NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
        notifier_call: dev_map_notification,
        priority: 0,
    };
    static REGISTERED: AtomicBool = AtomicBool::new(false);
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        let _ = nn::register_netdevice_notifier(&NOTIFIER);
    }
}

impl BpfMapOps for DevMap {
    fn attr(&self) -> MapAttr {
        self.attr
    }

    fn syscall_value_bytes(&self) -> usize {
        self.attr.value_size as usize
    }

    /// `dev_map_lookup_elem`: the number that was written; an empty slot is a miss.
    fn lookup(&self, key: &[u8], out: &mut [u8]) -> Result<(), MapError> {
        if out.len() != self.syscall_value_bytes() {
            return Err(MapError::Invalid);
        }
        let slot = self.slot(key)?.ok_or(MapError::NotFound)?;
        let _storage = crate::storage::enter_storage();
        match slot.load(Ordering::Acquire) as u32 {
            0 => Err(MapError::NotFound),
            number => {
                out.copy_from_slice(&number.to_le_bytes());
                Ok(())
            }
        }
    }

    /// A number without its device ([`DevMap::update_dev`] has the namespace).
    fn update(&self, key: &[u8], value: &[u8], flags: u64) -> Result<(), MapError> {
        let (slot, number) = self.check_update(key, value, flags)?;
        let _storage = crate::storage::enter_storage();
        slot.store(u64::from(number), Ordering::Release);
        Ok(())
    }

    /// `dev_map_delete_elem`: nothing for an empty slot.
    fn delete(&self, key: &[u8]) -> Result<(), MapError> {
        let slot = self.slot(key)?.ok_or(MapError::Invalid)?;
        let _storage = crate::storage::enter_storage();
        slot.store(0, Ordering::Release);
        Ok(())
    }

    fn lookup_and_delete(&self, _key: &[u8], _out: &mut [u8]) -> Result<(), MapError> {
        Err(MapError::Unsupported)
    }

    /// `dev_map_get_next_key`: no key and one that is out of range start at 0.
    fn next_key(&self, key: Option<&[u8]>, out: &mut [u8]) -> Result<(), MapError> {
        let out: &mut [u8; 4] = out.try_into().map_err(|_| MapError::Invalid)?;
        let index = match key {
            None => None,
            Some(key) => {
                let key: [u8; 4] = key.try_into().map_err(|_| MapError::Invalid)?;
                Some(u32::from_le_bytes(key))
            }
        };
        let next = match index {
            Some(index) if index == self.attr.max_entries - 1 => return Err(MapError::NotFound),
            Some(index) if index < self.attr.max_entries => index + 1,
            _ => 0,
        };
        *out = next.to_le_bytes();
        Ok(())
    }

    fn lookup_local(&self, key: &[u8], out: &mut [u8]) -> Result<(), MapError> {
        self.lookup(key, out)
    }

    fn update_local(&self, key: &[u8], value: &[u8], flags: u64) -> Result<(), MapError> {
        self.update(key, value, flags)
    }
}
