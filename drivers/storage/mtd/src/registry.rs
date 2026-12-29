// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright © 1999-2010 David Woodhouse <dwmw2@infradead.org>
// Linux sources for portions of this file:
// - drivers/mtd/mtdcore.c (GPL-2.0-or-later): mtd_idr numbering,
//   add_mtd_device / del_mtd_device, register_mtd_user /
//   unregister_mtd_user, get_mtd_device / get_mtd_device_nm.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/mtdcore.c
//   Original authors: David Woodhouse
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The MTD device table: `mtd_idr` plus the `mtd_notifier` list.
//!
//! [`add_device`] gives a device the lowest free index, like
//! `idr_alloc(&mtd_idr, mtd, 0, 0, …)`, so `mtd0`, `mtd1`, … are
//! reused after removal exactly as on Linux. Users (the character
//! device, `mtdblock`, `/proc/mtd`) register an [`MtdUser`]; its
//! `add` hook runs for every device already present and every
//! device added later, its `remove` hook for every device removed —
//! `register_mtd_user()` semantics. Hooks run without the table lock
//! held, so they may call back into the registry.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::SharedRegistryLock;

use crate::{MtdError, MtdInfo, MTD_POWERUP_LOCK, MTD_WRITEABLE};

/// Highest index handed out (`/dev/mtdN` uses minors `2N` and
/// `2N + 1` of major 90, so 128 devices fill the minor space the way
/// Linux's mtdchar does).
pub const MAX_MTD_DEVICES: usize = 128;

/// An MTD user: `struct mtd_notifier`.
#[derive(Copy, Clone)]
pub struct MtdUser {
    /// Registration key; registering the same name again replaces
    /// the hooks.
    pub name: &'static str,
    /// Called for each device present at registration and for each
    /// device added afterwards.
    pub add: fn(&Arc<MtdInfo>),
    /// Called for each device removed while registered, and for
    /// every present device when the user unregisters.
    pub remove: fn(&Arc<MtdInfo>),
}

impl core::fmt::Debug for MtdUser {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MtdUser")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Index-keyed table. `None` slots are free indices.
static TABLE: SharedRegistryLock<Vec<Option<Arc<MtdInfo>>>> = SharedRegistryLock::new(Vec::new());
static USERS: SharedRegistryLock<Vec<MtdUser>> = SharedRegistryLock::new(Vec::new());
static COUNT: AtomicU32 = AtomicU32::new(0);

/// `add_mtd_device()`: give `mtd` the lowest free index and announce
/// it to every user. Names need not be unique (two flashes may both
/// carry a `u-boot` partition); [`get_by_name`] then resolves to the
/// lowest index, as `get_mtd_device_nm()` does. Registering the same
/// record twice is refused with [`MtdError::Busy`] (`-EEXIST` in
/// Linux). A writeable `MTD_POWERUP_LOCK` device is unlocked first,
/// as Linux does.
///
/// Used by filesystems, UBI, `/dev/mtd*` and sysfs, each in its own domain:
/// `mtd` is shared memory (`narf_lib::sync::shared_arc`).
pub fn add_device(mtd: &Arc<MtdInfo>) -> Result<i32, MtdError> {
    narf_memory::debug_assert_shared(&**mtd);
    let _shared = SharedAllocScope::enter();
    if mtd.index() >= 0 {
        return Err(MtdError::Busy);
    }
    let index = {
        let mut t = TABLE.lock();
        if t.iter().flatten().any(|d| Arc::ptr_eq(d, mtd)) {
            return Err(MtdError::Busy);
        }
        let index = match t.iter().position(Option::is_none) {
            Some(i) => i,
            None if t.len() < MAX_MTD_DEVICES => {
                t.push(None);
                t.len() - 1
            }
            None => return Err(MtdError::NoSpace),
        };
        t[index] = Some(mtd.clone());
        mtd.set_index(index as i32);
        COUNT.fetch_add(1, Ordering::AcqRel);
        index as i32
    };
    if mtd.flags() & MTD_WRITEABLE != 0 && mtd.flags() & MTD_POWERUP_LOCK != 0 {
        match mtd.unlock(0, mtd.size()) {
            Ok(()) | Err(MtdError::NotSupported) => {}
            Err(_) => {
                narf_console::klog!("mtd: {}: unlock failed, writes may not work", mtd.name())
            }
        }
    }
    // device_register() and the mtdNro device_create(): the sysfs
    // nodes, and on first use /dev/mtd* and /proc/mtd.
    crate::class::device_added(mtd);
    // mtd_nvmem_add(): the device as an NVMEM provider.
    crate::nvmem::mtd_nvmem_add(mtd);
    let users = USERS.lock().clone();
    for u in &users {
        (u.add)(mtd);
    }
    Ok(index)
}

/// `del_mtd_device()`: run every user's `remove` hook, then free the
/// index.
pub fn del_device(mtd: &Arc<MtdInfo>) -> Result<(), MtdError> {
    let index = mtd.index();
    if index < 0 {
        return Err(MtdError::NoDevice);
    }
    {
        let t = TABLE.lock();
        match t.get(index as usize) {
            Some(Some(d)) if Arc::ptr_eq(d, mtd) => {}
            _ => return Err(MtdError::NoDevice),
        }
    }
    let users = USERS.lock().clone();
    for u in &users {
        (u.remove)(mtd);
    }
    // mtd_device_release()'s nvmem_unregister(mtd->nvmem), before the
    // class device goes.
    crate::nvmem::mtd_nvmem_remove(mtd);
    crate::class::device_removed(mtd);
    let mut t = TABLE.lock();
    if let Some(slot) = t.get_mut(index as usize) {
        *slot = None;
    }
    while matches!(t.last(), Some(None)) {
        t.pop();
    }
    mtd.set_index(-1);
    COUNT.fetch_sub(1, Ordering::AcqRel);
    Ok(())
}

/// `get_mtd_device(NULL, num)`.
pub fn get(index: u32) -> Option<Arc<MtdInfo>> {
    TABLE.lock().get(index as usize).cloned().flatten()
}

/// `get_mtd_device_nm()`: the device named `name`.
pub fn get_by_name(name: &str) -> Option<Arc<MtdInfo>> {
    TABLE
        .lock()
        .iter()
        .flatten()
        .find(|d| d.name() == name)
        .cloned()
}

/// Every registered device in index order (`mtd_for_each_device`).
pub fn list() -> Vec<Arc<MtdInfo>> {
    TABLE.lock().iter().flatten().cloned().collect()
}

/// Number of registered devices.
pub fn count() -> u32 {
    COUNT.load(Ordering::Acquire)
}

/// `register_mtd_user()`: install `user` and call its `add` hook for
/// every device already registered.
pub fn register_user(user: MtdUser) {
    {
        let mut u = USERS.lock();
        if let Some(slot) = u.iter_mut().find(|x| x.name == user.name) {
            *slot = user;
        } else {
            u.push(user);
        }
    }
    for d in list() {
        (user.add)(&d);
    }
}

/// `unregister_mtd_user()`: remove `name` and call its `remove` hook
/// for every registered device.
pub fn unregister_user(name: &str) {
    let removed = {
        let mut u = USERS.lock();
        u.iter().position(|x| x.name == name).map(|i| u.remove(i))
    };
    if let Some(user) = removed {
        for d in list() {
            (user.remove)(&d);
        }
    }
}

/// Registry contents saved by [`__snapshot_for_test`], with the
/// NVMEM providers.
pub type Snapshot = (
    Vec<Option<Arc<MtdInfo>>>,
    Vec<MtdUser>,
    crate::nvmem::Snapshot,
);

/// Test-only: snapshot of the table, for tests that must leave the
/// boot-time devices in place.
#[doc(hidden)]
pub fn __snapshot_for_test() -> Snapshot {
    (
        TABLE.lock().clone(),
        USERS.lock().clone(),
        crate::nvmem::__snapshot_for_test(),
    )
}

/// Test-only: put back a [`__snapshot_for_test`] snapshot. Indices of
/// devices registered in between are cleared.
#[doc(hidden)]
pub fn __restore_for_test(snapshot: Snapshot) {
    crate::class::set_publishing(true);
    let (table, users, providers) = snapshot;
    crate::nvmem::__restore_for_test(providers);
    {
        let t = TABLE.lock();
        for d in t.iter().flatten() {
            if !table.iter().flatten().any(|o| Arc::ptr_eq(o, d)) {
                d.set_index(-1);
            }
        }
    }
    for (i, slot) in table.iter().enumerate() {
        if let Some(d) = slot {
            d.set_index(i as i32);
        }
    }
    COUNT.store(table.iter().flatten().count() as u32, Ordering::Release);
    *TABLE.lock() = table;
    *USERS.lock() = users;
}

/// Test-only: empty the table and the users (indices of removed
/// devices go back to `-1`).
#[doc(hidden)]
pub fn __reset_for_test() {
    __restore_for_test((Vec::new(), Vec::new(), Vec::new()));
    // Devices the smokes register get no sysfs nodes: the boot
    // devices' nodes stay as they are until the snapshot is back.
    crate::class::set_publishing(false);
}
