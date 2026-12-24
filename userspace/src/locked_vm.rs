// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux sources (v7.1-rc5, ecd997b0189a):
// - include/linux/sched/user.h (`struct user_struct`, its `locked_vm`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/include/linux/sched/user.h
// - kernel/user.c (`alloc_uid`, `free_uid`, `uidhash_table`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/user.c
// - include/linux/mm_types.h (`mm_struct::pinned_vm`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/include/linux/mm_types.h
// - net/xdp/xdp_umem.c (`xdp_umem_account_pages`, `xdp_umem_unaccount_pages`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/net/xdp/xdp_umem.c
// Linux kernel credits: see LICENSES.md.

//! Memory held in place for a user, and for an address space: Linux
//! `user_struct::locked_vm` and `mm_struct::pinned_vm`, both in pages.
//!
//! Perf ring buffers charge both (`perf_event::mmap`), and the UMEM of an
//! AF_XDP socket the first ([`LockedPages`]). For perf rings a user may
//! have `kernel.perf_event_mlock_kb` of ring for each online CPU in
//! [`UserStruct::locked_vm`]; what a ring takes past that goes to the
//! [`pinned_vm`] of the address space that mapped it, and `/proc/<pid>/status`
//! prints that as `VmPin:`.
//!
//! The user is Linux's `user_struct`: one per kernel uid, the same in every
//! user namespace. That is not [`crate::ucounts::Ucounts`], which counts a
//! user per namespace and is Linux's `struct ucounts`; `locked_vm` is not
//! there in Linux either.
//!
//! The pinned count lives here, keyed by `AddressSpace::identity`, rather than
//! in the address space itself: that identity is the memory crate's key for
//! state kept above it, and the address space stays the size it is bounded
//! to. An address space starts with nothing pinned (`mm_init` zeroes
//! `pinned_vm`), so a fork child or an exec image has no entry until something
//! pins for it, and the entry goes with the address space
//! ([`drop_mm`]).

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

/// Linux `struct user_struct`, for its `locked_vm`: what one kernel uid has
/// locked through interfaces that charge the user rather than a process.
///
/// It lives while something holds a reference: what charged it keeps one
/// until it gives the pages back (`rb->mmap_user`), so an entry nobody holds
/// has nothing locked.
#[derive(Debug)]
pub(crate) struct UserStruct {
    uid: u32,
    /// `locked_vm`, in pages.
    locked_vm: AtomicU64,
}

type Shard = IrqSafeSpinLock<BTreeMap<u32, Weak<UserStruct>>>;
const SHARDS: usize = 16;

/// Every user something refers to (`uidhash_table`).
static USERS: [Shard; SHARDS] = [const { IrqSafeSpinLock::new(BTreeMap::new()) }; SHARDS];

fn shard(uid: u32) -> &'static Shard {
    let hash = u64::from(uid).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 60;
    &USERS[hash as usize & (SHARDS - 1)]
}

impl UserStruct {
    /// `alloc_uid`: the user of the kernel uid `uid`.
    pub(crate) fn of(uid: u32) -> Arc<Self> {
        let new = Arc::new(Self {
            uid,
            locked_vm: AtomicU64::new(0),
        });
        let found = {
            let mut users = shard(uid).lock();
            let slot = users.entry(uid).or_default();
            let found = slot.upgrade();
            if found.is_none() {
                *slot = Arc::downgrade(&new);
            }
            found
        };
        found.unwrap_or(new)
    }

    /// `get_current_user`: the user of the calling task's real uid, which is
    /// what Linux's `cred->user` follows.
    pub(crate) fn current() -> Arc<Self> {
        let task = crate::handlers::current_task_id();
        Self::of(crate::cred::read(task, |cred| cred.ids.uid))
    }

    /// `atomic_long_read(&user->locked_vm)`.
    pub(crate) fn locked_vm(&self) -> u64 {
        self.locked_vm.load(Ordering::Relaxed)
    }

    pub(crate) fn add_locked_vm(&self, pages: u64) {
        self.locked_vm.fetch_add(pages, Ordering::Relaxed);
    }

    pub(crate) fn sub_locked_vm(&self, pages: u64) {
        let before = self.locked_vm.fetch_sub(pages, Ordering::Relaxed);
        debug_assert!(before >= pages, "a user's locked_vm went below zero");
    }
}

/// Pages held in place for the user who asked for them, as many as
/// `RLIMIT_MEMLOCK` lets them have. They are given back when this goes.
#[derive(Debug)]
pub(crate) struct LockedPages {
    /// `None` for a caller with `CAP_IPC_LOCK`, whom nothing is charged.
    user: Option<Arc<UserStruct>>,
    pages: u64,
}

impl LockedPages {
    /// `xdp_umem_account_pages`: charge the calling task's user `pages`, or
    /// `None` if that is more than its `RLIMIT_MEMLOCK`.
    pub(crate) fn charge(pages: u64) -> Option<Self> {
        if crate::handlers::capable(crate::handlers::CAP_IPC_LOCK) {
            return Some(Self { user: None, pages });
        }
        let limit = crate::handlers::current_memlock_limit_bytes() / narf_memory::PAGE_SIZE;
        let user = UserStruct::current();
        user.locked_vm
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |locked| {
                locked.checked_add(pages).filter(|locked| *locked <= limit)
            })
            .ok()?;
        Some(Self {
            user: Some(user),
            pages,
        })
    }
}

impl Drop for LockedPages {
    /// `xdp_umem_unaccount_pages`.
    fn drop(&mut self) {
        if let Some(user) = &self.user {
            user.sub_locked_vm(self.pages);
        }
    }
}

impl Drop for UserStruct {
    fn drop(&mut self) {
        let mut users = shard(self.uid).lock();
        // Someone may have looked this user up since, and made a new one.
        if (users.get(&self.uid)).is_some_and(|user| core::ptr::eq(user.as_ptr(), self)) {
            users.remove(&self.uid);
        }
    }
}

/// `mm->pinned_vm` of every address space that has some, by identity.
static PINNED_VM: IrqSafeSpinLock<BTreeMap<u64, u64>> = IrqSafeSpinLock::new(BTreeMap::new());

/// `atomic64_read(&mm->pinned_vm)`: the pages pinned for the address space
/// `mm` (its `AddressSpace::identity`).
pub(crate) fn pinned_vm(mm: u64) -> u64 {
    PINNED_VM.lock().get(&mm).copied().unwrap_or(0)
}

/// `atomic64_add(pages, &mm->pinned_vm)`.
pub(crate) fn add_pinned_vm(mm: u64, pages: u64) {
    if pages == 0 {
        return;
    }
    let mut pinned = PINNED_VM.lock();
    let count = pinned.entry(mm).or_default();
    *count = count.wrapping_add(pages);
}

/// `atomic64_sub(pages, &mm->pinned_vm)`. An address space that is gone has
/// nothing to give back to.
pub(crate) fn sub_pinned_vm(mm: u64, pages: u64) {
    if pages == 0 {
        return;
    }
    let mut pinned = PINNED_VM.lock();
    if let Some(count) = pinned.get_mut(&mm) {
        debug_assert!(*count >= pages, "an mm's pinned_vm went below zero");
        *count = count.saturating_sub(pages);
        if *count == 0 {
            pinned.remove(&mm);
        }
    }
}

/// The address space `mm` is gone: so is its count.
pub(crate) fn drop_mm(mm: u64) {
    let _ = PINNED_VM.lock().remove(&mm);
}

use narf_kernel_test::{kernel_test_in, TestResult};

/// A user is its kernel uid, whoever looks it up, and goes when nothing holds
/// it; an address space's pinned count starts at zero, adds up, and goes with
/// the address space.
fn smoke_locked_vm_user_and_mm_counts() -> TestResult {
    const UID: u32 = 990_201;
    const MM: u64 = u64::MAX - 11;
    let user = UserStruct::of(UID);
    if !Arc::ptr_eq(&user, &UserStruct::of(UID)) || Arc::ptr_eq(&user, &UserStruct::of(UID + 1)) {
        return TestResult::Fail("a user is one object for its uid");
    }
    user.add_locked_vm(5);
    if UserStruct::of(UID).locked_vm() != 5 {
        return TestResult::Fail("locked_vm is not the user's");
    }
    user.sub_locked_vm(5);
    let weak = Arc::downgrade(&user);
    drop(user);
    if weak.strong_count() != 0 || shard(UID).lock().contains_key(&UID) {
        return TestResult::Fail("a user nobody holds stayed");
    }
    if pinned_vm(MM) != 0 {
        return TestResult::Fail("an address space starts with something pinned");
    }
    add_pinned_vm(MM, 3);
    add_pinned_vm(MM, 4);
    sub_pinned_vm(MM, 2);
    if pinned_vm(MM) != 5 {
        return TestResult::Fail("pinned_vm does not add up");
    }
    sub_pinned_vm(MM, 5);
    if PINNED_VM.lock().contains_key(&MM) {
        return TestResult::Fail("an address space with nothing pinned kept an entry");
    }
    add_pinned_vm(MM, 1);
    drop_mm(MM);
    sub_pinned_vm(MM, 1);
    if pinned_vm(MM) != 0 || PINNED_VM.lock().contains_key(&MM) {
        return TestResult::Fail("a gone address space kept its count");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_locked_vm_user_and_mm_counts);
