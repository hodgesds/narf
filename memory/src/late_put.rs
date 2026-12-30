// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): kernel/fork.c (`mmput_async`, `mmput_async_fn`).

//! Users of an address space that reclaim takes.
//!
//! Reclaim goes through the memory of other programs, and one of them may end meanwhile.
//! Whoever is the last user then runs `exit_mmap`, which closes the files that were mapped.
//! A task that reclaims in the middle of a system call can hold the very locks that this
//! needs. So a [`LateUser`] that turns out to be the last one is handed to a worker, as
//! `mmput_async` does. It has the memory for that from the beginning, and compaction, which
//! runs because there was none, has [`RESERVED`] of them ready, and as many as there are
//! address spaces that can share a page. The last reference to an address space without a user
//! goes the same way.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::mem::ManuallyDrop;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use super::{AddressSpace, MmUser};

/// What is handed to the worker.
#[derive(Debug)]
struct Held {
    user: Option<MmUser>,
    /// One that has no user, of which this may be the last reference.
    unused: Option<Arc<AddressSpace>>,
    /// It belongs to [`READY`].
    reserved: bool,
    /// The next one in [`LAST_USERS`], which does not go with this one: the list can be
    /// long, and [`put_last_users`] takes it apart one by one. `None` outside the list.
    next: ManuallyDrop<Option<Box<Held>>>,
}

/// How many are ready for compaction at least, which wants one for each address space that has
/// the page it moves. It asks the heap for more.
const RESERVED: usize = 1024;

/// Those that nobody uses.
static READY: IrqSafeSpinLock<Option<Box<Held>>> = IrqSafeSpinLock::new(None);

impl Held {
    /// With nothing in it, or `None` without memory.
    fn empty() -> Option<Box<Self>> {
        let make = || {
            Box::try_new(Self {
                user: None,
                unused: None,
                reserved: false,
                next: ManuallyDrop::new(None),
            })
        };
        narf_lib::sync::with_shared_alloc(make).ok()
    }

    /// One of [`READY`], or as [`Self::empty`] if all are in use.
    fn ready() -> Option<Box<Self>> {
        let first = {
            let mut ready = READY.lock();
            let mut first = ready.take();
            if let Some(held) = &mut first {
                *ready = held.next.take();
            }
            first
        };
        first.or_else(Self::empty)
    }

    /// Let go of what is in it, and of itself.
    fn finish(mut self: Box<Self>) {
        drop(self.user.take());
        drop(self.unused.take());
        if self.reserved {
            let mut ready = READY.lock();
            *self.next = ready.take();
            *ready = Some(self);
        }
    }

    /// Have a worker let go of it.
    fn hand_over(mut self: Box<Self>) {
        let hook = HOOK.load(Ordering::Acquire);
        if hook == 0 {
            // Nobody maps a file before there are workers.
            self.finish();
            return;
        }
        {
            let mut last = LAST_USERS.lock();
            *self.next = last.take();
            *last = Some(self);
        }
        // SAFETY: only `set_last_user_hook` stores there, a `fn()`.
        let hook: fn() = unsafe { core::mem::transmute(hook) };
        hook();
    }
}

/// A user of an address space ([`AddressSpace::mmget_not_zero`]) which may be let go of
/// with locks held that sleep.
#[derive(Debug)]
pub struct LateUser(Option<Box<Held>>);

/// The last users of their address spaces, for the worker.
static LAST_USERS: IrqSafeSpinLock<Option<Box<Held>>> = IrqSafeSpinLock::new(None);

static HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install what has a worker call [`put_last_users`] soon. It is called with any lock held
/// that sleeps, and neither waits nor allocates.
pub fn set_last_user_hook(hook: fn()) {
    HOOK.store(hook as usize, Ordering::Release);
}

impl LateUser {
    /// Have [`RESERVED`] of them ready for [`Self::take_ready`], and `holders` if that is more.
    /// They stay. If there is no memory now, the next call makes them.
    pub(crate) fn reserve(holders: usize) {
        /// How many there are, in [`READY`] or in use.
        static MADE: AtomicUsize = AtomicUsize::new(0);
        let wanted = holders.max(RESERVED);
        let one_more = |made: usize| (made < wanted).then_some(made + 1);
        while (MADE.fetch_update(Ordering::Relaxed, Ordering::Relaxed, one_more)).is_ok() {
            let Some(mut held) = Held::empty() else {
                MADE.fetch_sub(1, Ordering::Relaxed);
                break;
            };
            held.reserved = true;
            held.finish();
        }
    }

    /// Take a user reference to `space`, unless its last user is gone. `None` too if there
    /// is no memory to keep track of it.
    pub fn of(space: &Arc<AddressSpace>) -> Option<Self> {
        let mut held = Held::empty()?;
        let Some(user) = space.mmget_not_zero() else {
            // Taken apart, so that this is not a way into `exit_mmap`: whoever
            // reclaims memory comes by here, deep in its stack.
            let Held {
                user,
                unused,
                reserved: _,
                next: _,
            } = *held;
            core::mem::forget(user);
            core::mem::forget(unused);
            return None;
        };
        // It replaces nothing, and the same goes for that.
        core::mem::forget(held.user.replace(user));
        Some(Self(Some(held)))
    }

    /// [`Self::of`] what `find` gives, a reference that may be the last one: that of an
    /// address space without a user, as a fork has it that fails late, goes to the worker.
    /// `find` is asked once there is memory for that.
    pub(crate) fn take(find: impl FnOnce() -> Option<Arc<AddressSpace>>) -> Option<Self> {
        Self::with(Held::empty()?, find)
    }

    /// [`Self::take`] for compaction, which has memory for some without the heap.
    pub(super) fn take_ready(find: impl FnOnce() -> Option<Arc<AddressSpace>>) -> Option<Self> {
        Self::with(Held::ready()?, find)
    }

    fn with(mut held: Box<Held>, find: impl FnOnce() -> Option<Arc<AddressSpace>>) -> Option<Self> {
        let Some(space) = find() else {
            held.finish();
            return None;
        };
        held.user = space.mmget_not_zero();
        if held.user.is_some() {
            return Some(Self(Some(held)));
        }
        held.unused = Some(space);
        held.hand_over();
        None
    }
}

impl core::ops::Deref for LateUser {
    type Target = AddressSpace;

    fn deref(&self) -> &AddressSpace {
        (self.0.as_ref())
            .and_then(|held| held.user.as_ref())
            .expect("a user is there until it is dropped")
    }
}

impl Drop for LateUser {
    fn drop(&mut self) {
        let Some(mut held) = self.0.take() else {
            return;
        };
        if held.user.as_mut().is_none_or(MmUser::put_unless_last) {
            held.finish();
            return;
        }
        held.hand_over();
    }
}

/// `mmput` for every last user that was handed over, and `mmdrop` for what has none. Call
/// it with no lock held.
pub fn put_last_users() {
    let mut next = LAST_USERS.lock().take();
    while let Some(mut held) = next {
        next = held.next.take();
        held.finish();
    }
}

/// Test-only: run `body` with the workers kept out, and do their work here after it.
#[cfg(feature = "kernel-test")]
pub(super) fn __put_last_users_after<R>(body: impl FnOnce() -> R) -> R {
    fn nobody() {}
    let hook = HOOK.swap(nobody as fn() as usize, Ordering::AcqRel);
    let result = body();
    HOOK.store(hook, Ordering::Release);
    put_last_users();
    result
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::{Region, RegionPerms, VirtAddr};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Those that are ready for compaction go back when they are not used any more, and are
    /// used again, whoever lets go of the last user.
    fn smoke_memory_late_user_is_ready_for_compaction() -> TestResult {
        // SAFETY: the kernel page tables and the direct map are up, and no CPU loads this
        // address space.
        let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
            return TestResult::Skip("no memory for an address space");
        };
        let space = Arc::new(space);
        LateUser::reserve(0);
        let ready = || {
            let first = READY.lock();
            let first = first.as_deref();
            first.map(|held| core::ptr::from_ref(held).addr())
        };
        let before = ready();
        if before.is_none() {
            return TestResult::Skip("all of them are in use");
        }
        if LateUser::take_ready(|| None).is_some() || ready() != before {
            return TestResult::Fail("nobody was found, and that used one up");
        }
        space.scheduler_attach_user_task();
        let Some(user) = LateUser::take_ready(|| Some(space.clone())) else {
            return TestResult::Fail("a live address space got no user");
        };
        if ready() == before {
            return TestResult::Fail("the heap was asked while some were ready");
        }
        let last = __put_last_users_after(|| {
            let last = !space.scheduler_detach_user_task();
            drop(user);
            last
        });
        if !last || space.scheduler_user_tasks() != 0 {
            return TestResult::Fail("the user was not the last one, or did not go");
        }
        if ready() != before {
            return TestResult::Fail("what a worker is done with is not ready again");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/sparse-teardown",
        smoke_memory_late_user_is_ready_for_compaction
    );

    /// Letting go of the last user of an address space leaves its memory to the worker, and
    /// any other user just goes.
    fn smoke_memory_late_user_leaves_the_exit_to_a_worker() -> TestResult {
        // SAFETY: the kernel page tables and the direct map are up, and no CPU loads this
        // address space.
        let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
            return TestResult::Skip("no memory for an address space");
        };
        let space = Arc::new(space);
        let region = Region {
            base: VirtAddr::new(0x5e00_0000),
            len: 0x1000,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![crate::PhysAddr::new(0)].into(),
        };
        if space.map_region(region).is_err() {
            return TestResult::Fail("could not map the test range");
        }
        if LateUser::of(&space).is_some() {
            return TestResult::Fail("an address space without a user got one");
        }
        space.scheduler_attach_user_task();
        let (Some(first), Some(last)) = (LateUser::of(&space), LateUser::of(&space)) else {
            return TestResult::Fail("a live address space got no user");
        };
        if space.scheduler_detach_user_task() {
            return TestResult::Fail("the exit of the task was counted as the last user");
        }
        drop(first);
        if space.scheduler_user_tasks() != 1 || last.region_count() != 1 {
            return TestResult::Fail("a user that was not the last ended the address space");
        }
        // Keep the workers out, and see what is there for them.
        let hook = HOOK.load(Ordering::Acquire);
        fn nobody() {}
        HOOK.store(nobody as fn() as usize, Ordering::Release);
        drop(last);
        let mine = space.scheduler_user_tasks() == 1 && space.region_count() == 1;
        HOOK.store(hook, Ordering::Release);
        put_last_users();
        if !mine {
            return TestResult::Fail("the last user ended the address space where it was");
        }
        if space.scheduler_user_tasks() != 0 || space.region_count() != 0 {
            return TestResult::Fail("the worker did not end the address space");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/sparse-teardown",
        smoke_memory_late_user_leaves_the_exit_to_a_worker
    );

    /// The last reference to an address space that never had a user is no user, and a
    /// worker lets go of it.
    fn smoke_memory_late_user_leaves_the_last_reference_to_a_worker() -> TestResult {
        // SAFETY: the kernel page tables and the direct map are up, and no CPU loads this
        // address space.
        let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
            return TestResult::Skip("no memory for an address space");
        };
        let space = Arc::new(space);
        let watch = Arc::downgrade(&space);
        let (user, there) = __put_last_users_after(|| {
            let user = LateUser::take(|| Some(space));
            (user, watch.strong_count() == 1)
        });
        if user.is_some() {
            return TestResult::Fail("an address space without a user got one");
        }
        if !there {
            return TestResult::Fail("it went where the reference was");
        }
        if watch.strong_count() != 0 {
            return TestResult::Fail("the worker did not let go of it");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/sparse-teardown",
        smoke_memory_late_user_leaves_the_last_reference_to_a_worker
    );

    /// The worker ends every address space that waits for it, not the first alone.
    fn smoke_memory_late_users_are_all_let_go() -> TestResult {
        let mut spaces = alloc::vec::Vec::new();
        let mut users = alloc::vec::Vec::new();
        for _ in 0..3 {
            // SAFETY: as in the test above.
            let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
                return TestResult::Skip("no memory for an address space");
            };
            let space = Arc::new(space);
            space.scheduler_attach_user_task();
            let Some(user) = LateUser::of(&space) else {
                return TestResult::Fail("a live address space got no user");
            };
            if space.scheduler_detach_user_task() {
                return TestResult::Fail("the exit of the task was counted as the last user");
            }
            users.push(user);
            spaces.push(space);
        }
        // As above: they are all in the list before a worker looks at it.
        let hook = HOOK.load(Ordering::Acquire);
        fn nobody() {}
        HOOK.store(nobody as fn() as usize, Ordering::Release);
        drop(users);
        HOOK.store(hook, Ordering::Release);
        put_last_users();
        if spaces.iter().any(|space| space.scheduler_user_tasks() != 0) {
            return TestResult::Fail("an address space in the list was not ended");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/sparse-teardown",
        smoke_memory_late_users_are_all_let_go
    );
}
