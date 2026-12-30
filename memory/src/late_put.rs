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
//! `mmput_async` does. It has the memory for that from the beginning.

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
    /// The next one in [`LAST_USERS`], which does not go with this one: the list can be
    /// long, and [`put_last_users`] takes it apart one by one. `None` outside the list.
    next: ManuallyDrop<Option<Box<Held>>>,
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
    /// Take a user reference to `space`, unless its last user is gone. `None` too if there
    /// is no memory to keep track of it.
    pub fn of(space: &Arc<AddressSpace>) -> Option<Self> {
        let mut held = narf_lib::sync::with_shared_alloc(|| {
            Box::try_new(Held {
                user: None,
                next: ManuallyDrop::new(None),
            })
        })
        .ok()?;
        let Some(user) = space.mmget_not_zero() else {
            // Taken apart, so that this is not a way into `exit_mmap`: whoever
            // reclaims memory comes by here, deep in its stack.
            let Held { user, next: _ } = *held;
            core::mem::forget(user);
            return None;
        };
        // It replaces nothing, and the same goes for that.
        core::mem::forget(held.user.replace(user));
        Some(Self(Some(held)))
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
            return;
        }
        let hook = HOOK.load(Ordering::Acquire);
        if hook == 0 {
            // Nobody maps a file before there are workers.
            return;
        }
        {
            let mut last = LAST_USERS.lock();
            held.next = ManuallyDrop::new(last.take());
            *last = Some(held);
        }
        // SAFETY: only `set_last_user_hook` stores there, a `fn()`.
        let hook: fn() = unsafe { core::mem::transmute(hook) };
        hook();
    }
}

/// `mmput` for every last user that was handed over. Call it with no lock held.
pub fn put_last_users() {
    let mut next = LAST_USERS.lock().take();
    while let Some(mut held) = next {
        next = held.next.take();
        drop(held);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::{Region, RegionPerms, VirtAddr};
    use narf_kernel_test::{kernel_test_in, TestResult};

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
