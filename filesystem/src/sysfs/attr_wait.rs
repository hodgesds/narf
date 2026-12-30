// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Text attributes whose read waits (a `show` that sleeps
//! interruptibly, as `kernel/power/main.c::wakeup_count_show` does through
//! `pm_get_wakeup_count(&count, true)`).
//!
//! A show callback runs synchronously in the read and cannot sleep. An
//! attribute registered here instead reports `WouldBlock` from a read at
//! offset 0 while its [`AttrWait::ready`] is false, so the read syscall
//! parks the task on the file ([`crate::FileOps::arm_readiness_exclusive`],
//! which the attribute file answers from [`AttrWait::arm`]) and executes
//! again when the wait source wakes it. A signal pending before the park,
//! or delivered over it, ends the read with `EINTR` (`signal_pending` →
//! `-EINTR`).
//!
//! LINUX-GAP: the parked read is restart-pending, so an `SA_RESTART`
//! handler re-runs it where Linux's `-EINTR` reaches userspace; and an
//! `O_NONBLOCK` description gets `EAGAIN` where Linux's sysfs read, which
//! ignores the flag, sleeps.
//!
//! `poll(2)` is unchanged: a sysfs attribute stays readable, and its
//! `POLLPRI` edge still comes from `kobject_notify`, as in Linux
//! (`kernfs_fop_poll`).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Poll, Waker};
use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};

use super::Kobject;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// The wait behind a blocking attribute.
pub trait AttrWait: Send + Sync {
    /// Whether a read may run now (the wait condition holds, or the source
    /// can no longer wait).
    fn ready(&self) -> bool;
    /// Register `waker` under `id` to be woken when [`Self::ready`] may have
    /// become true. The caller re-checks [`Self::ready`] after registering.
    fn arm(&self, id: u64, waker: &Waker);
    /// Forget the registration under `id`.
    fn disarm(&self, id: u64);
}

type Entry = (TcbWeak<Kobject>, &'static str, Arc<dyn AttrWait>);

static WAITS: IrqSafeSpinLock<TcbVec<Entry>> = IrqSafeSpinLock::new(TcbVec::new());
/// Whether any blocking attribute exists: the read fast path skips the
/// lookup otherwise.
static ANY: AtomicBool = AtomicBool::new(false);

/// Make reads of `kobj`'s attribute `name` wait on `wait` (see the module
/// docs). The attribute itself is registered as usual.
pub fn kobject_set_attr_wait(kobj: &TcbArc<Kobject>, name: &'static str, wait: Arc<dyn AttrWait>) {
    let mut waits = lock_with_spare(|| WAITS.lock(), 1);
    waits.retain(|(k, n, _)| {
        k.strong_count() > 0 && !(k.as_ptr() == TcbArc::as_ptr(kobj) && *n == name)
    });
    waits.push((TcbArc::downgrade(kobj), name, wait));
    ANY.store(true, Ordering::Release);
}

fn lookup(kobj: &TcbArc<Kobject>, name: &str) -> Option<Arc<dyn AttrWait>> {
    if !ANY.load(Ordering::Acquire) {
        return None;
    }
    WAITS
        .lock()
        .iter()
        .find(|(k, n, _)| k.as_ptr() == TcbArc::as_ptr(kobj) && *n == name)
        .map(|(_, _, w)| w.clone())
}

/// Whether a read of the attribute at `offset` must wait. Only the read
/// that generates the value waits: a later read at the end of the text is
/// the `seq_read` that finds no record and returns 0 without a show.
pub(crate) fn read_blocked(kobj: &TcbArc<Kobject>, name: &str, offset: u64) -> bool {
    offset == 0 && lookup(kobj, name).is_some_and(|w| !w.ready())
}

/// The blocking-read arm of a waiting attribute: `None` for an ordinary
/// one. Registers first, then checks, so a wake between the two is never
/// lost.
pub(crate) fn arm_exclusive(
    kobj: &TcbArc<Kobject>,
    name: &str,
    id: u64,
    interest: u32,
    waker: &Waker,
) -> Option<Poll<u32>> {
    let wait = lookup(kobj, name)?;
    wait.arm(id, waker);
    if wait.ready() {
        wait.disarm(id);
        return Some(Poll::Ready(interest & crate::POLL_IN));
    }
    Some(Poll::Pending)
}

/// Drop the attribute wait's registration under `id`, if it has a wait.
pub(crate) fn disarm(kobj: &TcbArc<Kobject>, name: &str, id: u64) {
    if let Some(wait) = lookup(kobj, name) {
        wait.disarm(id);
    }
}

mod tests {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use core::task::{Poll, Waker};

    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::readiness::WaitQueue;

    use super::{kobject_set_attr_wait, AttrWait};
    use crate::sysfs::{kobject_add_attr, Kobject, SysKobjDir};
    use crate::{DirOps, FsError, POLL_HUP, POLL_IN};

    struct Gate {
        open: AtomicBool,
        queue: WaitQueue,
    }

    impl AttrWait for Gate {
        fn ready(&self) -> bool {
            self.open.load(Ordering::Acquire)
        }
        fn arm(&self, id: u64, waker: &Waker) {
            let _ = self.queue.arm(id, 1, waker, || 0);
        }
        fn disarm(&self, id: u64) {
            self.queue.disarm(id);
        }
    }

    struct Counter(AtomicUsize);
    impl alloc::task::Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A waiting attribute: a read at offset 0 blocks while the wait is not
    /// ready (and only then), the blocking arm parks until the source
    /// wakes it, and `poll` still reports the attribute readable.
    fn smoke_sysfs_attr_wait_blocks_read_until_ready() -> TestResult {
        let node = Kobject::new_root("attr-wait-test");
        kobject_add_attr(&node, "count", || "7\n".into());
        let gate = Arc::new(Gate {
            open: AtomicBool::new(false),
            queue: WaitQueue::new(),
        });
        kobject_set_attr_wait(&node, "count", gate.clone());
        let file = SysKobjDir { kobj: node.clone() }.lookup("count").unwrap();
        let mut buf = [0u8; 8];
        if narf_scheduler::block_on_spin(file.read(0, &mut buf)) != Err(FsError::WouldBlock) {
            return TestResult::Fail("a read while not ready must report WouldBlock");
        }
        if narf_scheduler::block_on_spin(file.read(2, &mut buf)) != Ok(0) {
            return TestResult::Fail("the EOF read must not wait");
        }
        if file.poll_readiness() & POLL_IN == 0 {
            return TestResult::Fail("poll must keep reporting the attribute readable");
        }
        let count = Arc::new(Counter(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        if file.arm_readiness_exclusive(9, POLL_IN | POLL_HUP, &waker) != Some(Poll::Pending) {
            return TestResult::Fail("the blocking arm must park while not ready");
        }
        gate.open.store(true, Ordering::Release);
        gate.queue.wake(1);
        if count.0.load(Ordering::SeqCst) != 1 {
            return TestResult::Fail("the wait source did not wake the parked read");
        }
        file.disarm_readiness(9);
        if file.arm_readiness_exclusive(10, POLL_IN | POLL_HUP, &waker)
            != Some(Poll::Ready(POLL_IN))
        {
            return TestResult::Fail("the blocking arm must report readable once ready");
        }
        if gate.queue.waiter_count() != 0 {
            return TestResult::Fail("a ready arm must not stay registered");
        }
        let n = narf_scheduler::block_on_spin(file.read(0, &mut buf));
        if n != Ok(2) || &buf[..2] != b"7\n" {
            return TestResult::Fail("the ready read must show the value");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/sysfs/attr_wait",
        smoke_sysfs_attr_wait_blocks_read_until_ready
    );
}
