// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! [`DeviceTimer`]: the timer of a driver's object — Linux `timer_setup` with
//! `container_of` in the callback, and `timer_shutdown_sync` at teardown
//! (kernel/time/timer.c, include/linux/timer.h).
//!
//! A driver that embeds a [`TimerList`] itself has four things to get right,
//! each of which froze or crashed a machine at some point:
//!
//! - The timer is a link of its CPU's wheel, which every protection domain
//!   follows, so it may not come from the heap of the domain that probes the
//!   device. Here it is a shared allocation.
//! - The callback must not meet an object that is being torn down. Here it
//!   gets a reference to the object, or does not run.
//! - The object must not be freed while the timer is queued. Here the timer
//!   goes with it.
//! - The last reference may go away inside the callback, and waiting there for
//!   the callback to end never ends. Here that drop does not wait.
//!
//! So dropping the object needs no care: a callback that is running holds a
//! reference to it, and the drop waits only for one that found none.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Weak;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_memory::SharedAlloc;

use crate::timer::{self, TimerList, TimerRef};

/// [`Node::running`] while the callback is not running.
const IDLE: usize = usize::MAX;

#[repr(C)]
struct Node<T> {
    /// First, so that the callback finds the node.
    timer: TimerList,
    owner: Weak<T>,
    expired: fn(&T),
    /// The CPU whose callback is running, or [`IDLE`].
    running: AtomicUsize,
    /// The timer was dropped inside its callback, which frees the node.
    orphaned: AtomicBool,
}

/// A timer of the wheel that calls `expired` with the object it belongs to.
/// See the module docs.
///
/// ```ignore
/// Arc::new_cyclic(|me| Queue {
///     timeout: DeviceTimer::new(me.clone(), Queue::on_timeout, 0),
///     // ...
/// })
/// ```
///
/// `expired` runs in the timer softirq, on a CPU that may be in any protection
/// domain: what it reaches of the object has to be shared memory. An object
/// that is made inside a domain scope is made with
/// [`narf_lib::sync::with_shared_alloc`].
pub struct DeviceTimer<T> {
    node: NonNull<Node<T>>,
}

// SAFETY: the node is a `TimerList` (Send + Sync), atomics, a function and a
// `Weak<T>` with `T: Send + Sync`, and is only ever shared.
unsafe impl<T: Send + Sync> Send for DeviceTimer<T> {}
// SAFETY: as above.
unsafe impl<T: Send + Sync> Sync for DeviceTimer<T> {}

impl<T> core::fmt::Debug for DeviceTimer<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceTimer")
            .field("pending", &self.is_pending())
            .finish()
    }
}

fn expire<T>(r: TimerRef) {
    let at = r.as_ptr().cast_mut().cast::<Node<T>>();
    // SAFETY: only the timer of a `Node<T>` has this callback, and it is the
    // first field of the `repr(C)` node. The node is freed after
    // `timer_shutdown_sync`, which waits for this callback, or below.
    let node = unsafe { &*at };
    node.running
        .store(narf_lib::percpu::current_cpu(), Ordering::Release);
    if let Some(owner) = node.owner.upgrade() {
        (node.expired)(&owner);
        // Perhaps the last reference: the timer is then dropped here.
        drop(owner);
    }
    if node.orphaned.load(Ordering::Acquire) {
        // SAFETY: `DeviceTimer::drop` shut the timer down and left the node to
        // this callback, and the wheel only compares its address after it.
        drop(unsafe { Box::from_raw_in(at, SharedAlloc) });
    } else {
        node.running.store(IDLE, Ordering::Release);
    }
}

impl<T> DeviceTimer<T> {
    /// An idle timer of `owner`; `flags` as for [`TimerList::new`].
    pub fn new(owner: Weak<T>, expired: fn(&T), flags: u32) -> Self
    where
        T: Send + Sync + 'static,
    {
        let node = Box::leak(Box::new_in(
            Node {
                timer: TimerList::new(expire::<T>, flags),
                owner,
                expired,
                running: AtomicUsize::new(IDLE),
                orphaned: AtomicBool::new(false),
            },
            SharedAlloc,
        ));
        Self {
            node: NonNull::from(node),
        }
    }

    fn node(&self) -> &Node<T> {
        // SAFETY: the node lives until this is dropped.
        unsafe { self.node.as_ref() }
    }

    /// `mod_timer`: expire at jiffy `expires`, whatever was set before.
    pub fn arm(&self, expires: u64) {
        // SAFETY: the node does not move, and is freed after the timer is
        // shut down.
        unsafe { timer::mod_timer(&self.node().timer, expires) };
    }

    /// `timer_reduce`: expire at jiffy `expires`, or before if that is set.
    pub fn arm_no_later(&self, expires: u64) {
        // SAFETY: as in `arm`.
        unsafe { timer::timer_reduce(&self.node().timer, expires) };
    }

    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.node().timer.is_pending()
    }

    /// `timer_delete`: do not expire. A callback that is running goes on.
    pub fn stop(&self) {
        timer::del_timer(&self.node().timer);
    }

    /// `timer_delete_sync`: [`Self::stop`], and wait for a callback that is
    /// running. Not with a lock held that the callback takes. Called by the
    /// callback itself it does not wait.
    pub fn stop_sync(&self) {
        if self.in_callback() {
            self.stop();
        } else {
            timer::del_timer_sync(&self.node().timer);
        }
    }

    /// Whether the callback is running on this CPU: then it is below us on the
    /// stack, and only goes on when we return.
    fn in_callback(&self) -> bool {
        narf_lib::sync::without_interrupts(|| {
            self.node().running.load(Ordering::Acquire) == narf_lib::percpu::current_cpu()
        })
    }
}

impl<T> Drop for DeviceTimer<T> {
    fn drop(&mut self) {
        // Masked, so that a callback found on this CPU cannot end meanwhile.
        let left = narf_lib::sync::without_interrupts(|| {
            let node = self.node();
            if node.running.load(Ordering::Acquire) != narf_lib::percpu::current_cpu() {
                return false;
            }
            timer::timer_shutdown(&node.timer);
            node.orphaned.store(true, Ordering::Release);
            true
        });
        if left {
            return;
        }
        // A callback that found its object is not running: it would have a
        // reference to it.
        timer::timer_shutdown_sync(&self.node().timer);
        // SAFETY: from `Box::leak` in `new`. The timer is shut down and its
        // callback has ended, so nothing else refers to the node.
        drop(unsafe { Box::from_raw_in(self.node.as_ptr(), SharedAlloc) });
    }
}
