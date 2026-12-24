// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The system-wide wakeup event count behind `/sys/power/wakeup_count`:
//! Linux `drivers/base/power/wakeup.c` (`combined_event_count`,
//! `split_counters`, `pm_get_wakeup_count`, `pm_save_wakeup_count`,
//! `pm_wakeup_pending`), and the `pm_abort_suspend` count of hard events, which
//! end a suspend whether or not anyone saved the event count.
//!
//! Linux packs two counters into one atomic: the registered events (a
//! wakeup source's activation that has ended, `wakeup_source_deactivate`)
//! in the upper 16 bits and the events in progress (active sources) in the
//! lower 16. Here the registered count is its own atomic, bumped by
//! [`crate::wakeup`]'s deactivation, and the in-progress count is the
//! number of attached sources still active, evaluated at the read: a
//! source's timer is evaluated when something looks at the sources (an
//! event, a read, or the shared expiry timer that fires at the earliest
//! one), so the count read always reflects every timer that has run out.
//! The registered count wraps at 16 bits, as
//! `combined_event_count >> IN_PROGRESS_BITS` does.
//!
//! Every deactivation wakes `wakeup_count_wait_queue`, which a blocking
//! `/sys/power/wakeup_count` read waits on ([`arm_wait`]) until no event is
//! in progress.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use core::task::Waker;

use narf_lib::readiness::WaitQueue;
use narf_lib::sync::IrqSafeSpinLock;

/// `wakeup_count_wait_queue`.
static WAIT_QUEUE: WaitQueue = WaitQueue::new();
/// The one event bit the queue's waiters register for.
const WAIT_EVENT: u32 = 1;

/// `IN_PROGRESS_BITS`: the registered count is what is left above them.
const IN_PROGRESS_BITS: u32 = 16;

/// Registered wakeup events since boot (`combined_event_count >> 16`).
static REGISTERED: AtomicU32 = AtomicU32::new(0);

/// `saved_count`, under `events_lock`.
static EVENTS_LOCK: IrqSafeSpinLock<u32> = IrqSafeSpinLock::new(0);

/// `wakeup_source_deactivate`'s `atomic_add_return(MAX_IN_PROGRESS, ..)`:
/// one in-progress event became a registered one.
pub(crate) fn note_registered() {
    REGISTERED.fetch_add(1, Ordering::AcqRel);
}

/// `split_counters`: `(registered, in progress)`.
fn split_counters() -> (u32, u32) {
    let registered = REGISTERED.load(Ordering::Acquire) & ((1 << (32 - IN_PROGRESS_BITS)) - 1);
    (registered, crate::wakeup::active_sources())
}

/// `wakeup_source_deactivate`'s `wake_up(&wakeup_count_wait_queue)`. Linux
/// wakes only when the in-progress count reached 0; here every
/// deactivation wakes, and each waiter evaluates the count again.
pub(crate) fn wake_waiters() {
    WAIT_QUEUE.wake(WAIT_EVENT);
}

/// `pm_get_wakeup_count(&count, false)`: the registered count, and whether
/// no event is in progress.
///
/// The blocking form (`block == true`, `wakeup_count_show`) is this check
/// repeated around a wait on [`arm_wait`] until it reports no event in
/// progress or a signal ends it (`/sys/power/wakeup_count` registers
/// that wait with its attribute).
pub fn pm_get_wakeup_count() -> (u32, bool) {
    let (count, in_progress) = split_counters();
    (count, in_progress == 0)
}

/// `prepare_to_wait(&wakeup_count_wait_queue, ..)`: wake `waker` (under
/// `id`) at the next deactivation. The caller checks
/// [`pm_get_wakeup_count`] after registering, as `pm_get_wakeup_count`'s
/// loop does after `prepare_to_wait`.
pub fn arm_wait(id: u64, waker: &Waker) {
    let _ = WAIT_QUEUE.arm(id, WAIT_EVENT, waker, || 0);
}

/// `finish_wait(&wakeup_count_wait_queue, ..)`.
pub fn disarm_wait(id: u64) {
    WAIT_QUEUE.disarm(id);
}

/// Waiters registered by [`arm_wait`] (tests).
pub fn waiter_count() -> usize {
    WAIT_QUEUE.waiter_count()
}

/// `pm_save_wakeup_count(count)`: arm the wakeup check for the coming
/// sleep transition if `count` is still the registered count and no event
/// is in progress. Returns `events_check_enabled`.
pub fn pm_save_wakeup_count(count: u32) -> bool {
    crate::wakeup::set_events_check_enabled(false);
    let mut saved = EVENTS_LOCK.lock();
    let (registered, in_progress) = split_counters();
    if registered == count && in_progress == 0 {
        *saved = count;
        crate::wakeup::set_events_check_enabled(true);
    }
    crate::wakeup::events_check_enabled()
}

/// `pm_wakeup_pending()`: whether a wakeup ends the sleep transition.
///
/// With the check armed by [`pm_save_wakeup_count`], that is an event
/// registered since, or one in progress, which also disarms the check. Armed or
/// not, it is a [`pm_system_wakeup`] since the last [`pm_wakeup_clear`].
pub fn pm_wakeup_pending() -> bool {
    let events = {
        let saved = EVENTS_LOCK.lock();
        crate::wakeup::events_check_enabled() && {
            let (registered, in_progress) = split_counters();
            let pending = registered != *saved || in_progress > 0;
            crate::wakeup::set_events_check_enabled(!pending);
            pending
        }
    };
    events || ABORT_SUSPEND.load(Ordering::SeqCst) > 0
}

/// `pm_abort_suspend`.
static ABORT_SUSPEND: AtomicU32 = AtomicU32::new(0);
/// The `fn()` of [`set_s2idle_wake`], or 0.
static S2IDLE_WAKE: AtomicUsize = AtomicUsize::new(0);

/// What ends suspend-to-idle for [`pm_system_wakeup`] (`s2idle_wake`). It runs
/// in interrupt context.
pub fn set_s2idle_wake(wake: fn()) {
    S2IDLE_WAKE.store(wake as usize, Ordering::Release);
}

/// `pm_system_wakeup()`: end the suspend in progress, or the sleep.
pub fn pm_system_wakeup() {
    ABORT_SUSPEND.fetch_add(1, Ordering::SeqCst);
    let wake = S2IDLE_WAKE.load(Ordering::Acquire);
    if wake != 0 {
        // SAFETY: only `set_s2idle_wake` stores here, and it stores a `fn()`.
        let wake: fn() = unsafe { core::mem::transmute::<usize, fn()>(wake) };
        wake();
    }
}

/// `pm_system_cancel_wakeup()`: take back one [`pm_system_wakeup`], which turned
/// out to be no reason to wake up.
pub fn pm_system_cancel_wakeup() {
    let _ = ABORT_SUSPEND.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
}

/// `pm_wakeup_clear(0)`: a new suspend begins, which the earlier
/// [`pm_system_wakeup`]s do not end. An interrupt of an armed line ends it from
/// here on (`pm_system_irq_wakeup`).
pub fn pm_wakeup_clear() {
    narf_interrupts::wake::set_wakeup_hook(pm_system_wakeup);
    narf_interrupts::wake::pm_wakeup_clear(None);
    ABORT_SUSPEND.store(0, Ordering::SeqCst);
}

#[cfg(feature = "kernel-test")]
#[path = "wakeup_count_tests.rs"]
mod tests;
