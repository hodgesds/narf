// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! An hrtimer that is kept at a time in cycles.

use core::sync::atomic::{AtomicU64, Ordering};

use narf_time::hrtimer::{self, ClockId, HrTimer, HrTimerFn, HrtimerMode};

/// It expires in hard interrupt context (`HRTIMER_MODE_REL_HARD`).
#[derive(Debug)]
pub(super) struct Alarm {
    timer: HrTimer,
    /// What it was last set to, 0 for not. Changes under the lock of the owner.
    set: AtomicU64,
}

impl Alarm {
    /// Where [`Self::timer`] is, for the owner's callback.
    pub(super) const TIMER: usize = core::mem::offset_of!(Alarm, timer);

    pub(super) const fn new(function: HrTimerFn) -> Self {
        Self {
            timer: HrTimer::new(function, ClockId::Monotonic, HrtimerMode::ABS_HARD),
            set: AtomicU64::new(0),
        }
    }

    /// Have it fire at `at`, or not at all. A callback that has begun still
    /// comes: it looks at the state of the owner.
    ///
    /// # Safety
    /// The owner does not move, and calls [`Self::cancel`] before it goes.
    pub(super) unsafe fn follow(&self, at: Option<u64>) {
        let wanted = at.map_or(0, |at| at.max(1));
        if self.set.swap(wanted, Ordering::Relaxed) == wanted {
            return;
        }
        if at.is_none() {
            let _ = hrtimer::hrtimer_try_to_cancel(&self.timer);
            return;
        }
        let ahead = wanted.saturating_sub(narf_time::now_cycles());
        let expires = narf_time::monotonic_ns()
            .saturating_add(narf_time::cycles_to_ns(ahead))
            .saturating_add(1);
        // SAFETY: the timer stays where it is until it is cancelled, as the
        // caller promises.
        unsafe { hrtimer::hrtimer_start_range_ns(&self.timer, expires, 0, HrtimerMode::ABS) };
    }

    /// In the callback, under the owner's lock: it is not set any more.
    pub(super) fn fired(&self) {
        if !self.timer.is_queued() {
            self.set.store(0, Ordering::Relaxed);
        }
    }

    /// Cancel it and wait for a callback that runs. Without the owner's lock.
    pub(super) fn cancel(&self) {
        let _ = hrtimer::hrtimer_cancel(&self.timer);
    }
}
