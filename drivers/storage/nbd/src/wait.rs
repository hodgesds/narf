// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Related Linux source: include/linux/wait.h (wait_event and its variants).

//! Waiting for a condition that another task brings about.

use alloc::vec::Vec;
use core::future::{poll_fn, Future};
use core::pin::{pin, Pin};
use core::task::{Poll, Waker};

use narf_lib::sync::IrqSafeSpinLock;
use narf_time::Deadline;

/// `wait_queue_head_t`: the tasks to wake when something changes.
#[derive(Debug)]
pub struct Wakers(IrqSafeSpinLock<Vec<Waker>>);

impl Default for Wakers {
    fn default() -> Self {
        Self::new()
    }
}

impl Wakers {
    pub const fn new() -> Self {
        Self(IrqSafeSpinLock::new(Vec::new()))
    }

    pub fn add(&self, waker: &Waker) {
        let mut all = self.0.lock();
        if !all.iter().any(|w| w.will_wake(waker)) {
            all.push(waker.clone());
        }
    }

    /// Wake them all. Call after the change is there to be seen.
    pub fn wake(&self) {
        let all = core::mem::take(&mut *self.0.lock());
        all.into_iter().for_each(Waker::wake);
    }
}

/// `wait_event`: wait until `ready` has something.
pub async fn until<T>(on: &Wakers, ready: impl FnMut() -> Option<T>) -> T {
    match until_at(on, u64::MAX, ready).await {
        Some(found) => found,
        // Without a deadline there is always something.
        None => core::future::pending().await,
    }
}

/// `wait_event_timeout`: `None` at the time `at` (in nanoseconds since boot;
/// never, if that is `u64::MAX`).
pub async fn until_at<T>(on: &Wakers, at: u64, mut ready: impl FnMut() -> Option<T>) -> Option<T> {
    let mut nap = (at != u64::MAX).then(|| {
        let left = at.saturating_sub(narf_time::monotonic_ns());
        narf_time::sleep_until(Deadline::after_ns(left))
    });
    poll_fn(|cx| {
        if let Some(found) = ready() {
            return Poll::Ready(Some(found));
        }
        on.add(cx.waker());
        // It may have come before the registration.
        if let Some(found) = ready() {
            return Poll::Ready(Some(found));
        }
        match &mut nap {
            Some(nap) => Pin::new(nap).poll(cx).map(|()| None),
            None => Poll::Pending,
        }
    })
    .await
}

/// `future`, polled again too when `on` is woken: for a future that looks at
/// something it does not wait for itself.
pub async fn watching<F: Future>(on: &Wakers, future: F) -> F::Output {
    let mut future = pin!(future);
    poll_fn(|cx| {
        on.add(cx.waker());
        future.as_mut().poll(cx)
    })
    .await
}
