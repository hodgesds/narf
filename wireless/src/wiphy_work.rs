// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Requests of one wiphy start in the order they were made.
//!
//! Linux runs an nl80211 operation in the caller, under the wiphy mutex
//! (`nl80211_pre_doit`), and what cfg80211 defers goes through one list per
//! wiphy (`net/wireless/core.c` `wiphy_work_queue`, `cfg80211_wiphy_work`).
//! So a LEAVE_IBSS never overtakes the JOIN_IBSS sent before it. NARF runs
//! these operations as tasks, and tasks run on any CPU: two of them that
//! were spawned one after the other may be polled in either order.
//!
//! [`spawn`] gives each task its place: it is polled for the first time only
//! after the one before it was. The first poll is where a driver joins the
//! queue of its own (first come, first served) lock. From there on requests
//! of one radio may overlap, as they must: a CONNECT with SAE waits for the
//! EXTERNAL_AUTH that comes after it.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

/// Whether one task has started, and the task that waits for that.
struct Gate(IrqSafeSpinLock<GateState>);

struct GateState {
    open: bool,
    /// At most one task follows a gate, so one slot is enough.
    next: Option<Waker>,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self(IrqSafeSpinLock::new(GateState {
            open: false,
            next: None,
        })))
    }

    fn open(&self) {
        let next = {
            let mut state = self.0.lock();
            state.open = true;
            state.next.take()
        };
        if let Some(next) = next {
            next.wake();
        }
    }

    /// Whether the gate is open; leaves `waker` with it if not.
    fn poll_open(&self, waker: &Waker) -> bool {
        let mut state = self.0.lock();
        if !state.open {
            state.next = Some(waker.clone());
        }
        state.open
    }
}

/// The last task of each wiphy that has one waiting to start.
static LAST: SharedRegistryLock<Vec<(u64, Weak<Gate>)>> = SharedRegistryLock::new(Vec::new());

/// A request in its place behind the one before it.
struct Ordered<F> {
    after: Option<Arc<Gate>>,
    gate: Option<Arc<Gate>>,
    request: Pin<Box<F>>,
}

impl<F: Future<Output = ()>> Future for Ordered<F> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if let Some(after) = &self.after {
            if !after.poll_open(cx.waker()) {
                return Poll::Pending;
            }
            self.after = None;
        }
        let polled = self.request.as_mut().poll(cx);
        if let Some(gate) = self.gate.take() {
            gate.open();
        }
        polled
    }
}

impl<F> Drop for Ordered<F> {
    fn drop(&mut self) {
        // A task that ends before it started must not hold up the next one.
        if let Some(gate) = self.gate.take() {
            gate.open();
        }
    }
}

/// Put `request` behind the requests of `wiphy` that were made before.
fn order<F: Future<Output = ()>>(wiphy: u64, request: F) -> Ordered<F> {
    let request = Box::pin(request);
    let gate = Gate::new();
    let mut last = LAST.lock();
    // A gate is dropped once its task has started, so only wiphys with a
    // request on its way have an entry.
    last.retain(|(_, gate)| gate.strong_count() != 0);
    let after = match last.iter_mut().find(|(id, _)| *id == wiphy) {
        Some((_, slot)) => core::mem::replace(slot, Arc::downgrade(&gate)).upgrade(),
        None => {
            last.push((wiphy, Arc::downgrade(&gate)));
            None
        }
    };
    drop(last);
    Ordered {
        after,
        gate: Some(gate),
        request,
    }
}

/// Run `request` as a task on any CPU, started after the requests of `wiphy`
/// that were spawned before it.
pub(crate) fn spawn<F>(wiphy: u64, request: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    // The task runs in no domain, whoever asks for it: a driver, a write to
    // `/dev/rfkill`, a system call.
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    narf_scheduler::spawn(order(wiphy, request));
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A request that notes when it was polled first and never ends.
    fn note(log: &Arc<IrqSafeSpinLock<Vec<u8>>>, id: u8) -> impl Future<Output = ()> {
        let log = log.clone();
        async move {
            log.lock().push(id);
            core::future::pending::<()>().await;
        }
    }

    /// Two CPUs may poll the tasks in any order; the requests start in the
    /// order they were made, and another wiphy does not wait for them.
    fn smoke_wiphy_requests_start_in_order() -> TestResult {
        const WIPHY: u64 = 0x7769_7068_795f_6f31;
        let log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let mut cx = Context::from_waker(Waker::noop());
        let mut join = Box::pin(order(WIPHY, note(&log, 1)));
        let mut leave = Box::pin(order(WIPHY, note(&log, 2)));
        let mut other = Box::pin(order(WIPHY + 1, note(&log, 9)));

        // The later one is polled first.
        let _ = leave.as_mut().poll(&mut cx);
        let _ = other.as_mut().poll(&mut cx);
        if *log.lock() != [9] {
            return TestResult::Fail("a request started before the one made earlier");
        }
        let _ = join.as_mut().poll(&mut cx);
        let _ = leave.as_mut().poll(&mut cx);
        if *log.lock() != [9, 1, 2] {
            return TestResult::Fail("the requests did not start in order");
        }

        // One that is gone before it started lets the next one go.
        let gone = order(WIPHY, note(&log, 3));
        let mut next = Box::pin(order(WIPHY, note(&log, 4)));
        let _ = next.as_mut().poll(&mut cx);
        drop(gone);
        let _ = next.as_mut().poll(&mut cx);
        if *log.lock() != [9, 1, 2, 4] {
            return TestResult::Fail("a dropped request held up the next one");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless", smoke_wiphy_requests_start_in_order);
}
