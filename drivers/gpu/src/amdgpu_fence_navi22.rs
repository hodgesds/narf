// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi22 kernel-queue fence waits. Engines write 32-bit sequence numbers
//! (RELEASE_MEM, WRITE_DATA, SDMA FENCE) into owned VRAM writeback; waiters
//! sample that memory under a hard deadline. Polling is the only mandatory
//! completion path. The interrupt handler owner may additionally call
//! [`notify`] after decoding a GFX EOP / SDMA trap so waiters re-sample
//! immediately instead of at the next poll tick. Nothing here depends on IH.
use core::{
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll, Waker},
};
use narf_lib::sync::SharedRegistryLock;
use narf_lib::waker_list::WakerSlot;

/// Kernel queues that emit fences. The index is the hook slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    Gfx,
    Compute,
    Kiq,
    Sdma0,
    Sdma1,
    /// VCN instance decode/encode rings (one slot per instance) and JPEG.
    Vcn0,
    Vcn1,
    Jpeg,
    Sdma2,
    Sdma3,
}
pub(crate) const ENGINES: usize = 10; // linux: n/a (NARF hook slot count)
/// Interval between memory samples when no interrupt arrives.
pub const POLL_US: u64 = 1000; // linux: n/a (NARF poll policy)

// NARF (https://github.com/hodgesds/narf), drivers/gpu/src/amdgpu_fence_navi22.rs
// at cf4190e6f4. Keep each engine's IRQ writes off the other engines'
// cache lines, and off the sequence read by waiters on every CPU.
#[repr(align(64))]
struct EngineSignal {
    interrupts: AtomicU64,
    waker: WakerSlot,
}
static SIGNALS: [EngineSignal; ENGINES] = [const {
    EngineSignal {
        interrupts: AtomicU64::new(0),
        waker: WakerSlot::new(),
    }
}; ENGINES];

#[repr(align(64))]
struct ChangeSequence(AtomicU64);
static CHANGE: ChangeSequence = ChangeSequence(AtomicU64::new(0));
/// Bumped when the device is reset or lost: work emitted before it can
/// never signal, so every waiter that started earlier completes with error.
static GENERATION: AtomicU64 = AtomicU64::new(0);
/// Change waiters in fixed storage. Never a heap buffer: waiters
/// register from whichever domain polls the future (a DRM syscall
/// in USERSPACE_K, a DRIVER_2 service task) and `notify_change`
/// walks the list from the IH / recovery path, so a buffer grown
/// by one side would sit in its keyed slab for the other to fault
/// on (the shared-allocation sweep). Past the cap a waiter is not
/// registered and completes on its hard deadline instead — the
/// polling path that is always mandatory here.
pub const MAX_CHANGE_WAITERS: usize = u128::BITS as usize;

struct ChangeWaiters {
    // Each bit belongs to one Changed future until Drop. Notification
    // only borrows its waker, so the index survives migration and re-poll.
    active: u128,
    slots: [Option<Waker>; MAX_CHANGE_WAITERS],
}
static CHANGE_WAITERS: SharedRegistryLock<ChangeWaiters> = SharedRegistryLock::new(ChangeWaiters {
    active: 0,
    slots: [const { None }; MAX_CHANGE_WAITERS],
});

pub(crate) fn change_sequence() -> u64 {
    CHANGE.0.load(Ordering::Acquire)
}

/// Wake every VMID/job waiter on any fence IRQ, or its hard deadline.
/// Registration is per future, so concurrent clients cannot replace each
/// other's wakers. Capturing the sequence before sampling prevents lost IRQs.
pub(crate) async fn wait_change(observed: u64, deadline_ns: u64) {
    struct Changed {
        slot: Option<usize>,
        observed: u64,
        sleep: narf_time::SleepUntil,
    }
    impl Future for Changed {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if change_sequence() != self.observed {
                return Poll::Ready(());
            }
            // As in NARF lib/src/waker_list.rs::WakerSlot::set, avoid a
            // pair of task refcount writes on an unrelated re-poll.
            let known = self.slot.is_some_and(|i| {
                let waiters = CHANGE_WAITERS.lock();
                waiters.slots[i]
                    .as_ref()
                    .is_some_and(|w| w.will_wake(cx.waker()))
            });
            if !known {
                let mut incoming = Some(cx.waker().clone());
                let mut waiters = CHANGE_WAITERS.lock();
                if self.slot.is_none() && waiters.active != u128::MAX {
                    let i = waiters.active.trailing_ones() as usize;
                    waiters.active |= 1u128 << i;
                    self.slot = Some(i);
                }
                if let Some(i) = self.slot {
                    core::mem::swap(&mut waiters.slots[i], &mut incoming);
                }
                // Drop the guard before the replaced (or overflow) waker,
                // which may hold the last reference to a task.
                drop(waiters);
                drop(incoming);
            }
            // An IRQ between the initial sample and registration must
            // complete this wait even if it saw no registered waker.
            if change_sequence() != self.observed {
                return Poll::Ready(());
            }
            Pin::new(&mut self.sleep).poll(cx)
        }
    }
    impl Drop for Changed {
        fn drop(&mut self) {
            let Some(i) = self.slot else {
                return;
            };
            let old = {
                let mut waiters = CHANGE_WAITERS.lock();
                waiters.active &= !(1u128 << i);
                waiters.slots[i].take()
            };
            drop(old);
        }
    }
    Changed {
        slot: None,
        observed,
        sleep: narf_time::SleepUntil::new(
            narf_time::Deadline::after_ns(deadline_ns.saturating_sub(narf_time::monotonic_ns()))
                .as_instant(),
        ),
    }
    .await
}

/// Recovery/device-loss hook (`amdgpu_fence_driver_force_completion`):
/// abandon every outstanding wait and wake it to complete with its error.
pub fn abandon_all() {
    GENERATION.fetch_add(1, Ordering::AcqRel);
    notify_all();
}
/// Observability: number of resets/device losses that abandoned work.
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

/// Publish one change to the shared fence and service-loop waiters.
pub(crate) fn notify_change() {
    CHANGE.0.fetch_add(1, Ordering::AcqRel);
    // Bound IRQ stack usage and lock hold time. Each occupied index is
    // visited at most once, even if a wake immediately registers again.
    // A reused slot can get a harmless extra wake, never a lost change.
    let mut remaining = u128::MAX;
    while remaining != 0 {
        let mut batch = [const { None }; 8];
        {
            let waiters = CHANGE_WAITERS.lock();
            remaining &= waiters.active;
            for slot in &mut batch {
                if remaining == 0 {
                    break;
                }
                let i = remaining.trailing_zeros() as usize;
                remaining &= remaining - 1;
                *slot = waiters.slots[i].clone();
            }
        }
        for waker in batch.into_iter().flatten() {
            waker.wake();
        }
    }
}

fn notify_engine(index: usize) {
    SIGNALS[index].interrupts.fetch_add(1, Ordering::AcqRel);
    SIGNALS[index].waker.wake();
}

/// IH hook for an engine completion, in the interrupt.
pub fn notify(engine: Engine) {
    notify_engine(engine as usize);
    notify_change();
}

/// Wake each engine and publish one shared change on device loss.
pub fn notify_all() {
    for index in 0..ENGINES {
        notify_engine(index);
    }
    notify_change();
}
/// Observability: notifications delivered for `engine` since boot.
pub fn interrupts(engine: Engine) -> u64 {
    SIGNALS[engine as usize].interrupts.load(Ordering::Relaxed)
}
/// Wrap-safe "fence value `current` has reached `target`".
pub fn signaled(current: u32, target: u32) -> bool {
    current.wrapping_sub(target) as i32 >= 0
}

/// Resolves on the next poll after either the poll interval elapses or the
/// engine is notified. Every wake leads to a fresh memory sample.
/// One poll interval: ready when the engine's interrupt fires or `sleep`
/// elapses, whichever is first. A re-poll that neither event caused (a
/// spinning executor such as `block_on_spin`, or a sibling future's wake)
/// keeps waiting; treating every second poll as a wake turned the interval
/// into a busy loop whose sample count scaled with the CPU and the timeout.
struct Tick {
    engine: Engine,
    sleep: narf_time::SleepUntil,
    /// The engine's interrupt count before sampling writeback.
    seen: u64,
}
impl Future for Tick {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let signal = &SIGNALS[self.engine as usize];
        if signal.interrupts.load(Ordering::Acquire) != self.seen {
            return Poll::Ready(());
        }
        signal.waker.set(cx.waker());
        if signal.interrupts.load(Ordering::Acquire) != self.seen {
            return Poll::Ready(());
        }
        Pin::new(&mut self.sleep).poll(cx)
    }
}

/// Sample until `sample` yields a value, it errors, or `deadline` passes.
/// The sample runs once more after expiry so a completion racing the deadline
/// is never misreported as a timeout.
///
/// `poll_limit` is the kernel-test poll budget threaded from the caller's
/// register model (its `Io::wait_poll_limit`): when armed, a wait that has
/// sampled `poll_limit` times without completing returns `timeout` by count
/// instead of burning the wall-clock deadline under the spin executor
/// (#879). Production callers pass `None` and always wait on time; the
/// parameter is ignored outside kernel-test builds.
pub(crate) async fn wait<T, E>(
    engine: Engine,
    deadline: narf_time::Deadline,
    timeout: E,
    _poll_limit: Option<u32>,
    mut sample: impl FnMut() -> Result<Option<T>, E>,
) -> Result<T, E> {
    let generation = GENERATION.load(Ordering::Acquire);
    #[cfg(feature = "kernel-test")]
    let mut polls = _poll_limit;
    loop {
        let expired = deadline.expired();
        // An IRQ during or just after the sample must trigger another
        // sample immediately, even before Tick publishes its waker.
        let seen = SIGNALS[engine as usize].interrupts.load(Ordering::Acquire);
        if let Some(value) = sample()? {
            return Ok(value);
        }
        // Abandoned by a reset/device loss: complete now, with the error.
        if expired || GENERATION.load(Ordering::Acquire) != generation {
            return Err(timeout);
        }
        #[cfg(feature = "kernel-test")]
        if let Some(left) = &mut polls {
            if *left == 0 {
                return Err(timeout);
            }
            *left -= 1;
        }
        Tick {
            engine,
            sleep: narf_time::SleepUntil::new(narf_time::Deadline::after_us(POLL_US).as_instant()),
            seen,
        }
        .await;
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use core::cell::Cell;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn navi22_fence_wait_is_bounded_and_wrap_safe() -> TestResult {
        if !signaled(5, 5) || !signaled(1, u32::MAX) || signaled(4, 5) || signaled(u32::MAX, 1) {
            return TestResult::Fail("fence wrap comparison");
        }
        let calls = Cell::new(0);
        let result = narf_scheduler::block_on_spin(wait(
            Engine::Sdma1,
            narf_time::Deadline::after_ms(5),
            "timeout",
            None,
            || {
                calls.set(calls.get() + 1);
                Ok::<Option<()>, _>(None)
            },
        ));
        if result != Err("timeout") || calls.get() < 2 {
            return TestResult::Fail("fence wait not bounded");
        }
        let seen = Cell::new(0);
        let result = narf_scheduler::block_on_spin(wait(
            Engine::Gfx,
            narf_time::Deadline::after_ms(1000),
            0,
            None,
            || {
                seen.set(seen.get() + 1);
                if seen.get() == 3 {
                    Ok(Some(7))
                } else if seen.get() == 2 {
                    notify(Engine::Gfx);
                    Ok(None)
                } else {
                    Ok(None)
                }
            },
        ));
        let before = interrupts(Engine::Kiq);
        notify_all();
        if result != Ok(7) || interrupts(Engine::Kiq) != before + 1 {
            return TestResult::Fail("fence hook did not resample");
        }
        let failed = narf_scheduler::block_on_spin(wait(
            Engine::Compute,
            narf_time::Deadline::after_ms(1000),
            1,
            None,
            || Err::<Option<()>, _>(9),
        ));
        if failed != Err(9) {
            return TestResult::Fail("fence sample error swallowed");
        }
        // A reset abandons a pending wait well before its deadline.
        let polls = Cell::new(0);
        let abandoned = narf_scheduler::block_on_spin(wait(
            Engine::Sdma0,
            narf_time::Deadline::after_ms(60_000),
            "abandoned",
            None,
            || {
                polls.set(polls.get() + 1);
                if polls.get() == 2 {
                    abandon_all();
                }
                Ok::<Option<()>, _>(None)
            },
        ));
        if abandoned != Err("abandoned") || polls.get() != 2 {
            return TestResult::Fail("reset did not complete abandoned work");
        }
        // An armed poll limit bounds the sample count itself: with a 60 s
        // deadline a never-signalling wait returns by count after the
        // initial sample plus the budgeted polls (#879).
        let capped = Cell::new(0);
        let result = narf_scheduler::block_on_spin(wait(
            Engine::Sdma1,
            narf_time::Deadline::after_ms(60_000),
            "timeout",
            Some(3),
            || {
                capped.set(capped.get() + 1);
                Ok::<Option<()>, _>(None)
            },
        ));
        if result != Err("timeout") || capped.get() != 4 {
            return TestResult::Fail("fence poll limit did not bound samples");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/cp-navi22",
        navi22_fence_wait_is_bounded_and_wrap_safe
    );
}

#[cfg(feature = "kernel-test")]
mod change_tests {
    use super::*;
    use alloc::sync::Arc;
    use core::sync::atomic::AtomicUsize;
    use narf_kernel_test::{kernel_test_in, TestResult};
    struct Counter(AtomicUsize);
    impl alloc::task::Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn rdna2_fence_changes_wake_all_and_cancel_cleanly() -> TestResult {
        let a = Arc::new(Counter(AtomicUsize::new(0)));
        let b = Arc::new(Counter(AtomicUsize::new(0)));
        let wa = Waker::from(a.clone());
        let wb = Waker::from(b.clone());
        let mut ca = Context::from_waker(&wa);
        let mut cb = Context::from_waker(&wb);
        let sequence = change_sequence();
        let deadline = narf_time::monotonic_ns().saturating_add(1_000_000_000);
        let before = CHANGE_WAITERS.lock().active.count_ones();
        let mut fa = alloc::boxed::Box::pin(wait_change(sequence, deadline));
        let mut fb = alloc::boxed::Box::pin(wait_change(sequence, deadline));
        if fa.as_mut().poll(&mut ca).is_ready() || fb.as_mut().poll(&mut cb).is_ready() {
            return TestResult::Fail("fence wait completed without IRQ/deadline");
        }
        notify_all();
        if a.0.load(Ordering::Relaxed) != 1
            || b.0.load(Ordering::Relaxed) != 1
            || fa.as_mut().poll(&mut ca).is_pending()
            || fb.as_mut().poll(&mut cb).is_pending()
        {
            return TestResult::Fail("broadcast must wake each shared waiter once");
        }
        drop(fa);
        drop(fb);
        let sequence = change_sequence();
        notify(Engine::Gfx);
        let mut raced = core::pin::pin!(wait_change(sequence, deadline));
        if raced.as_mut().poll(&mut ca).is_pending() {
            return TestResult::Fail("IRQ between sampling and registration was lost");
        }
        // Cross a wake batch boundary, replace a waker and leave a hole
        // in the first batch by cancelling a still-pending future.
        let sequence = change_sequence();
        let mut pending = core::array::from_fn::<_, 10, _>(|_| {
            alloc::boxed::Box::pin(wait_change(sequence, deadline))
        });
        for waiter in &mut pending {
            if waiter.as_mut().poll(&mut ca).is_ready() {
                return TestResult::Fail("initial batch registration");
            }
        }
        if pending[9].as_mut().poll(&mut cb).is_ready() {
            return TestResult::Fail("changed waker completed a pending wait");
        }
        let [cancelled, rest @ ..] = pending;
        drop(cancelled);
        let count_a = a.0.load(Ordering::Relaxed);
        let count_b = b.0.load(Ordering::Relaxed);
        notify_change();
        if a.0.load(Ordering::Relaxed) != count_a + 8 || b.0.load(Ordering::Relaxed) != count_b + 1
        {
            return TestResult::Fail("sparse broadcast skipped or duplicated a waiter");
        }
        drop(rest);
        if CHANGE_WAITERS.lock().active.count_ones() != before {
            return TestResult::Fail("completed/cancelled fence wait retained a waker");
        }
        // Model a completion just after a stale read. The first poll must
        // re-sample without yielding to the fallback timer.
        let mut first = true;
        let mut irq = core::pin::pin!(wait(
            Engine::Gfx,
            narf_time::Deadline::after_ms(1000),
            (),
            None,
            || {
                if core::mem::take(&mut first) {
                    notify(Engine::Gfx);
                    Ok(None)
                } else {
                    Ok(Some(()))
                }
            },
        ));
        if !matches!(irq.as_mut().poll(&mut ca), Poll::Ready(Ok(()))) {
            return TestResult::Fail("IRQ during sample waited for the poll timer");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/rdna2",
        rdna2_fence_changes_wake_all_and_cancel_cleanly
    );
}
