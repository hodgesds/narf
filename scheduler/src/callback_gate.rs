// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/kernfs/dir.c (kernfs_get_active, kernfs_drain,
// kernfs_break_active_protection), kernel/notifier.c.

//! Taking a callback back: [`CallbackGate`].
//!
//! A driver that takes its callback off a list wants to know that it is not
//! called any more, before it lets go of what the callback works on. Reference
//! counts keep the closure alive for whoever is still in it, but the closure
//! goes on using the device. So Linux waits: `kernfs_drain` for the readers of a
//! sysfs file, `atomic_notifier_chain_unregister` for a grace period.
//!
//! A gate counts the runs of one callback. Closing it lets no new one begin, and
//! waits for those in progress. A caller that may not sleep does not wait, and none
//! waits for a run on its own stack: a callback may take itself off. Linux has separate
//! calls for that (`sysfs_remove_file_self`), and without them hangs.

use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};

use crate::device_lock::{may_run_others, wait_for_holder, HolderMark};

/// No run begins any more.
const CLOSED: u32 = 1 << 31;

/// Counts the runs of one callback for whoever takes it back.
#[derive(Debug)]
pub struct CallbackGate {
    /// The runs in progress, and [`CLOSED`].
    runs: AtomicU32,
    /// Those of them whose stack waits in [`Self::close_and_wait`]. They do not
    /// wait for each other.
    waiting: AtomicU32,
}

/// A run in progress. It is on the stack of the run, which leaves it last.
struct Run {
    gate: *const CallbackGate,
    /// The run that this one is on top of.
    below: *mut Run,
    /// Counted in [`CallbackGate::waiting`].
    waits: AtomicBool,
}

/// The runs on one stack, the last begun first: a field of the task whose stack
/// it is, or of the CPU for the executor's, which never leaves it.
#[derive(Debug)]
pub(crate) struct StackRuns(AtomicPtr<Run>);

static EXECUTOR: [StackRuns; narf_lib::percpu::MAX_CPUS] =
    [const { StackRuns::new() }; narf_lib::percpu::MAX_CPUS];

impl StackRuns {
    pub(crate) const fn new() -> Self {
        Self(AtomicPtr::new(ptr::null_mut()))
    }

    /// The list of the caller's stack, valid for as long as this has a frame on
    /// it.
    fn own() -> NonNull<Self> {
        narf_lib::sync::without_interrupts(|| {
            crate::stackful::current_callback_runs().unwrap_or_else(|| {
                let cpu = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
                NonNull::from(&EXECUTOR[cpu])
            })
        })
    }

    /// The runs of `gate` on this stack, which is the caller's.
    fn of<'a>(&'a self, gate: &'a CallbackGate) -> impl Iterator<Item = &'a Run> {
        let mut next = self.0.load(Ordering::Acquire);
        core::iter::from_fn(move || loop {
            // SAFETY: null, or a run below the caller's frame on this stack.
            let run = unsafe { next.as_ref() }?;
            next = run.below;
            if ptr::eq(run.gate, gate) {
                return Some(run);
            }
        })
    }

    /// The task of this stack ended without coming back to it (a budget kill).
    /// The stack is still there, and nobody runs on it any more.
    pub(crate) fn abandon(&self) {
        let mut next = self.0.swap(ptr::null_mut(), Ordering::AcqRel);
        // SAFETY: null, or a run on the stack, whose frames nobody has left.
        while let Some(run) = unsafe { next.as_ref() } {
            next = run.below;
            // SAFETY: the frame that called the callback has a reference to it.
            unsafe { &*run.gate }.leave(run);
        }
    }
}

impl CallbackGate {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            runs: AtomicU32::new(0),
            waiting: AtomicU32::new(0),
        }
    }

    /// Run the callback, or `None` if the gate is closed. Runs may overlap and
    /// nest, in any context. A run may sleep if its caller may.
    pub fn run<R>(&self, callback: impl FnOnce() -> R) -> Option<R> {
        // Who waits for this run may have to let its task go on.
        let _mark = HolderMark::new();
        self.runs
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |runs| {
                (runs & CLOSED == 0).then_some(runs + 1)
            })
            .ok()?;
        let own = StackRuns::own();
        // SAFETY: of this stack, on which this frame stays until the end.
        let own = unsafe { own.as_ref() };
        let run = Run {
            gate: self,
            below: own.0.load(Ordering::Relaxed),
            waits: AtomicBool::new(false),
        };
        // Whatever interrupts this in between has left the list as it was.
        own.0
            .store(ptr::from_ref(&run).cast_mut(), Ordering::Release);
        let result = callback();
        own.0.store(run.below, Ordering::Release);
        self.leave(&run);
        Some(result)
    }

    fn leave(&self, run: &Run) {
        if run.waits.load(Ordering::Relaxed) {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
        }
        self.runs.fetch_sub(1, Ordering::AcqRel);
    }

    /// Let no run begin any more.
    pub fn close(&self) {
        self.runs.fetch_or(CLOSED, Ordering::AcqRel);
    }

    /// [`Self::close`], and wait until the runs in progress are over. True if
    /// they are, but for those on the caller's own stack.
    ///
    /// It does not wait if the caller may not sleep, or has a lock that a run may
    /// want: a spin lock, a [`DeviceLock`](crate::device_lock::DeviceLock), a
    /// [`SleepingLock`](crate::device_lock::SleepingLock), the rtnl lock. What the
    /// callback owns then has to last until the last run is over, which a
    /// reference count sees to.
    ///
    /// The caller must not have anything else that a run waits for, such as an
    /// async `Mutex`. That is a deadlock, and Linux hangs on it. Here the wait
    /// ends after 30 seconds, with a line on the console.
    #[track_caller]
    pub fn close_and_wait(&self) -> bool {
        self.close();
        let own = StackRuns::own();
        // SAFETY: of this stack, on which this frame stays until the end.
        let own = unsafe { own.as_ref() };
        // The caller's callbacks are not over before this returns
        // (`kernfs_break_active_protection`).
        for run in own.of(self) {
            run.waits.store(true, Ordering::Relaxed);
            self.waiting.fetch_add(1, Ordering::AcqRel);
        }
        let over = || {
            let inside = own.of(self).next().is_some();
            // Runs only become fewer, and each that waits is one of them. So if
            // these are equal, they were at the second load.
            let runs = self.runs.load(Ordering::Acquire) & !CLOSED;
            let waiting = self.waiting.load(Ordering::Acquire);
            runs == if inside { waiting } else { 0 }
        };
        if may_wait() {
            let limit = narf_time::Deadline::after_ms(LIMIT_MS);
            while !over() {
                if limit.expired() {
                    report_stuck(core::panic::Location::caller());
                    break;
                }
                wait_for_holder();
            }
        }
        let over = over();
        for run in own.of(self) {
            if run.waits.swap(false, Ordering::Relaxed) {
                self.waiting.fetch_sub(1, Ordering::AcqRel);
            }
        }
        over
    }
}

/// How long a callback is waited for: longer than any device takes to answer.
const LIMIT_MS: u64 = 30_000;

#[cold]
fn report_stuck(at: &core::panic::Location<'_>) {
    use core::fmt::Write as _;
    let _ = writeln!(
        narf_console::Writer,
        "callback_gate: {at} took a callback back that still runs after {} s",
        LIMIT_MS / 1_000
    );
}

/// Whether [`CallbackGate::close_and_wait`] waits for the callbacks of others if the
/// caller calls it now.
pub fn may_wait() -> bool {
    may_run_others() && narf_arch::interrupts_enabled() && !crate::sleep_pumps::nested_blocked()
}

mod tests {
    use super::*;
    use crate::device_lock::{give_way, DeviceGate};
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Let others run until `flag` is set, or for two seconds.
    fn give_way_until(flag: &AtomicBool) {
        let deadline = narf_time::Deadline::after_ms(2_000);
        while !flag.load(Ordering::Acquire) && !deadline.expired() {
            give_way();
        }
    }

    /// The callback is taken back once nobody is in it any more, whichever kind of
    /// stack the wait is on. The device was let go under the callback.
    fn smoke_callback_gate_waits_for_the_run() -> TestResult {
        static GATE: [CallbackGate; 2] = [const { CallbackGate::new() }; 2];
        static INSIDE: AtomicBool = AtomicBool::new(false);
        static CLOSING: AtomicBool = AtomicBool::new(false);
        static OVER: AtomicBool = AtomicBool::new(false);
        static SEEN: AtomicU32 = AtomicU32::new(0);
        async fn runner(gate: &'static CallbackGate) {
            gate.run(|| {
                INSIDE.store(true, Ordering::Release);
                give_way_until(&CLOSING);
                for _ in 0..3 {
                    give_way();
                }
                OVER.store(true, Ordering::Release);
            });
        }
        async fn closer(gate: &'static CallbackGate) {
            while !INSIDE.load(Ordering::Acquire) {
                crate::yield_now().await;
            }
            CLOSING.store(true, Ordering::Release);
            let over = gate.close_and_wait();
            let seen = match (over, OVER.load(Ordering::Acquire)) {
                (true, true) => 1,
                (false, _) => 2,
                (true, false) => 3,
            };
            SEEN.store(seen, Ordering::Release);
        }
        let _on = crate::tests::InterruptsOn::new();
        for (gate, stackful) in GATE.iter().zip([false, true]) {
            INSIDE.store(false, Ordering::Release);
            CLOSING.store(false, Ordering::Release);
            OVER.store(false, Ordering::Release);
            SEEN.store(0, Ordering::Release);
            gate.runs.store(0, Ordering::Release);
            crate::__reset_queues_for_test();
            crate::spawn_stackful(runner(gate));
            if stackful {
                crate::spawn_stackful(closer(gate));
            } else {
                crate::spawn(closer(gate));
            }
            crate::run_until_empty();
            match SEEN.load(Ordering::Acquire) {
                1 => {}
                0 => return TestResult::Fail("the callback was not taken back"),
                2 => return TestResult::Fail("a caller that may sleep did not wait"),
                _ => return TestResult::Fail("the callback still ran when it was taken back"),
            }
            if gate.run(|| ()).is_some() {
                return TestResult::Fail("a callback that was taken back was called");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/callback_gate",
        smoke_callback_gate_waits_for_the_run
    );

    /// The task that is in the callback goes on also if another one is ready beside it that
    /// used the CPU less, and so comes first. That one cannot run while a plain task waits on
    /// the executor's stack.
    fn smoke_callback_gate_waits_beside_a_ready_task() -> TestResult {
        static GATE: CallbackGate = CallbackGate::new();
        static INSIDE: AtomicBool = AtomicBool::new(false);
        static CLOSING: AtomicBool = AtomicBool::new(false);
        static BESIDE: AtomicU32 = AtomicU32::new(0);
        static SEEN: AtomicU32 = AtomicU32::new(0);
        INSIDE.store(false, Ordering::Release);
        CLOSING.store(false, Ordering::Release);
        BESIDE.store(0, Ordering::Release);
        SEEN.store(0, Ordering::Release);
        GATE.runs.store(0, Ordering::Release);
        let _on = crate::tests::InterruptsOn::new();
        crate::__reset_queues_for_test();
        crate::spawn_stackful(async {
            GATE.run(|| {
                let used = narf_time::Deadline::after_ms(20);
                while !used.expired() {
                    core::hint::spin_loop();
                }
                INSIDE.store(true, Ordering::Release);
                give_way_until(&CLOSING);
                give_way();
            });
        });
        crate::spawn(async {
            while !INSIDE.load(Ordering::Acquire) {
                crate::yield_now().await;
            }
            for _ in 0..2 {
                crate::spawn(async {
                    BESIDE.fetch_add(1, Ordering::AcqRel);
                });
            }
            CLOSING.store(true, Ordering::Release);
            let started = narf_time::Deadline::after_ms(LIMIT_MS / 2);
            let over = GATE.close_and_wait();
            SEEN.store(
                if over && !started.expired() { 1 } else { 2 },
                Ordering::Release,
            );
        });
        crate::run_until_empty();
        if SEEN.load(Ordering::Acquire) != 1 {
            return TestResult::Fail("the task in the callback did not get the CPU");
        }
        // They may be on another CPU.
        let deadline = narf_time::Deadline::after_ms(2_000);
        while BESIDE.load(Ordering::Acquire) != 2 && !deadline.expired() {
            core::hint::spin_loop();
        }
        if BESIDE.load(Ordering::Acquire) != 2 {
            return TestResult::Fail("a task that was put back did not run at all");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/callback_gate",
        smoke_callback_gate_waits_beside_a_ready_task
    );

    /// A callback may take itself back, also two runs of it at a time, and does
    /// not wait for itself. The other run is over before one of them goes on.
    fn smoke_callback_gate_closed_from_inside() -> TestResult {
        static GATE: CallbackGate = CallbackGate::new();
        static CLOSING: AtomicU32 = AtomicU32::new(0);
        static OVER: AtomicU32 = AtomicU32::new(0);
        async fn run() {
            GATE.run(|| {
                CLOSING.fetch_add(1, Ordering::AcqRel);
                let deadline = narf_time::Deadline::after_ms(2_000);
                while CLOSING.load(Ordering::Acquire) != 2 && !deadline.expired() {
                    give_way();
                }
                if GATE.close_and_wait() {
                    OVER.fetch_add(1, Ordering::AcqRel);
                }
            });
        }
        CLOSING.store(0, Ordering::Release);
        OVER.store(0, Ordering::Release);
        GATE.runs.store(0, Ordering::Release);
        crate::__reset_queues_for_test();
        crate::spawn_stackful(run());
        crate::spawn_stackful(run());
        crate::run_until_empty();
        if OVER.load(Ordering::Acquire) != 2 {
            return TestResult::Fail("a callback could not take itself back");
        }
        if GATE.runs.load(Ordering::Acquire) != CLOSED || GATE.waiting.load(Ordering::Acquire) != 0
        {
            return TestResult::Fail("a run is still counted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/callback_gate",
        smoke_callback_gate_closed_from_inside
    );

    /// With a lock held that the callback may want nobody waits, and no new run
    /// begins.
    fn smoke_callback_gate_does_not_wait_under_a_lock() -> TestResult {
        static GATE: CallbackGate = CallbackGate::new();
        static LOCK: DeviceGate = DeviceGate::new(());
        static INSIDE: AtomicBool = AtomicBool::new(false);
        static CLOSED_IT: AtomicBool = AtomicBool::new(false);
        static WAITED: AtomicBool = AtomicBool::new(false);
        static WANTED: AtomicBool = AtomicBool::new(false);
        INSIDE.store(false, Ordering::Release);
        CLOSED_IT.store(false, Ordering::Release);
        WAITED.store(false, Ordering::Release);
        WANTED.store(false, Ordering::Release);
        GATE.runs.store(0, Ordering::Release);
        crate::__reset_queues_for_test();
        crate::spawn_stackful(async {
            GATE.run(|| {
                INSIDE.store(true, Ordering::Release);
                give_way_until(&CLOSED_IT);
                drop(LOCK.lock());
                WANTED.store(true, Ordering::Release);
            });
        });
        crate::spawn(async {
            while !INSIDE.load(Ordering::Acquire) {
                crate::yield_now().await;
            }
            let guard = LOCK.lock();
            WAITED.store(GATE.close_and_wait(), Ordering::Release);
            drop(guard);
            CLOSED_IT.store(true, Ordering::Release);
        });
        crate::run_until_empty();
        if !CLOSED_IT.load(Ordering::Acquire) || !WANTED.load(Ordering::Acquire) {
            return TestResult::Fail("the callback and who took it back waited for each other");
        }
        if WAITED.load(Ordering::Acquire) {
            return TestResult::Fail("the callback counted as over while it ran");
        }
        if GATE.run(|| ()).is_some() {
            return TestResult::Fail("a callback that was taken back was called");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/callback_gate",
        smoke_callback_gate_does_not_wait_under_a_lock
    );

    /// A task that is killed while it sleeps in a callback never comes back from
    /// it, and nobody waits for that.
    fn smoke_callback_gate_run_of_a_killed_task() -> TestResult {
        static GATE: CallbackGate = CallbackGate::new();
        GATE.runs.store(0, Ordering::Release);
        let mut task = alloc::boxed::Box::pin(crate::stackful::StackfulAdapter::new(async {
            GATE.run(|| {
                crate::cooperative_yield();
            });
        }));
        let mut ctx = Context::from_waker(Waker::noop());
        if task.as_mut().poll(&mut ctx) == Poll::Ready(()) {
            return TestResult::Skip("tasks have no stack of their own here");
        }
        let inside = GATE.runs.load(Ordering::Acquire);
        drop(task);
        let left = GATE.runs.load(Ordering::Acquire);
        if inside != 1 {
            return TestResult::Fail("the run was not counted");
        }
        if left != 0 {
            return TestResult::Fail("the run of a killed task counts for ever");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/callback_gate",
        smoke_callback_gate_run_of_a_killed_task
    );
}
