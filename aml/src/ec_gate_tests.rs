// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The EC transaction mutex: who sleeps, who keeps the CPU, and for how long.

use core::sync::atomic::{AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{acquire_ec_txn_gate, acquire_within, try_acquire_ec_txn_gate};
use super::{HELD, RELEASED, WAITERS};

/// Rounds of the boot CPU's executor a spawned task gets.
const ROUNDS: usize = 64;

/// Where a test can poll the tasks it spawns: they run on the boot CPU.
fn on_boot_cpu_outside_tasks() -> bool {
    narf_lib::percpu::current_cpu() == narf_scheduler::affinity::CpuId::BOOT.0 as usize
        && narf_scheduler::current_task_id() == narf_scheduler::TaskId::NONE
}

/// Poll this CPU's tasks until `done`, for at most [`ROUNDS`] rounds.
fn poll_until(done: impl Fn() -> bool) -> bool {
    for _ in 0..ROUNDS {
        if done() {
            return true;
        }
        narf_scheduler::poll_one_round();
    }
    done()
}

/// A task with a stack of its own that finds the mutex taken sleeps: its CPU
/// goes on, and the release wakes it (`mutex_lock(&ec->mutex)`).
fn ec_gate_waiter_sleeps_until_release() -> TestResult {
    const WAITING: u32 = 0;
    const ACQUIRED: u32 = 1;
    const TIMED_OUT: u32 = 2;
    static STATE: AtomicU32 = AtomicU32::new(WAITING);

    if !on_boot_cpu_outside_tasks() {
        return TestResult::Skip("must run on the boot CPU outside any task");
    }
    if HELD.swap(true, Ordering::AcqRel) {
        return TestResult::Fail("EC transaction mutex held at test start");
    }
    STATE.store(WAITING, Ordering::Release);
    let task = async {
        // The harness masks interrupts; a kernel task runs with them on.
        // SAFETY: a task on its own stack holding no lock. The switch back to
        // the harness restores the harness's own mask.
        unsafe { narf_arch::enable_interrupts() };
        let state = match acquire_ec_txn_gate() {
            Ok(_gate) => ACQUIRED,
            Err(_) => TIMED_OUT,
        };
        STATE.store(state, Ordering::Release);
    };
    // Here and nowhere else: another CPU would take it away from the rounds.
    narf_scheduler::spawn_stackful_pinned(task, narf_scheduler::affinity::CpuId::BOOT.0);
    let asleep = poll_until(|| WAITERS.waiter_count() == 1);
    let state = STATE.load(Ordering::Acquire);
    HELD.store(false, Ordering::Release);
    WAITERS.wake(RELEASED);
    let finished = poll_until(|| STATE.load(Ordering::Acquire) != WAITING);
    if !asleep || state != WAITING {
        return TestResult::Fail("a waiter with its own stack did not sleep for the EC mutex");
    }
    if !finished || STATE.load(Ordering::Acquire) != ACQUIRED {
        return TestResult::Fail("the release did not hand the EC mutex to its waiter");
    }
    if WAITERS.waiter_count() != 0 || HELD.load(Ordering::Acquire) {
        return TestResult::Fail("the waiter left the EC mutex or its queue in use");
    }
    TestResult::Pass
}
kernel_test_in!("aml/ec-gate", ec_gate_waiter_sleeps_until_release);

/// A checked access to an EC field waits for the transaction of another task
/// too: a power resource must not fail to turn on because the EC was busy.
#[cfg(target_arch = "x86_64")]
fn checked_field_access_waits_for_the_ec() -> TestResult {
    const WAITING: u32 = 0;
    const TIMED_OUT: u32 = 1;
    const DONE: u32 = 2;
    static STATE: AtomicU32 = AtomicU32::new(WAITING);
    /// Device (ZEC0) { OperationRegion (REGN, EmbeddedControl, 0, 1)
    /// Field (REGN, ByteAcc) { BITS, 8 } }
    const BODY: &[u8] = &[
        0x5b, 0x82, 0x1b, b'Z', b'E', b'C', b'0', 0x5b, 0x80, b'R', b'E', b'G', b'N', 3, 0, 1,
        0x5b, 0x81, 0x0b, b'R', b'E', b'G', b'N', 1, b'B', b'I', b'T', b'S', 8,
    ];

    if !on_boot_cpu_outside_tasks() {
        return TestResult::Skip("must run on the boot CPU outside any task");
    }
    if crate::oregion::ec_ports().is_some() {
        return TestResult::Skip("the access would reach this machine's EC");
    }
    // SAFETY: a serialized smoke; nothing else it polls evaluates AML.
    let _namespace = unsafe { crate::__test_namespace_scope() };
    if crate::__parse_body_for_test(BODY, "\\").is_err() {
        return TestResult::Fail("the EC field fixture does not parse");
    }
    if HELD.swap(true, Ordering::AcqRel) {
        return TestResult::Fail("EC transaction mutex held at test start");
    }
    STATE.store(WAITING, Ordering::Release);
    let task = async {
        // SAFETY: as in `ec_gate_waiter_sleeps_until_release`.
        unsafe { narf_arch::enable_interrupts() };
        let state = match crate::oregion::read_field_checked("\\ZEC0.BITS") {
            Err(crate::oregion::FieldAccessError::Timeout) => TIMED_OUT,
            _ => DONE,
        };
        STATE.store(state, Ordering::Release);
    };
    narf_scheduler::spawn_stackful_pinned(task, narf_scheduler::affinity::CpuId::BOOT.0);
    let asleep = poll_until(|| WAITERS.waiter_count() == 1);
    let state = STATE.load(Ordering::Acquire);
    HELD.store(false, Ordering::Release);
    WAITERS.wake(RELEASED);
    let finished = poll_until(|| STATE.load(Ordering::Acquire) != WAITING);
    if !asleep || state != WAITING {
        return TestResult::Fail("a checked EC access did not wait for the EC mutex");
    }
    if !finished || STATE.load(Ordering::Acquire) != DONE {
        return TestResult::Fail("the checked EC access did not go on after the release");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("aml/ec-gate", checked_field_access_waits_for_the_ec);

/// A holder is neither preempted nor has another task polled on top of its
/// waits, since a waiter on its CPU may only be able to spin.
fn ec_gate_holder_keeps_its_cpu() -> TestResult {
    use narf_scheduler::{preempt_count, sleep_pumps::nested_blocked};

    let depth = preempt_count();
    let blocked = nested_blocked();
    let Some(gate) = try_acquire_ec_txn_gate() else {
        return TestResult::Fail("EC transaction mutex held at test start");
    };
    let held = (preempt_count(), nested_blocked());
    let refused = try_acquire_ec_txn_gate().is_none() && preempt_count() == held.0;
    drop(gate);
    if held != (depth + 1, true) {
        return TestResult::Fail("the EC mutex holder can lose its CPU");
    }
    if !refused {
        return TestResult::Fail("a refused attempt kept preemption disabled");
    }
    if (preempt_count(), nested_blocked()) != (depth, blocked) {
        return TestResult::Fail("the EC mutex release did not give the CPU back");
    }
    TestResult::Pass
}
kernel_test_in!("aml/ec-gate", ec_gate_holder_keeps_its_cpu);

/// A caller that cannot sleep gives up at its deadline.
fn ec_gate_wait_ends_at_its_deadline() -> TestResult {
    if HELD.swap(true, Ordering::AcqRel) {
        return TestResult::Fail("EC transaction mutex held at test start");
    }
    let refused = acquire_within(5).is_err();
    HELD.store(false, Ordering::Release);
    if !refused {
        return TestResult::Fail("a held EC mutex was acquired");
    }
    if acquire_within(5).is_err() {
        return TestResult::Fail("a free EC mutex was refused");
    }
    TestResult::Pass
}
kernel_test_in!("aml/ec-gate", ec_gate_wait_ends_at_its_deadline);

/// A plain kernel task waiting for something a task of its own CPU holds lets
/// that task run, instead of spinning until its timeout.
fn plain_waiter_runs_the_holder_on_its_cpu() -> TestResult {
    const PENDING: u32 = 0;
    const RELEASED_IN_WAIT: u32 = 1;
    const NEVER_RELEASED: u32 = 2;
    static HOLDER_DONE: AtomicU32 = AtomicU32::new(0);
    static STATE: AtomicU32 = AtomicU32::new(PENDING);

    if !on_boot_cpu_outside_tasks() {
        return TestResult::Skip("must run on the boot CPU outside any task");
    }
    HOLDER_DONE.store(0, Ordering::Release);
    STATE.store(PENDING, Ordering::Release);
    narf_scheduler::spawn(async {
        // Queued behind this poll: only a nested round can run it in here.
        narf_scheduler::spawn(async { HOLDER_DONE.store(1, Ordering::Release) });
        let masked = !narf_arch::interrupts_enabled();
        // SAFETY: a plain task's poll holding no lock; masked again below.
        unsafe { narf_arch::enable_interrupts() };
        for _ in 0..ROUNDS {
            if HOLDER_DONE.load(Ordering::Acquire) != 0 {
                break;
            }
            crate::sync::contention_yield();
        }
        if masked {
            // SAFETY: restores the harness's mask.
            unsafe { narf_arch::disable_interrupts() };
        }
        let state = if HOLDER_DONE.load(Ordering::Acquire) != 0 {
            RELEASED_IN_WAIT
        } else {
            NEVER_RELEASED
        };
        STATE.store(state, Ordering::Release);
    });
    poll_until(|| STATE.load(Ordering::Acquire) != PENDING);
    match STATE.load(Ordering::Acquire) {
        RELEASED_IN_WAIT => TestResult::Pass,
        PENDING => TestResult::Fail("the waiting task never ran"),
        _ => TestResult::Fail("a plain task's wait never let its CPU's other tasks run"),
    }
}
kernel_test_in!("aml/ec-gate", plain_waiter_runs_the_holder_on_its_cpu);

/// A plain task that holds an AML mutex, or is loading a table, polls no other
/// task on top of itself while it waits for something else: that one may want
/// what it holds, and could not let it go on.
fn plain_holder_polls_no_other_task() -> TestResult {
    const PENDING: u32 = 0;
    const KEPT_ALONE: u32 = 1;
    const POLLED_UNDER_MUTEX: u32 = 2;
    const POLLED_UNDER_LOAD: u32 = 3;
    const NOT_POLLED_AFTER: u32 = 4;
    const NO_LOCK: u32 = 5;
    static OTHER_RAN: AtomicU32 = AtomicU32::new(0);
    static STATE: AtomicU32 = AtomicU32::new(PENDING);

    if !on_boot_cpu_outside_tasks() {
        return TestResult::Skip("must run on the boot CPU outside any task");
    }
    let fixture = crate::sync::SyncFixture::mutex("\\_NARF_SYNC_NESTING");
    OTHER_RAN.store(0, Ordering::Release);
    STATE.store(PENDING, Ordering::Release);
    narf_scheduler::spawn(async {
        let path = "\\_NARF_SYNC_NESTING";
        // Queued behind this poll: only a nested round can run it in here.
        narf_scheduler::spawn(async { OTHER_RAN.store(1, Ordering::Release) });
        let masked = !narf_arch::interrupts_enabled();
        // SAFETY: a plain task's poll holding no lock; masked again below.
        unsafe { narf_arch::enable_interrupts() };
        let polled = || {
            for _ in 0..ROUNDS {
                crate::sync::contention_yield();
            }
            OTHER_RAN.load(Ordering::Acquire) != 0
        };
        let state = if crate::sync::acquire(path, 0) != Ok(true) {
            NO_LOCK
        } else {
            let under_mutex = polled();
            let _ = crate::sync::release(path);
            let load = crate::table_load::serialize();
            let under_load = polled();
            let loading = load.is_ok();
            drop(load);
            if under_mutex {
                POLLED_UNDER_MUTEX
            } else if !loading {
                NO_LOCK
            } else if under_load {
                POLLED_UNDER_LOAD
            } else if !polled() {
                NOT_POLLED_AFTER
            } else {
                KEPT_ALONE
            }
        };
        if masked {
            // SAFETY: restores the harness's mask.
            unsafe { narf_arch::disable_interrupts() };
        }
        STATE.store(state, Ordering::Release);
    });
    poll_until(|| STATE.load(Ordering::Acquire) != PENDING);
    drop(fixture);
    match STATE.load(Ordering::Acquire) {
        KEPT_ALONE => TestResult::Pass,
        PENDING => TestResult::Fail("the holding task never ran"),
        POLLED_UNDER_MUTEX => TestResult::Fail("a mutex holder polled another task on top of it"),
        POLLED_UNDER_LOAD => TestResult::Fail("a table load polled another task on top of it"),
        NOT_POLLED_AFTER => TestResult::Fail("after the release the other task never ran"),
        _ => TestResult::Fail("the fixture's mutex or the table-load serial was not free"),
    }
}
kernel_test_in!("aml/ec-gate", plain_holder_polls_no_other_task);
