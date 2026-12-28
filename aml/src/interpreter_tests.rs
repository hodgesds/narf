// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The interpreter lock, the mutex of a Serialized method, the sync levels
//! and the moment a Notify handler runs.

use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{begin_method, creates_names, enter, entered, leave, try_begin, unlocked};
use super::{Attempt, MethodRun, INTERPRETER, METHODS, SERIALIZED, WAITERS};
use crate::sync::ExecutionOwner;
use crate::{AmlError, Value};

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

/// Give the interpreter to `owner`, which runs nowhere.
fn hold_for(owner: ExecutionOwner) -> bool {
    let mut interpreter = INTERPRETER.lock();
    if interpreter.owner.is_some() {
        return false;
    }
    interpreter.owner = Some(owner);
    interpreter.depth = 1;
    true
}

fn interpreter_contention_has_a_transient_error() -> TestResult {
    let other = ExecutionOwner::Task(u64::MAX - 30);
    if !hold_for(other) {
        return TestResult::Fail("interpreter busy at fixture start");
    }
    let result = super::wait_to_enter_until(
        crate::sync::execution_owner(),
        1,
        narf_time::Deadline::after_ms(0),
    );
    leave(other, 1);
    if result != Err(AmlError::InterpreterTimeout) {
        return TestResult::Fail("contention was classified as a firmware execution failure");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml/interpreter",
    interpreter_contention_has_a_transient_error
);

/// `Method (\NAME, 0, flags) { body }`, short enough for a one-byte length.
fn method(name: &[u8; 4], flags: u8, body: &[u8]) -> Vec<u8> {
    let mut aml = alloc::vec![0x14, (7 + body.len()) as u8, b'\\'];
    aml.extend_from_slice(name);
    aml.push(flags);
    aml.extend_from_slice(body);
    aml
}

/// A task that wants to evaluate while another one does sleeps, and goes on
/// when that one is done (`acpi_ut_acquire_mutex(ACPI_MTX_INTERPRETER)`).
fn a_second_evaluation_sleeps_until_the_first_is_done() -> TestResult {
    static RESULT: AtomicU64 = AtomicU64::new(0);
    const FAILED: u64 = 1;
    const VALUE: u64 = 0x2A;

    if !on_boot_cpu_outside_tasks() {
        return TestResult::Skip("must run on the boot CPU outside any task");
    }
    let other = ExecutionOwner::Task(u64::MAX - 10);
    if !hold_for(other) {
        return TestResult::Fail("the interpreter is held at test start");
    }
    RESULT.store(0, Ordering::Release);
    narf_scheduler::spawn_stackful(async {
        // The harness masks interrupts; a kernel task runs with them on.
        // SAFETY: a task on its own stack holding no lock. The switch back to
        // the harness restores the harness's own mask.
        unsafe { narf_arch::enable_interrupts() };
        let result = match crate::eval::decode_value(&[0x0A, VALUE as u8]) {
            Ok(Value::Integer(value)) => value,
            _ => FAILED,
        };
        RESULT.store(result, Ordering::Release);
    });
    let asleep = poll_until(|| WAITERS.waiter_count() != 0);
    let early = RESULT.load(Ordering::Acquire);
    leave(other, 1);
    let finished = poll_until(|| RESULT.load(Ordering::Acquire) != 0);
    if !asleep || early != 0 {
        return TestResult::Fail("a second evaluation did not wait for the first");
    }
    if !finished || RESULT.load(Ordering::Acquire) != VALUE {
        return TestResult::Fail("the waiting evaluation did not run after the first");
    }
    if INTERPRETER.lock().owner.is_some() || WAITERS.waiter_count() != 0 {
        return TestResult::Fail("the evaluation left the interpreter or its queue in use");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml/interpreter",
    a_second_evaluation_sleeps_until_the_first_is_done
);

/// A call out of the interpreter releases every level and may evaluate AML
/// itself; afterwards the caller has its levels back. The owner keeps its CPU
/// only while it holds the lock.
fn a_call_out_releases_the_interpreter() -> TestResult {
    let depth = narf_scheduler::preempt_count();
    let (Ok(outer), Ok(inner)) = (enter(), enter()) else {
        return TestResult::Fail("the interpreter is held at test start");
    };
    let held = entered() && narf_scheduler::preempt_count() == depth + 1;
    let called = unlocked(|| {
        let released = !entered() && narf_scheduler::preempt_count() == depth;
        let evaluated = crate::eval::decode_value(&[0x01]) == Ok(Value::Integer(1));
        released && evaluated && !entered()
    });
    let back = entered() && INTERPRETER.lock().depth == 2;
    drop(inner);
    let still = entered();
    drop(outer);
    if !held || called != Ok(true) {
        return TestResult::Fail("a call out must run with the interpreter released");
    }
    if !back || !still || entered() || narf_scheduler::preempt_count() != depth {
        return TestResult::Fail("the interpreter's levels were not restored after a call out");
    }
    TestResult::Pass
}
kernel_test_in!("aml/interpreter", a_call_out_releases_the_interpreter);

/// The mutex of a Serialized method: the owner may call the method again,
/// another task may not, and one that is polled on top of the owner is let in
/// because the owner cannot go on before it.
fn a_method_mutex_admits_its_owner_only() -> TestResult {
    const PATH: &str = "\\_NARF_METHOD_MUTEX";
    let a = ExecutionOwner::Task(u64::MAX - 11);
    let b = ExecutionOwner::Task(u64::MAX - 12);
    let run = |owner| MethodRun {
        path: PATH,
        owner: Some(owner),
    };
    let first = try_begin(PATH, a, 0, Some(7));
    let again = try_begin(PATH, a, 0, Some(7));
    let other = (
        try_begin(PATH, b, 0, None),
        try_begin(PATH, b, 0, Some(6)),
        try_begin(PATH, b, 0, Some(7)),
    );
    drop(run(a));
    let after_one = try_begin(PATH, b, 0, None);
    // Not b's to give back.
    drop(run(b));
    let after_foreign = try_begin(PATH, b, 0, None);
    drop(run(a));
    let free = try_begin(PATH, b, 0, None);
    drop(run(b));
    let left = METHODS.lock().iter().any(|m| m.path == PATH);
    if first != Some(Attempt::First) || again != Some(Attempt::Again) {
        return TestResult::Fail("the owner must enter its method and may enter it again");
    }
    if other != (None, None, Some(Attempt::Below)) {
        return TestResult::Fail("only a task on the owner's stack may pass the method mutex");
    }
    if after_one.is_some() || after_foreign.is_some() || free != Some(Attempt::First) || left {
        return TestResult::Fail("the method mutex is free once its owner left every call");
    }
    TestResult::Pass
}
kernel_test_in!("aml/interpreter", a_method_mutex_admits_its_owner_only);

/// A task that finds a Serialized method running sleeps until it returns.
fn a_serialized_method_makes_the_second_caller_wait() -> TestResult {
    static RESULT: AtomicU64 = AtomicU64::new(0);
    const PATH: &str = "\\_NARF_METHOD_WAIT";

    if !on_boot_cpu_outside_tasks() {
        return TestResult::Skip("must run on the boot CPU outside any task");
    }
    let other = ExecutionOwner::Task(u64::MAX - 13);
    if try_begin(PATH, other, 0, None) != Some(Attempt::First) {
        return TestResult::Fail("the method runs at test start");
    }
    RESULT.store(0, Ordering::Release);
    narf_scheduler::spawn_stackful(async {
        // SAFETY: as in `a_second_evaluation_sleeps_until_the_first_is_done`.
        unsafe { narf_arch::enable_interrupts() };
        let ran = begin_method(PATH, SERIALIZED, &[], false).is_ok();
        RESULT.store(if ran { 1 } else { 2 }, Ordering::Release);
    });
    let early = poll_until(|| RESULT.load(Ordering::Acquire) != 0);
    drop(MethodRun {
        path: PATH,
        owner: Some(other),
    });
    let finished = poll_until(|| RESULT.load(Ordering::Acquire) != 0);
    if early {
        return TestResult::Fail("a Serialized method ran twice at once");
    }
    if !finished || RESULT.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("the second caller did not run after the first");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml/interpreter",
    a_serialized_method_makes_the_second_caller_wait
);

/// `acpi_ds_detect_named_opcodes`: operators that create a named object make
/// the method serialized; the same bytes as data do not.
fn methods_that_create_objects_are_serialized() -> TestResult {
    let creating: [&[u8]; 6] = [
        // Name (ABCD, Zero)
        b"\x08ABCD\x00",
        // Store (One, Local0), CreateDWordField (Arg3, Zero, CDW1)
        b"\x70\x01\x60\x8A\x6B\x00CDW1",
        // If (One) { CreateField (Local0, 0, 8, FLD0) }
        b"\xA0\x0C\x01\x5B\x13\x60\x00\x0A\x08FLD0",
        // Acquire (\MTX0, 0xFFFF), Name (ABCD, One)
        b"\x5B\x23\\MTX0\xFF\xFF\x08ABCD\x01",
        // Buffer (2) { 0x08, 0x5B }, then OperationRegion
        b"\x11\x05\x0A\x02\x08\x5B\x5B\x80REGN\x00\x00\x01",
        // A call of a two-segment name, then SharedMutex
        b"\x5C\x2E_SB_FOO_\x5B\x01MTX1\x00",
    ];
    let plain: [&[u8]; 6] = [
        b"",
        // Return (0x08)
        b"\xA4\x0A\x08",
        // Store (0x5B135B13, Local0)
        b"\x70\x0C\x13\x5B\x13\x5B\x60",
        // Return ("\x08\x14")
        b"\xA4\x0D\x08\x14\x00",
        // Acquire (MTX0, 0x0808), Sleep (8), Release (MTX0)
        b"\x5B\x23MTX0\x08\x08\x5B\x22\x0A\x08\x5B\x27MTX0",
        // Return (Buffer (2) { 0x08, 0x14 })
        b"\xA4\x11\x05\x0A\x02\x08\x14",
    ];
    if !creating.iter().all(|body| creates_names(body)) {
        return TestResult::Fail("a method that creates an object was not serialized");
    }
    if plain.iter().any(|body| creates_names(body)) {
        return TestResult::Fail("a method that creates nothing was serialized");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml/interpreter",
    methods_that_create_objects_are_serialized
);

/// exmutex.c and dsmethod.c: Mutexes and Serialized methods are taken in the
/// order of their sync levels, and Mutexes given back in reverse.
fn sync_levels_order_mutexes_and_methods() -> TestResult {
    // SAFETY: serialized scoped namespace fixture; no regions or firmware IO.
    let _namespace = unsafe { crate::__test_namespace_scope() };
    let acquire = |name: &[u8; 4]| {
        let mut aml = alloc::vec![0x5B, 0x23, b'\\'];
        aml.extend_from_slice(name);
        aml.extend_from_slice(&[0, 0]);
        aml
    };
    let release = |name: &[u8; 4]| {
        let mut aml = alloc::vec![0x5B, 0x27, b'\\'];
        aml.extend_from_slice(name);
        aml
    };
    let (low, high) = (b"ILM1", b"ILM2");
    let mut aml = Vec::new();
    for (name, level) in [(low, 1u8), (high, 2u8)] {
        aml.extend_from_slice(&[0x5B, 0x01, b'\\']);
        aml.extend_from_slice(name);
        aml.push(level);
    }
    let in_order = [acquire(low), acquire(high), release(high), release(low)].concat();
    aml.extend(method(b"ILOK", 0, &in_order));
    aml.extend(method(b"ILAQ", 0, &[acquire(high), acquire(low)].concat()));
    let early = [acquire(low), acquire(high), release(low)].concat();
    aml.extend(method(b"ILRL", 0, &early));
    // Serialized, level 2: the lower SharedMutex is out of order, the other is not.
    aml.extend(method(b"ILS2", SERIALIZED | (2 << 4), &acquire(high)));
    aml.extend(method(b"ILS1", SERIALIZED | (2 << 4), &acquire(low)));
    // A caller above the method's level.
    aml.extend(method(b"ILM_", SERIALIZED | (1 << 4), &[0xA3]));
    let mut call = acquire(high);
    call.extend_from_slice(b"\\ILM_");
    aml.extend(method(b"ILCL", 0, &call));
    if crate::__parse_body_for_test(&aml, "\\").is_err() {
        return TestResult::Fail("the fixture did not parse");
    }
    let run = |path| crate::eval::evaluate_method(path, &[]).map(|_| ());
    for path in ["\\ILOK", "\\ILS2", "\\ILM"] {
        if run(path).is_err() {
            return TestResult::Fail("an ordered use of the sync levels was refused");
        }
    }
    for path in ["\\ILAQ", "\\ILRL", "\\ILS1", "\\ILCL"] {
        if run(path) != Err(AmlError::MutexOrder) {
            return TestResult::Fail("a use against the sync levels must abort the method");
        }
    }
    // Every aborted method gave its Mutexes back.
    if run("\\ILOK").is_err() {
        return TestResult::Fail("an aborted method kept a SharedMutex");
    }
    TestResult::Pass
}
kernel_test_in!("aml/interpreter", sync_levels_order_mutexes_and_methods);

/// evmisc.c: a Notify handler runs outside the method that notifies, so it
/// sees what the method did after the Notify and may evaluate AML.
fn notify_handlers_run_after_the_method() -> TestResult {
    static SEEN: AtomicU64 = AtomicU64::new(0);

    fn handler(target: &str, value: u64) {
        let stored = match crate::eval::evaluate_object("\\INVL", &[]) {
            Ok(Value::Integer(stored)) => stored,
            _ => return,
        };
        if target == "\\INTF" && value == 0x80 && !entered() {
            SEEN.fetch_add(stored, Ordering::AcqRel);
        }
    }

    // SAFETY: serialized scoped namespace fixture; no regions or firmware IO.
    let _namespace = unsafe { crate::__test_namespace_scope() };
    let mut aml = Vec::from(*b"\x08\\INVL\x00\x08\\INTF\x00");
    // Notify (\INTF, 0x80), Store (7, \INVL)
    aml.extend(method(b"INMT", 0, b"\x86\\INTF\x0A\x80\x70\x0A\x07\\INVL"));
    if crate::__parse_body_for_test(&aml, "\\").is_err() {
        return TestResult::Fail("the fixture did not parse");
    }
    SEEN.store(0, Ordering::Release);
    let target = String::from("\\INTF");
    crate::sync::register_notify_handler(&target, handler);
    let result = crate::eval::evaluate_method("\\INMT", &[]);
    crate::sync::unregister_notify_handler(&target, handler);
    if result.is_err() {
        return TestResult::Fail("the notifying method failed");
    }
    if SEEN.load(Ordering::Acquire) != 7 {
        return TestResult::Fail("the handler must run once, after the method returned");
    }
    TestResult::Pass
}
kernel_test_in!("aml/interpreter", notify_handlers_run_after_the_method);
