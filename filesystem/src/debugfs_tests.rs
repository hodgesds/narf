// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! debugfs `sched/` knob suite.
//!
//! Drives the [`crate::debugfs::DebugFs`] `FsInstance`/`DirOps`/`FileOps`
//! surface directly (no VFS): the `wake_next` / `wake_preempt` feature flags
//! and the `policy` selector round-trip through write→state→read, and the
//! read-only reflectors (`quantum_unit`, `steal_strategy`, `classes`)
//! render a value yet reject writes.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::{debugfs::DebugFs, FileOps, FsError, FsInstance};

// The debugfs futures are always immediately ready (each knob is a synchronous
// atomic load/store), so a single poll completes them. Mirrors memfs_tests.
fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn raw_waker() -> RawWaker {
        unsafe fn no_clone(_: *const ()) -> RawWaker {
            raw_waker()
        }
        unsafe fn no_op(_: *const ()) {}
        const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    // SAFETY: the vtable's no-op fns are sound for a single-threaded test poll.
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local that outlives this block and is not moved.
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

fn read_str(file: &Arc<dyn FileOps>) -> String {
    let mut buf = vec![0u8; 64];
    match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => String::from_utf8_lossy(&buf[..n]).into_owned(),
        _ => String::new(),
    }
}

fn sched_knob(name: &str) -> Option<Arc<dyn FileOps>> {
    let fs = DebugFs::new();
    fs.root().lookup_dir("sched")?.lookup(name)
}

fn smoke_debugfs_wake_next_toggle() -> TestResult {
    let file = match sched_knob("wake_next") {
        Some(f) => f,
        None => return TestResult::Fail("sched/wake_next knob missing"),
    };
    let initial = narf_scheduler::wake_next_enabled();
    let restore = |on: bool| {
        if on {
            narf_scheduler::enable_wake_next();
        } else {
            narf_scheduler::disable_wake_next();
        }
    };

    // `echo 1` enables; state + read reflect it.
    if poll_once(file.write(0, b"1\n")).map(|r| r.is_ok()) != Some(true) {
        restore(initial);
        return TestResult::Fail("write '1' failed");
    }
    if !narf_scheduler::wake_next_enabled() {
        restore(initial);
        return TestResult::Fail("write '1' did not enable wake-next");
    }
    if read_str(&file) != "1\n" {
        restore(initial);
        return TestResult::Fail("read after enable did not return \"1\\n\"");
    }

    // `echo 0` disables.
    if poll_once(file.write(0, b"0")).map(|r| r.is_ok()) != Some(true) {
        restore(initial);
        return TestResult::Fail("write '0' failed");
    }
    if narf_scheduler::wake_next_enabled() {
        restore(initial);
        return TestResult::Fail("write '0' did not disable wake-next");
    }
    if read_str(&file) != "0\n" {
        restore(initial);
        return TestResult::Fail("read after disable did not return \"0\\n\"");
    }

    restore(initial);
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs", smoke_debugfs_wake_next_toggle);

fn smoke_debugfs_reflectors_are_read_only() -> TestResult {
    for name in ["quantum_unit", "steal_strategy", "classes"] {
        let file = match sched_knob(name) {
            Some(f) => f,
            None => return TestResult::Fail("reflector knob missing"),
        };
        // Renders a newline-terminated value (the active name, or "(none)").
        let value = read_str(&file);
        if value.is_empty() || !value.ends_with('\n') {
            return TestResult::Fail("reflector read did not render a value");
        }
        // A read-only knob rejects writes with EPERM.
        match poll_once(file.write(0, b"x")) {
            Some(Err(FsError::PermissionDenied)) => {}
            _ => return TestResult::Fail("read-only reflector accepted a write"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs", smoke_debugfs_reflectors_are_read_only);

// The `quantum_unit` reflector renders the installed policy's scheduling unit
// bracketed first among the fixed option set (Linux block-scheduler style).
// The in-tree defaults are all `QuantumUnit::Nanos`, and `ACTIVE_QUANTUM_UNIT`
// defaults to Nanos even before any install, so it reads
// "[nanos] cycles instructions".
fn smoke_debugfs_quantum_unit_lists_options() -> TestResult {
    let file = match sched_knob("quantum_unit") {
        Some(f) => f,
        None => return TestResult::Fail("sched/quantum_unit knob missing"),
    };
    let value = read_str(&file);
    if value != "[nanos] cycles instructions\n" {
        return TestResult::Fail(
            "quantum_unit reflector did not read \"[nanos] cycles instructions\\n\"",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/debugfs",
    smoke_debugfs_quantum_unit_lists_options
);

// The `policy` reflector lists the four built-in policies with the live one
// bracketed first, so the file is both the value and the option list. The
// bracketed token is the live policy (or "(none)" before any install); the
// remaining tokens are the other built-ins, each exactly once.
fn smoke_debugfs_policy_lists_options() -> TestResult {
    let file = match sched_knob("policy") {
        Some(f) => f,
        None => return TestResult::Fail("sched/policy knob missing"),
    };
    let value = read_str(&file);
    let line = match value.strip_suffix('\n') {
        Some(l) => l,
        None => return TestResult::Fail("policy read did not end with a newline"),
    };
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() < 4 || parts.len() > 5 {
        return TestResult::Fail("policy read did not list the built-in policies");
    }
    let current = match parts[0].strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        Some(c) => c,
        None => return TestResult::Fail("policy read did not bracket the current value first"),
    };
    let names = ["eevdf", "class", "fifo", "priority"];
    let mut seen = [false; 4];
    for (i, part) in parts.iter().enumerate() {
        let name = if i == 0 { current } else { *part };
        match names.iter().position(|n| n == &name) {
            Some(idx) => {
                if seen[idx] {
                    return TestResult::Fail("policy read listed an option twice");
                }
                seen[idx] = true;
            }
            None => {
                if !(i == 0 && name == "(none)") {
                    return TestResult::Fail("policy read listed an unknown option");
                }
            }
        }
    }
    // With a policy installed all four names appear; pre-install the
    // bracketed "(none)" sits ahead of the same four names.
    if !seen.iter().all(|s| *s) {
        return TestResult::Fail("policy read did not list every built-in");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs", smoke_debugfs_policy_lists_options);

// The `policy` selector is writable (scheduling-policies.md §6): writing one
// of the four built-in names installs it (the read-back brackets it first),
// an unknown name fails with EINVAL and leaves the installed policy
// untouched, and the file reports mode 0644. Restores the previously
// installed policy so later smokes start clean.
fn smoke_debugfs_policy_write_selects() -> TestResult {
    let file = match sched_knob("policy") {
        Some(f) => f,
        None => return TestResult::Fail("sched/policy knob missing"),
    };
    if file.stat().mode.perms != 0o644 {
        return TestResult::Fail("sched/policy mode is not 0644");
    }
    let initial = match narf_scheduler::current_scheduler_name() {
        Some(name) => name,
        None => return TestResult::Fail("no scheduler installed"),
    };
    // Pick a built-in that is not the installed one, so the swap is observable.
    let other = if initial == "fifo" {
        "priority"
    } else {
        "fifo"
    };
    if poll_once(file.write(0, other.as_bytes())).map(|r| r.is_ok()) != Some(true) {
        return TestResult::Fail("write of a built-in name failed");
    }
    if narf_scheduler::current_scheduler_name() != Some(other) {
        let _ = narf_scheduler::install_builtin_policy(initial);
        return TestResult::Fail("policy write did not install the named policy");
    }
    let mut expected = String::from("[");
    expected.push_str(other);
    expected.push(']');
    if !read_str(&file).starts_with(&expected) {
        let _ = narf_scheduler::install_builtin_policy(initial);
        return TestResult::Fail("policy read did not bracket the newly installed policy");
    }
    // Unknown names fail with EINVAL and change nothing.
    match poll_once(file.write(0, b"bogus")) {
        Some(Err(FsError::InvalidData)) => {}
        _ => {
            let _ = narf_scheduler::install_builtin_policy(initial);
            return TestResult::Fail("policy write accepted an unknown name");
        }
    }
    if narf_scheduler::current_scheduler_name() != Some(other) {
        let _ = narf_scheduler::install_builtin_policy(initial);
        return TestResult::Fail("rejected policy write changed the installed policy");
    }
    if narf_scheduler::install_builtin_policy(initial).is_err()
        || narf_scheduler::current_scheduler_name() != Some(initial)
    {
        return TestResult::Fail("policy write test did not restore the initial policy");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs", smoke_debugfs_policy_write_selects);

// The `classes` file tracks the `policy` file: under the ClassScheduler it
// lists the dispatched classes in rank order; under any other policy it
// reads "(none)" (no other in-tree policy dispatches `SchedClass`).
fn smoke_debugfs_classes_matches_policy() -> TestResult {
    let file = match sched_knob("classes") {
        Some(f) => f,
        None => return TestResult::Fail("sched/classes knob missing"),
    };
    let policy = match sched_knob("policy") {
        Some(f) => read_str(&f),
        None => return TestResult::Fail("sched/policy knob missing"),
    };
    let value = read_str(&file);
    if policy.starts_with("[class]") {
        if value != "[realtime] interactive default batch idle\n" {
            return TestResult::Fail("classes did not list the ClassScheduler classes");
        }
    } else if value != "(none)\n" {
        return TestResult::Fail("classes listed classes under a non-class policy");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs", smoke_debugfs_classes_matches_policy);
