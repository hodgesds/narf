// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Linux-named `sched/` knobs through the debugfs tree, against Linux
//! 7.4-rc6 `kernel/sched/debug.c` (`sched_feat_show`, `sched_feat_write`,
//! `sched_scaling_show`, the `debugfs_create_u32` knobs).

use alloc::string::String;
use alloc::vec;
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::debugfs::DebugFs;
use crate::{FileOps, FsError, FsInstance};

pub(in crate::debugfs) fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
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

fn knob(name: &str) -> Option<TcbArc<dyn FileOps>> {
    DebugFs::new().root().lookup_dir("sched")?.lookup(name)
}

fn read(file: &TcbArc<dyn FileOps>) -> String {
    let mut buf = vec![0u8; 128];
    match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => String::from_utf8_lossy(&buf[..n]).into_owned(),
        _ => String::new(),
    }
}

fn write(file: &TcbArc<dyn FileOps>, text: &str) -> Option<Result<usize, FsError>> {
    poll_once(file.write(0, text.as_bytes()))
}

/// `features` lists `NEXT_BUDDY` and `WAKEUP_PREEMPTION` with `NO_` when
/// off, and a write sets or clears the executor flag behind each.
fn smoke_debugfs_sched_features() -> TestResult {
    let Some(file) = knob("features") else {
        return TestResult::Fail("sched/features missing");
    };
    if file.stat().mode.perms != 0o644 {
        return TestResult::Fail("features mode");
    }
    let (next, preempt, short) = (
        narf_scheduler::wake_next_enabled(),
        narf_scheduler::wake_preempt_enabled(),
        narf_scheduler::preempt_short_enabled(),
    );
    let want = alloc::format!(
        "{}NEXT_BUDDY {}WAKEUP_PREEMPTION {}PREEMPT_SHORT \n",
        if next { "" } else { "NO_" },
        if preempt { "" } else { "NO_" },
        if short { "" } else { "NO_" }
    );
    if read(&file) != want {
        return TestResult::Fail("features text");
    }
    let flipped = if next {
        "NO_NEXT_BUDDY\n"
    } else {
        "NEXT_BUDDY\n"
    };
    if write(&file, flipped) != Some(Ok(flipped.len()))
        || narf_scheduler::wake_next_enabled() == next
    {
        return TestResult::Fail("NEXT_BUDDY write");
    }
    let restore = if next { "NEXT_BUDDY" } else { "NO_NEXT_BUDDY" };
    let _ = write(&file, restore);
    if narf_scheduler::wake_next_enabled() != next {
        return TestResult::Fail("NEXT_BUDDY restore");
    }
    for bad in ["PLACE_LAG", "NO_", "next_buddy"] {
        if write(&file, bad) != Some(Err(FsError::InvalidData)) {
            return TestResult::Fail("unknown feature accepted");
        }
    }
    if narf_scheduler::wake_preempt_enabled() != preempt {
        return TestResult::Fail("WAKEUP_PREEMPTION changed");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs_sched", smoke_debugfs_sched_features);

/// `base_slice_ns` (0644) reads the executor's fair slice and a write
/// retunes it, as `debugfs_create_u32` + `simple_attr_write` parse it
/// (base 0, `u32` truncation), clamped to `__setparam_fair`'s 0.1–100 ms;
/// `tunable_scaling` (0644) accepts NONE/LOG/LINEAR, rejects past-LINEAR.
fn smoke_debugfs_sched_base_slice() -> TestResult {
    use narf_scheduler::tunables;
    let (Some(slice), Some(scaling)) = (knob("base_slice_ns"), knob("tunable_scaling")) else {
        return TestResult::Fail("base_slice_ns / tunable_scaling missing");
    };
    tunables::__reset_base_slice();
    let result = base_slice_checks(&slice, &scaling);
    tunables::__reset_base_slice();
    result
}

fn base_slice_checks(slice: &TcbArc<dyn FileOps>, scaling: &TcbArc<dyn FileOps>) -> TestResult {
    use narf_scheduler::tunables;
    if slice.stat().mode.perms != 0o644 || scaling.stat().mode.perms != 0o644 {
        return TestResult::Fail("modes");
    }
    // The cycles comparison below is vacuous before TSC calibration:
    // `ns_to_cycles` is the identity until the scale lands, so it would
    // pass while the enforced slice is the raw 2,500,000 cycles (~0.5–
    // 0.76 ms) instead of 2.5 ms. The pre-calibration scale is exactly
    // (mult, shift) == (1, 0); any calibrated scale differs (at exactly
    // 1 GHz it is (2^31, 31)). Boot calibrates before the first user task
    // can poll, and the kernel-test boot runs through the same
    // calibration, so a failure here means the suite ran uncalibrated —
    // fail loudly instead of passing with a short slice.
    if narf_time::cyc_to_ns_mult_shift() == (1, 0) {
        return TestResult::Fail(
            "TSC scale uncalibrated: base_slice_cycles would read the raw ns count",
        );
    }
    let real = tunables::DEFAULT_BASE_SLICE_NS;
    if real != 2_500_000
        || super::sched_base_slice_ns() != real
        || read(slice) != alloc::format!("{real}\n")
        || tunables::base_slice_cycles() != narf_time::ns_to_cycles(real).max(1)
    {
        return TestResult::Fail("base_slice_ns is not the 2.5 ms executor default");
    }
    if read(scaling) != "0\n" {
        return TestResult::Fail("tunable_scaling");
    }
    if write(slice, "3000000\n") != Some(Ok(8))
        || read(slice) != "3000000\n"
        || super::sched_base_slice_ns() != 3_000_000
        || tunables::base_slice_cycles() != narf_time::ns_to_cycles(3_000_000)
    {
        return TestResult::Fail("a base_slice_ns write did not retune the executor slice");
    }
    // Base 0 (`0x` hex, leading-0 octal), then the clamp; 2^32 truncates to 0.
    for (text, want) in [
        ("0x1e8480", 2_000_000u64),
        ("+011610200", 2_560_128),
        ("50000", tunables::MIN_SLICE_NS),
        ("4294967296", tunables::MIN_SLICE_NS),
        ("200000000", tunables::MAX_SLICE_NS),
    ] {
        if write(slice, text) != Some(Ok(text.len())) || super::sched_base_slice_ns() != want {
            return TestResult::Fail("base_slice_ns parse / clamp");
        }
    }
    for (text, err) in [
        ("abc", FsError::InvalidData),
        ("-1", FsError::InvalidData),
        ("1 ", FsError::InvalidData),
        ("", FsError::InvalidData),
        ("99999999999999999999", FsError::OutOfRange),
    ] {
        if write(slice, text) != Some(Err(err)) {
            return TestResult::Fail("base_slice_ns accepted a malformed write");
        }
    }
    // LOG scales the effective slice by the online count (factor >= 1,
    // so never below the written base); past LINEAR is EINVAL.
    if write(slice, "3000000\n") != Some(Ok(8)) {
        return TestResult::Fail("base_slice_ns rewrite before scaling failed");
    }
    if write(scaling, "1\n") != Some(Ok(2)) || read(scaling) != "1\n" {
        return TestResult::Fail("tunable_scaling LOG write did not stick");
    }
    if !(3_000_000..=tunables::MAX_SLICE_NS).contains(&tunables::base_slice_ns()) {
        return TestResult::Fail("scaled slice outside base..=clamp");
    }
    if write(scaling, "3") != Some(Err(FsError::InvalidData)) || read(scaling) != "1\n" {
        return TestResult::Fail("tunable_scaling accepted past-LINEAR");
    }
    if write(scaling, "0\n") != Some(Ok(2)) || read(scaling) != "0\n" {
        return TestResult::Fail("tunable_scaling NONE restore failed");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs_sched", smoke_debugfs_sched_base_slice);

/// `migration_cost_ns` and `nr_migrate` (0644 `debugfs_create_u32`) read and
/// set the executor's cache-hot window and idle-balance batch: `-1`
/// (4294967295) makes every task hot, 0 none; a value past `u32` truncates.
fn smoke_debugfs_sched_migration_knobs() -> TestResult {
    use narf_scheduler::tunables;
    let (Some(cost), Some(nr)) = (knob("migration_cost_ns"), knob("nr_migrate")) else {
        return TestResult::Fail("migration_cost_ns / nr_migrate missing");
    };
    let saved = (tunables::migration_cost_ns(), tunables::nr_migrate());
    let result = migration_knob_checks(&cost, &nr);
    tunables::set_migration_cost_ns(saved.0);
    tunables::set_nr_migrate(saved.1);
    result
}

/// `llc_size_bias_pct` (0644) reads and sets the scheduler's value, and refuses
/// more than 100 percent.
fn smoke_debugfs_sched_llc_size_bias() -> TestResult {
    use narf_scheduler::tunables;
    let Some(file) = knob("llc_size_bias_pct") else {
        return TestResult::Fail("llc_size_bias_pct missing");
    };
    let saved = tunables::llc_size_bias_pct();
    let shown = read(&file) == alloc::format!("{saved}\n");
    let off = write(&file, "0\n") == Some(Ok(2)) && tunables::llc_size_bias_pct() == 0;
    let refused = write(&file, "101") == Some(Err(FsError::InvalidData))
        && write(&file, "4294967296") == Some(Err(FsError::InvalidData))
        && tunables::llc_size_bias_pct() == 0;
    let _ = tunables::set_llc_size_bias_pct(saved);
    if !shown || file.stat().mode.perms != 0o644 {
        return TestResult::Fail("mode, or not the scheduler's value");
    }
    if !off {
        return TestResult::Fail("the bias cannot be turned off");
    }
    if !refused {
        return TestResult::Fail("more than 100 percent was accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/debugfs_sched",
    smoke_debugfs_sched_llc_size_bias
);

fn migration_knob_checks(cost: &Arc<dyn FileOps>, nr: &Arc<dyn FileOps>) -> TestResult {
fn migration_knob_checks(cost: &TcbArc<dyn FileOps>, nr: &TcbArc<dyn FileOps>) -> TestResult {
    use narf_scheduler::tunables;
    if cost.stat().mode.perms != 0o644 || nr.stat().mode.perms != 0o644 {
        return TestResult::Fail("modes");
    }
    if read(cost) != alloc::format!("{}\n", tunables::migration_cost_ns())
        || read(nr) != alloc::format!("{}\n", tunables::nr_migrate())
    {
        return TestResult::Fail("knobs do not read the executor values");
    }
    if write(cost, "1000000\n") != Some(Ok(8))
        || read(cost) != "1000000\n"
        || tunables::migration_cost_cycles() != narf_time::ns_to_cycles(1_000_000)
    {
        return TestResult::Fail("migration_cost_ns write");
    }
    if write(cost, "4294967295") != Some(Ok(10))
        || read(cost) != "4294967295\n"
        || tunables::migration_cost_cycles() != u64::MAX
    {
        return TestResult::Fail("migration_cost_ns -1 is not always-hot");
    }
    if write(cost, "0") != Some(Ok(1)) || tunables::migration_cost_cycles() != 0 {
        return TestResult::Fail("migration_cost_ns 0 is not never-hot");
    }
    if write(nr, "8") != Some(Ok(1)) || read(nr) != "8\n" || tunables::nr_migrate() != 8 {
        return TestResult::Fail("nr_migrate write");
    }
    if write(nr, "4294967297") != Some(Ok(10)) || tunables::nr_migrate() != 1 {
        return TestResult::Fail("nr_migrate did not truncate to u32");
    }
    if write(nr, "x") != Some(Err(FsError::InvalidData)) || tunables::nr_migrate() != 1 {
        return TestResult::Fail("nr_migrate accepted a malformed write");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/debugfs_sched",
    smoke_debugfs_sched_migration_knobs
);

/// `wakeup_sources` (0444) at the debugfs root reads the bus layer's
/// `wakeup_sources_stats_text`.
fn smoke_debugfs_wakeup_sources() -> TestResult {
    super::super::create_wakeup_sources();
    let Some(file) = DebugFs::new().root().lookup("wakeup_sources") else {
        return TestResult::Fail("wakeup_sources missing");
    };
    if file.stat().mode.perms != 0o444 {
        return TestResult::Fail("wakeup_sources mode");
    }
    let mut buf = vec![0u8; 4096];
    let text = match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => String::from_utf8_lossy(&buf[..n]).into_owned(),
        _ => return TestResult::Fail("wakeup_sources read"),
    };
    if !text.starts_with("name\t\tactive_count\tevent_count\t") {
        return TestResult::Fail("wakeup_sources header");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/debugfs_wakeup_sources",
    smoke_debugfs_wakeup_sources
);
