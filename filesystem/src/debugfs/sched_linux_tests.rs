// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Linux-named `sched/` knobs through the debugfs tree, against Linux
//! 7.4-rc6 `kernel/sched/debug.c` (`sched_feat_show`, `sched_feat_write`,
//! `sched_scaling_write`) and `kernel/sched/fair.c` (`update_sysctl`,
//! `sched_update_scaling`).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::debugfs::DebugFs;
use crate::{FileOps, FsError, FsInstance};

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

fn knob(name: &str) -> Option<Arc<dyn FileOps>> {
    DebugFs::new().root().lookup_dir("sched")?.lookup(name)
}

fn read(file: &Arc<dyn FileOps>) -> String {
    let mut buf = vec![0u8; 128];
    match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => String::from_utf8_lossy(&buf[..n]).into_owned(),
        _ => String::new(),
    }
}

fn write(file: &Arc<dyn FileOps>, text: &str) -> Option<Result<usize, FsError>> {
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
    let (next, preempt) = (
        narf_scheduler::wake_next_enabled(),
        narf_scheduler::wake_preempt_enabled(),
    );
    let want = alloc::format!(
        "{}NEXT_BUDDY {}WAKEUP_PREEMPTION \n",
        if next { "" } else { "NO_" },
        if preempt { "" } else { "NO_" }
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

/// `base_slice_ns` is 0.75 ms times the log factor of the online CPUs, a
/// base-0 u32 write replaces it, and `tunable_scaling` renormalizes it.
fn smoke_debugfs_sched_base_slice() -> TestResult {
    let (Some(slice), Some(scaling)) = (knob("base_slice_ns"), knob("tunable_scaling")) else {
        return TestResult::Fail("base_slice_ns / tunable_scaling missing");
    };
    if slice.stat().mode.perms != 0o644 || scaling.stat().mode.perms != 0o644 {
        return TestResult::Fail("modes");
    }
    let cpus = narf_scheduler::online_cpu_set()
        .bits()
        .count_ones()
        .clamp(1, 8);
    let default = 750_000 * (1 + u64::from(cpus.ilog2()));
    if read(&scaling) != "1\n" || read(&slice) != alloc::format!("{default}\n") {
        return TestResult::Fail("defaults");
    }
    if write(&slice, "0x100000\n") != Some(Ok(9)) || read(&slice) != "1048576\n" {
        return TestResult::Fail("hex write");
    }
    if super::sched_base_slice_ns() != 1_048_576 {
        return TestResult::Fail("sched_getattr's base slice did not follow");
    }
    if write(&slice, "12ms") != Some(Err(FsError::InvalidData)) {
        return TestResult::Fail("bad number accepted");
    }
    // NONE: normalized = slice / 1, slice unchanged.
    if write(&scaling, "0") != Some(Ok(1)) || read(&scaling) != "0\n" || read(&slice) != "1048576\n"
    {
        return TestResult::Fail("tunable_scaling 0");
    }
    if write(&scaling, "3") != Some(Err(FsError::InvalidData))
        || write(&scaling, " 1") != Some(Err(FsError::InvalidData))
    {
        return TestResult::Fail("bad scaling accepted");
    }
    // Restore: the default slice, then LOG renormalizes it to 750000.
    let _ = write(&slice, &alloc::format!("{default}"));
    let _ = write(&scaling, "1\n");
    if read(&scaling) != "1\n"
        || super::NORMALIZED_BASE_SLICE.load(core::sync::atomic::Ordering::Relaxed) != 750_000
        || super::sched_base_slice_ns() != default
    {
        return TestResult::Fail("restore");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs_sched", smoke_debugfs_sched_base_slice);
