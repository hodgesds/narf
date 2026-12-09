// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Linux-named `sched/` knobs through the debugfs tree, against Linux
//! 7.4-rc6 `kernel/sched/debug.c` (`sched_feat_show`, `sched_feat_write`,
//! `sched_scaling_show`).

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

/// `base_slice_ns` is the executor's real fair slice and `tunable_scaling`
/// is NONE; both are read-only, since NARF cannot retune the slice.
fn smoke_debugfs_sched_base_slice() -> TestResult {
    let (Some(slice), Some(scaling)) = (knob("base_slice_ns"), knob("tunable_scaling")) else {
        return TestResult::Fail("base_slice_ns / tunable_scaling missing");
    };
    if slice.stat().mode.perms != 0o444 || scaling.stat().mode.perms != 0o444 {
        return TestResult::Fail("modes");
    }
    let real = narf_time::cycles_to_ns(narf_scheduler::stackful::DEFAULT_SLICE_CYCLES);
    if super::sched_base_slice_ns() != real || read(&slice) != alloc::format!("{real}\n") {
        return TestResult::Fail("base_slice_ns is not the executor slice");
    }
    if read(&scaling) != "0\n" {
        return TestResult::Fail("tunable_scaling");
    }
    if write(&slice, "1000000\n") != Some(Err(FsError::PermissionDenied))
        || write(&scaling, "1") != Some(Err(FsError::PermissionDenied))
        || super::sched_base_slice_ns() != real
    {
        return TestResult::Fail("a read-only knob accepted a write");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs_sched", smoke_debugfs_sched_base_slice);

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
