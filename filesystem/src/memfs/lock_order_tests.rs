// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The order in which two directories' `entries` are taken
//! ([`MemDir::lock_rename`], Linux `fs/namei.c::lock_rename`).

use super::{Entry, MemDir, MemFs};
use crate::{DirOps, FsError, FsFuture};

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::task::{Context, Poll, Waker};
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};

/// Every operation of a `MemFs` is over with its first poll, but for one that
/// waits for another's `rename_lock`; here one task takes that.
fn now<T>(mut op: FsFuture<'_, T>) -> Result<T, FsError> {
    match op.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out,
        Poll::Pending => Err(FsError::Busy),
    }
}

fn child(dir: &MemDir, name: &str) -> Option<TcbArc<MemDir>> {
    match dir.entries.lock().get(name)? {
        Entry::Dir(d) => Some(TcbArc::clone(d)),
        _ => None,
    }
}

/// Two directories of which the second is in the first, as "c", and at a lower
/// address: what an order by address alone takes the wrong way around.
fn low_child(root: &MemDir) -> Option<(TcbArc<MemDir>, TcbArc<MemDir>)> {
    now(root.mkdir("a")).ok()?;
    now(root.mkdir("b")).ok()?;
    let (a, b) = (child(root, "a")?, child(root, "b")?);
    let (name, low, high) = if TcbArc::as_ptr(&a) < TcbArc::as_ptr(&b) {
        ("a", a, b)
    } else {
        ("b", b, a)
    };
    now(root.rename_to(name, &*high, "c", 0)).ok()?;
    Some((high, low))
}

/// The parent goes first, whichever way the move goes and whatever the
/// addresses are; two that are apart go by address.
fn smoke_memfs_locks_the_directory_above_first() -> TestResult {
    let fs = MemFs::new("memfs-order");
    let root = &fs.root;
    let Some((upper, lower)) = low_child(root) else {
        return TestResult::Fail("no directory below one at a higher address");
    };
    if TcbArc::as_ptr(&lower) >= TcbArc::as_ptr(&upper) {
        return TestResult::Fail("the child is not at the lower address");
    }
    // At any depth.
    if now(lower.mkdir("deep")).is_err() {
        return TestResult::Fail("mkdir failed");
    }
    let Some(deep) = child(&lower, "deep") else {
        return TestResult::Fail("the new directory is not there");
    };
    for (above, below) in [
        (&upper, &lower),
        (&upper, &deep),
        (&lower, &deep),
        (root, &lower),
        (root, &deep),
    ] {
        if !above.lock_rename(below).source_first {
            return TestResult::Fail("a move down took the lower directory first");
        }
        if below.lock_rename(above).source_first {
            return TestResult::Fail("a move up took the lower directory first");
        }
    }
    // Two that are apart: the same one first from either side.
    if now(root.mkdir("apart")).is_err() {
        return TestResult::Fail("mkdir failed");
    }
    let Some(apart) = child(root, "apart") else {
        return TestResult::Fail("the new directory is not there");
    };
    // One at a time: a pair is free at the end of its statement.
    let from_apart = apart.lock_rename(&deep).source_first;
    let from_deep = deep.lock_rename(&apart).source_first;
    if from_apart == from_deep {
        return TestResult::Fail("two directories apart have no one order");
    }
    // Both locks are free again.
    if lower.entries.try_lock().is_none() || upper.entries.try_lock().is_none() {
        return TestResult::Fail("a directory stayed locked");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/memfs",
    smoke_memfs_locks_the_directory_above_first
);

/// The other CPU's side of the run below.
struct Peer {
    stop: AtomicBool,
    started: AtomicBool,
    done: AtomicBool,
    wrong: AtomicU32,
}

fn wait_for(flag: &AtomicBool) -> bool {
    let deadline = narf_time::monotonic_ns().saturating_add(5_000_000_000);
    while !flag.load(Ordering::Acquire) {
        if narf_time::monotonic_ns() >= deadline {
            return false;
        }
        // This CPU may run masked, and a peer may wait for its answer.
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
    true
}

/// One CPU moves and links files between a directory and its parent, in both
/// directions, while another tries to remove or replace that directory,
/// which takes the parent and then the child. With an order by address the two
/// CPUs come to wait for each other.
fn smoke_memfs_rename_against_rmdir_on_two_cpus() -> TestResult {
    let me = narf_lib::percpu::current_cpu();
    let Some(other) = narf_lib::smp::online_bitmap().without(me).first() else {
        return TestResult::Skip("needs a second online CPU");
    };
    let fs = MemFs::new("memfs-abba");
    let Some((upper, lower)) = low_child(&fs.root) else {
        return TestResult::Fail("no directory below one at a higher address");
    };
    // "keep" has the child stay: every removal of it is refused, after it had
    // both locks.
    if now(lower.create("keep")).is_err()
        || now(lower.create("file")).is_err()
        || now(upper.mkdir("empty")).is_err()
    {
        return TestResult::Fail("making the tree failed");
    }
    let peer = Arc::new(Peer {
        stop: AtomicBool::new(false),
        started: AtomicBool::new(false),
        done: AtomicBool::new(false),
        wrong: AtomicU32::new(0),
    });
    let theirs = Arc::clone(&peer);
    let parent = TcbArc::clone(&upper);
    let spec = narf_scheduler::TaskSpec {
        affinity: narf_scheduler::Affinity::pinned(narf_scheduler::CpuId(other as u32)),
        ..narf_scheduler::TaskSpec::kernel_any()
    };
    narf_scheduler::spawn_with_spec(
        async move {
            theirs.started.store(true, Ordering::Release);
            while !theirs.stop.load(Ordering::Acquire) {
                let removed = now(parent.rmdir("c"));
                let replaced = now(parent.rename("empty", "c"));
                if removed != Err(FsError::Busy) || replaced != Err(FsError::Busy) {
                    theirs.wrong.fetch_add(1, Ordering::Relaxed);
                }
            }
            theirs.done.store(true, Ordering::Release);
        },
        spec,
    );
    if !wait_for(&peer.started) {
        peer.stop.store(true, Ordering::Release);
        return TestResult::Skip("the second CPU runs no tasks");
    }
    let mut result = TestResult::Pass;
    for _ in 0..4_000 {
        if now(lower.rename_to("file", &*upper, "file", 0)) != Ok(())
            || now(upper.link_to("file", &*lower, "linked")) != Ok(())
            || now(lower.unlink("linked")) != Ok(())
            || now(upper.rename_to("file", &*lower, "file", 0)) != Ok(())
        {
            result = TestResult::Fail("a move between a directory and its parent failed");
            break;
        }
    }
    peer.stop.store(true, Ordering::Release);
    if !wait_for(&peer.done) {
        return TestResult::Fail("the second CPU never came back");
    }
    if peer.wrong.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("a directory with names was removed or replaced");
    }
    result
}
kernel_test_in!(
    "filesystem/memfs",
    smoke_memfs_rename_against_rmdir_on_two_cpus
);
