// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `fsync` and commits beside running operations. An `fsync` logs its file
//! and neither waits for the operation in flight nor makes it wait; it
//! returns at once for a file with nothing new. A commit waits for the
//! operation in flight, not for the queue behind it, and concurrent commits
//! share one.

use super::*;
use narf_filesystem::{FileOps, FsInstance};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// The simulated running operation below: joined, released, done.
static RUNNING_JOINED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static RUNNING_RELEASE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static RUNNING_DONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Releases the simulated running operation on every exit path, so a
/// failed check cannot leave it joined to a dropped volume forever.
struct ReleaseRunning;

impl Drop for ReleaseRunning {
    fn drop(&mut self) {
        RUNNING_RELEASE.store(true, core::sync::atomic::Ordering::Release);
    }
}

/// `(transactions committed, log syncs)`.
fn counters<B: narf_block::BlockDevice>(vol: &BtrfsVolume<B>) -> (u64, u64) {
    use core::sync::atomic::Ordering::Relaxed;
    let stats = vol.commit_stats();
    (stats.commits.load(Relaxed), stats.log_syncs.load(Relaxed))
}

fn create(
    vol: &TcbArc<BtrfsVolume<narf_block::ram::RamBlockDevice>>,
    name: &str,
) -> Result<TcbArc<dyn FileOps>, &'static str> {
    let file = poll_once(vol.root().create(name))
        .and_then(|r| r.ok())
        .ok_or("create failed")?;
    match poll_once(file.write(0, b"first")) {
        Some(Ok(5)) => Ok(file),
        _ => Err("seed write failed"),
    }
}

fn check() -> Result<(), &'static str> {
    let vol = mount_sparse(FIXTURE_FST_SPARSE).map_err(|_| "fixture did not mount")?;
    let clean = create(&vol, "clean.dat")?;
    let dirty = create(&vol, "dirty.dat")?;
    let other = create(&vol, "other.dat")?;
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(()))) {
        return Err("initial sync failed");
    }

    // Operations queued behind the one at the head of `op_lock` are not
    // waited for: with the queue held, an fsync of a changed file logs it.
    if !matches!(poll_once(dirty.write(0, b"second")), Some(Ok(6))) {
        return Err("write failed");
    }
    let (commits, syncs) = counters(&vol);
    {
        let _queue = poll_once(vol.op_lock().lock()).ok_or("operation queue busy")?;
        match poll_once(dirty.fsync(false)) {
            Some(Ok(())) => {}
            Some(Err(_)) => return Err("fsync behind the operation queue failed"),
            None => return Err("fsync waited for the operations queued behind the running one"),
        }
    }
    if counters(&vol) != (commits, syncs + 1) {
        return Err("fsync of a changed file did not log it, or committed");
    }

    // Nor is a running operation waited for (Linux: the log is written
    // inside the transaction, beside every other handle): an fsync joins the
    // transaction as the operation has, and a file with nothing new returns
    // without writing anything.
    if !matches!(poll_once(dirty.write(0, b"third")), Some(Ok(5))) {
        return Err("write failed");
    }
    if !matches!(poll_once(other.write(0, b"fourth")), Some(Ok(6))) {
        return Err("write failed");
    }
    let (commits, syncs) = counters(&vol);
    // The running operation is another task joined to the transaction.
    // Joining from this task would not simulate one: the gate knows a
    // caller by its task, and a commit from a joined task steps its own
    // join out and closes (`exclusive`), which is the operation-forced
    // commit path, not a commit beneath somebody else's operation.
    use core::sync::atomic::Ordering;
    RUNNING_JOINED.store(false, Ordering::Release);
    RUNNING_RELEASE.store(false, Ordering::Release);
    RUNNING_DONE.store(false, Ordering::Release);
    let _release = ReleaseRunning;
    let running_vol = Arc::clone(&vol);
    narf_scheduler::spawn(async move {
        let joined = running_vol.join_txn().await;
        RUNNING_JOINED.store(true, Ordering::Release);
        core::future::poll_fn(|cx| {
            if RUNNING_RELEASE.load(Ordering::Acquire) {
                core::task::Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                core::task::Poll::Pending
            }
        })
        .await;
        drop(joined);
        RUNNING_DONE.store(true, Ordering::Release);
    });
    for _ in 0..100_000 {
        if RUNNING_JOINED.load(Ordering::Acquire) {
            break;
        }
        narf_scheduler::poll_one_round();
    }
    if !RUNNING_JOINED.load(Ordering::Acquire) {
        return Err("the running operation did not join");
    }
    match poll_once(clean.fsync(false)) {
        Some(Ok(())) => {}
        Some(Err(_)) => return Err("fsync of an unchanged file failed"),
        None => return Err("fsync of an unchanged file waited for a running operation"),
    }
    if counters(&vol) != (commits, syncs) {
        return Err("fsync of an unchanged file wrote a log or committed");
    }
    match (poll_once(dirty.fsync(false)), poll_once(other.fsync(true))) {
        (Some(Ok(())), Some(Ok(()))) => {}
        (None, _) | (_, None) => return Err("fsync waited for a running operation"),
        _ => return Err("fsync beside a running operation failed"),
    }
    if counters(&vol) != (commits, syncs + 2) {
        return Err("fsyncs beside a running operation did not log, or committed");
    }
    // And an operation runs beside both.
    if !matches!(poll_once(dirty.write(0, b"fifth")), Some(Ok(5))) {
        return Err("a write beside a running operation did not complete");
    }

    // A commit does wait for the running operation, concurrent commits
    // share one, and an operation that arrives while they wait waits too.
    let mut first = vol.sync_to_disk();
    let mut second = vol.sync_to_disk();
    if poll_once(first.as_mut()).is_some() || poll_once(second.as_mut()).is_some() {
        return Err("a commit ran beneath a running operation");
    }
    let mut late = dirty.write(0, b"sixth");
    if poll_once(late.as_mut()).is_some() {
        return Err("a write ran beneath a closing transaction");
    }
    RUNNING_RELEASE.store(true, Ordering::Release);
    for _ in 0..100_000 {
        if RUNNING_DONE.load(Ordering::Acquire) {
            break;
        }
        narf_scheduler::poll_one_round();
    }
    if !RUNNING_DONE.load(Ordering::Acquire) {
        return Err("the running operation did not finish");
    }
    if !matches!(poll_once(first.as_mut()), Some(Ok(()))) {
        return Err("first sync failed once the operation finished");
    }
    if !matches!(poll_once(second.as_mut()), Some(Ok(()))) {
        return Err("second sync failed once the operation finished");
    }
    if counters(&vol).0 != commits + 1 {
        return Err("two concurrent syncs did not share one commit");
    }
    if !matches!(poll_once(late.as_mut()), Some(Ok(5))) {
        return Err("the write queued behind the commit failed");
    }
    // That write is not durable yet; the file's fsync logs it.
    let (commits, syncs) = counters(&vol);
    if !matches!(poll_once(dirty.fsync(false)), Some(Ok(())))
        || counters(&vol) != (commits, syncs + 1)
    {
        return Err("fsync after a later write did not log it");
    }
    if !matches!(poll_once(clean.fsync(false)), Some(Ok(())))
        || counters(&vol) != (commits, syncs + 1)
    {
        return Err("fsync of an unchanged file wrote a log or committed");
    }

    // The file holds the last write.
    let mut buf = [0u8; 5];
    if !matches!(poll_once(dirty.read(0, &mut buf)), Some(Ok(5))) || &buf != b"sixth" {
        return Err("read after the fsyncs returned the wrong bytes");
    }
    Ok(())
}

/// `fsync` and commits beside a running operation (Linux `btrfs_sync_file`
/// logging inside the running transaction; `btrfs_commit_transaction`
/// waiting for its writers).
fn smoke_btrfs_fsync_logs_beside_running_operations() -> TestResult {
    match check() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_fsync_logs_beside_running_operations
);
