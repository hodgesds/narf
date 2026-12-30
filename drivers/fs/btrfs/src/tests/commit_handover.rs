// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The commit hand-over (Linux `TRANS_STATE_UNBLOCKED`): a commit's trees are
//! frozen and published before its write-out, and the next transaction opens
//! while the previous one is still being written.

use super::*;
use narf_lib::tcb_arena::TcbArc;

/// A frozen commit's nodes stay in the node cache as dirty entries for its
/// whole write-out ([`crate::volume::__test_node_cache_dirty_entries`]).
fn smoke_btrfs_node_cache_keeps_dirty_nodes() -> TestResult {
    match crate::volume::__test_node_cache_dirty_entries() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/commit",
    smoke_btrfs_node_cache_keeps_dirty_nodes
);

/// Poll `future` up to `polls` times; its output if it finished.
pub(super) fn poll_n<F: core::future::Future + ?Sized>(
    mut future: core::pin::Pin<&mut F>,
    polls: u32,
) -> Option<F::Output> {
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn raw_waker() -> RawWaker {
        unsafe fn clone(_: *const ()) -> RawWaker {
            raw_waker()
        }
        unsafe fn no_op(_: *const ()) {}
        const VTABLE: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
        RawWaker::new(core::ptr::null(), &VTABLE)
    }
    // SAFETY: the no-op vtable never dereferences the null data pointer.
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut context = Context::from_waker(&waker);
    for _ in 0..polls {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return Some(value);
        }
    }
    None
}

/// The device as a crash at this instant would leave it.
pub(super) fn crash_image(device: &WritableSparseDevice) -> TcbArc<WritableSparseDevice> {
    TcbArc::new(WritableSparseDevice {
        runs: device.runs.clone(),
        total: device.total,
        lba_size: device.lba_size,
        reads: core::sync::atomic::AtomicUsize::new(0),
        overlay: narf_lib::sync::IrqSafeSpinLock::new(device.overlay.lock().clone()),
    })
}

/// Hold every write-out until the guard drops.
pub(super) struct HoldWriteOut;

impl HoldWriteOut {
    pub(super) fn new() -> Self {
        use core::sync::atomic::Ordering;
        crate::volume::WRITE_OUT_HELD.store(false, Ordering::Release);
        crate::volume::WRITE_OUT_HOLD.store(true, Ordering::Release);
        HoldWriteOut
    }

    pub(super) fn held() -> bool {
        crate::volume::WRITE_OUT_HELD.load(core::sync::atomic::Ordering::Acquire)
    }
}

impl Drop for HoldWriteOut {
    fn drop(&mut self) {
        crate::volume::WRITE_OUT_HOLD.store(false, core::sync::atomic::Ordering::Release);
    }
}

/// A commit publishes before its write-out, and the write-out belongs to the
/// filesystem from then on: a committer cancelled while its nodes are still
/// going out leaves the write-out queued — the commit visible, nothing of
/// it durable — and the next sync finishes it, superblock and all.
fn cancelled_write_out_is_finished() -> Result<(), &'static str> {
    use narf_filesystem::FsInstance;
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount_writable(device.clone()).map_err(|_| "fixture did not mount")?;
    let base = vol.superblock().generation;
    if !matches!(poll_once(vol.root().create("kept")), Some(Ok(_))) {
        return Err("create failed");
    }
    {
        let hold = HoldWriteOut::new();
        let mut sync = alloc::boxed::Box::pin(vol.sync_to_disk());
        if poll_n(sync.as_mut(), 64).is_some() {
            return Err("the sync finished with its write-out held");
        }
        if !HoldWriteOut::held() {
            return Err("the sync never reached its write-out");
        }
        drop(sync);
        drop(hold);
    }
    if vol.superblock().generation != base + 1 {
        return Err("the commit did not publish before its write-out");
    }
    if vol.durable_gen() != base || !vol.write_out_pending() {
        return Err("a cancelled write-out was lost or reported durable");
    }
    // A crash now falls back to the last durable generation.
    let cut = mount_writable(crash_image(&device)).map_err(|_| "crash image did not mount")?;
    if cut.superblock().generation != base {
        return Err("a crash mid write-out did not fall back to the durable generation");
    }
    if poll_once(cut.root().lookup_async("kept")).is_some_and(|r| r.is_ok()) {
        return Err("a crash mid write-out kept an unwritten commit");
    }
    drop(cut);
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(()))) {
        return Err("the next sync failed");
    }
    if vol.durable_gen() != base + 1 || vol.write_out_pending() {
        return Err("the next sync did not finish the cancelled write-out");
    }
    let after = mount_writable(crash_image(&device)).map_err(|_| "remount failed")?;
    if after.superblock().generation != base + 1 {
        return Err("the finished write-out's superblock is not on the device");
    }
    if poll_once(after.root().lookup_async("kept")).is_none_or(|r| r.is_err()) {
        return Err("the finished write-out lost its commit");
    }
    Ok(())
}

fn smoke_btrfs_cancelled_write_out_is_finished_by_the_next_sync() -> TestResult {
    match cancelled_write_out_is_finished() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/commit",
    smoke_btrfs_cancelled_write_out_is_finished_by_the_next_sync
);

/// The hand-over: a commit held in its write-out does not hold the
/// transaction. A new operation joins the next transaction and completes
/// while the write-out is stuck (a task killed in such an operation is not
/// held for the write-out's duration either: it waits for nothing the
/// write-out holds); an fsync of that operation's file logs it, and the log
/// hangs off the superblock of the commit being written out — it does not
/// return while that write-out is held, and no superblock names the log
/// before the one it is replayed over is on the device. Crash images cut
/// while the two transactions overlap fall back to the old generation or
/// show the new one, never a mixture.
fn handover() -> Result<(), &'static str> {
    use narf_filesystem::FsInstance;
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount_writable(device.clone()).map_err(|_| "fixture did not mount")?;
    let root = vol.root();
    let base = vol.superblock().generation;
    if !matches!(poll_once(root.create("first")), Some(Ok(_))) {
        return Err("create first failed");
    }
    let hold = HoldWriteOut::new();
    // An operation's flush outside any closed transaction: the hand-over.
    let mut commit = alloc::boxed::Box::pin(crate::write::flush_batch(&vol));
    if poll_n(commit.as_mut(), 64).is_some() || !HoldWriteOut::held() {
        return Err("the commit did not reach its write-out, or finished with it held");
    }
    if vol.superblock().generation != base + 1 || vol.durable_gen() != base {
        return Err("the held commit was not published, or was reported durable");
    }
    if vol.txn_joined() {
        return Err("the test context joined the transaction");
    }
    // A new operation while the write-out is held: it joins generation
    // base + 2 and completes.
    let second = match poll_once(root.create("second")) {
        Some(Ok(node)) => node,
        Some(Err(_)) => return Err("an operation beside a held write-out failed"),
        None => return Err("an operation waited for the previous commit's write-out"),
    };
    if poll_once(second.write(0, b"after the hand-over")).and_then(|r| r.ok()) != Some(19) {
        return Err("a write beside a held write-out did not complete");
    }
    // Cut 1: the first commit's write-out has not started.
    let cut = mount_writable(crash_image(&device)).map_err(|_| "cut 1 did not mount")?;
    if cut.superblock().generation != base {
        return Err("cut 1 is not the old generation");
    }
    for name in ["first", "second"] {
        if poll_once(cut.root().lookup_async(name)).is_some_and(|r| r.is_ok()) {
            return Err("cut 1 shows an operation no durable superblock names");
        }
    }
    drop(cut);
    // The fsync of the second file logs it, and waits for the commit its
    // log is replayed over.
    let log_syncs = || {
        vol.commit_stats()
            .log_syncs
            .load(core::sync::atomic::Ordering::Relaxed)
    };
    let synced = log_syncs();
    let mut fsync = alloc::boxed::Box::pin(second.fsync(false));
    if poll_n(fsync.as_mut(), 64).is_some() {
        return Err("an fsync after the hand-over returned while the write-out was held");
    }
    if vol.durable_gen() != base || log_syncs() != synced {
        return Err("a superblock was written past a held write-out");
    }
    drop(hold);
    match poll_n(commit.as_mut(), 1 << 22) {
        Some(Ok(())) => {}
        Some(Err(_)) => return Err("the released write-out failed"),
        None => return Err("the released write-out never finished"),
    }
    drop(commit);
    if vol.durable_gen() != base + 1 {
        return Err("the first commit was not durable after its write-out");
    }
    // Cut 2: the first commit complete, the second not committed.
    let cut = mount_writable(crash_image(&device)).map_err(|_| "cut 2 did not mount")?;
    if cut.superblock().generation != base + 1
        || poll_once(cut.root().lookup_async("first")).is_none_or(|r| r.is_err())
    {
        return Err("cut 2 is not the first commit");
    }
    if poll_once(cut.root().lookup_async("second")).is_some_and(|r| r.is_ok()) {
        return Err("cut 2 shows the open transaction's operation");
    }
    drop(cut);
    match poll_n(fsync.as_mut(), 1 << 22) {
        Some(Ok(())) => {}
        _ => return Err("the fsync did not finish after the write-out"),
    }
    drop(fsync);
    // The open transaction did not commit for it: the first commit's
    // superblock was rewritten to name the log.
    if vol.durable_gen() != base + 1 || log_syncs() != synced + 1 {
        return Err("the fsync committed the open transaction instead of logging");
    }
    if format::le64(
        &read_super_at(&device, format::SUPERBLOCK_OFFSET),
        format::OFF_LOG_ROOT,
    )
    .unwrap_or(0)
        == 0
    {
        return Err("the fsync returned with no log on the device");
    }
    // Cut 3: the mount replays the log over the first commit.
    let after = mount_writable(crash_image(&device)).map_err(|_| "cut 3 did not mount")?;
    let file = match poll_once(after.root().lookup_async("second")) {
        Some(Ok(file)) => file,
        _ => return Err("the fsynced file is missing after a crash"),
    };
    let mut buf = [0u8; 32];
    match poll_once(file.read(0, &mut buf)) {
        Some(Ok(19)) if &buf[..19] == b"after the hand-over" => Ok(()),
        _ => Err("the fsynced data did not survive a crash"),
    }
}

fn smoke_btrfs_operations_join_the_next_transaction_during_a_write_out() -> TestResult {
    match handover() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/commit",
    smoke_btrfs_operations_join_the_next_transaction_during_a_write_out
);

/// A write-out that fails with a later transaction already open aborts the
/// filesystem: the later operations were built on trees that never became
/// durable. Nothing is lost silently — the abort is loud, later writes get
/// EROFS — and the device keeps the last durable generation.
fn failed_handover() -> Result<(), &'static str> {
    use narf_filesystem::FsInstance;
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount_writable(device.clone()).map_err(|_| "fixture did not mount")?;
    let root = vol.root();
    let base = vol.superblock().generation;
    if !matches!(poll_once(root.create("doomed")), Some(Ok(_))) {
        return Err("create failed");
    }
    let hold = HoldWriteOut::new();
    let mut commit = alloc::boxed::Box::pin(crate::write::flush_batch(&vol));
    if poll_n(commit.as_mut(), 64).is_some() || !HoldWriteOut::held() {
        return Err("the commit did not reach its write-out");
    }
    if !matches!(poll_once(root.create("later")), Some(Ok(_))) {
        return Err("an operation beside the held write-out failed");
    }
    // The write-out fails: its nodes go out, its superblock never does.
    vol.arm_crash_before_super();
    drop(hold);
    match poll_n(commit.as_mut(), 1 << 22) {
        Some(Err(_)) => {}
        Some(Ok(())) => return Err("a failed write-out reported success"),
        None => return Err("the failing write-out never finished"),
    }
    drop(commit);
    if !vol.transaction_aborted() || vol.supports_writes() {
        return Err("a failed write-out with a later transaction open did not abort");
    }
    if !matches!(
        poll_once(root.create("after")),
        Some(Err(FsError::ReadOnly))
    ) {
        return Err("a write after the abort was not refused with ReadOnly");
    }
    if poll_once(vol.sync_to_disk()).is_some_and(|r| r.is_ok()) {
        return Err("the later transaction committed on top of the failed one");
    }
    if vol.durable_gen() != base {
        return Err("a superblock was written after the failed write-out");
    }
    let cut = mount_writable(crash_image(&device)).map_err(|_| "remount failed")?;
    if cut.superblock().generation != base {
        return Err("the device moved past the last durable generation");
    }
    for name in ["doomed", "later"] {
        if poll_once(cut.root().lookup_async(name)).is_some_and(|r| r.is_ok()) {
            return Err("an operation of the failed commits reached the device");
        }
    }
    Ok(())
}

fn smoke_btrfs_failed_write_out_with_a_later_transaction_aborts() -> TestResult {
    match failed_handover() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/commit",
    smoke_btrfs_failed_write_out_with_a_later_transaction_aborts
);

/// The power-off sync (`narf_filesystem::sync_all::sync_one`, the `syncfs`
/// every mounted filesystem gets before the disks shut down) makes durable
/// everything written before it, fsynced or not: a file written and never
/// synced; a commit handed over and still in its write-out when the sync
/// starts, which the sync waits for rather than reporting success past it;
/// and a later write staged into the next transaction during that write-out.
/// After the sync, a crash image holds every file at its full length and
/// contents. On an aborted filesystem the sync reports the failure instead
/// of success (Linux `btrfs_sync_fs` returns -EROFS).
fn poweroff_sync() -> Result<(), &'static str> {
    use narf_filesystem::FsInstance;
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount_writable(device.clone()).map_err(|_| "fixture did not mount")?;
    let fs: TcbArc<dyn FsInstance> = vol.clone();
    let root = vol.root();
    let body = |tag: u8, len: usize| -> Vec<u8> {
        (0..len).map(|i| tag ^ (i as u8).wrapping_mul(31)).collect()
    };
    let files: [(&str, Vec<u8>); 3] = [
        ("unsynced", body(1, 300_000)),
        ("handed-over", body(2, 200_000)),
        ("later", body(3, 250_000)),
    ];
    let write = |name: &str, bytes: &[u8]| -> Result<(), &'static str> {
        let file = match poll_once(root.create(name)) {
            Some(Ok(file)) => file,
            _ => return Err("create failed"),
        };
        match poll_once(file.write(0, bytes)) {
            Some(Ok(n)) if n == bytes.len() => Ok(()),
            _ => Err("write failed"),
        }
    };
    write(files[0].0, &files[0].1)?;
    write(files[1].0, &files[1].1)?;
    // A commit handed over and held in its write-out.
    let hold = HoldWriteOut::new();
    let mut commit = alloc::boxed::Box::pin(crate::write::flush_batch(&vol));
    if poll_n(commit.as_mut(), 64).is_some() || !HoldWriteOut::held() {
        return Err("the commit did not reach its write-out");
    }
    // A write into the next transaction meanwhile.
    write(files[2].0, &files[2].1)?;
    // The power-off sync starts with the write-out still held: it must wait.
    let mut sync = alloc::boxed::Box::pin(narf_filesystem::sync_all::sync_one(&fs));
    if poll_n(sync.as_mut(), 64).is_some() {
        return Err("the power-off sync returned while a write-out was held");
    }
    drop(hold);
    match poll_n(commit.as_mut(), 1 << 22) {
        Some(Ok(())) => {}
        _ => return Err("the held write-out did not finish"),
    }
    drop(commit);
    match poll_n(sync.as_mut(), 1 << 22) {
        Some(Ok(())) => {}
        Some(Err(_)) => return Err("the power-off sync failed"),
        None => return Err("the power-off sync never finished"),
    }
    drop(sync);
    let after = mount_writable(crash_image(&device)).map_err(|_| "crash image did not mount")?;
    for (name, bytes) in &files {
        let file = match poll_once(after.root().lookup_async(name)) {
            Some(Ok(file)) => file,
            _ => return Err("a file written before the power-off sync is missing"),
        };
        if read_all(&file, bytes.len() + 16).as_deref() != Some(bytes.as_slice()) {
            return Err("a file written before the power-off sync lost data");
        }
    }
    drop(after);
    // An aborted filesystem: the sync must fail, not report success.
    vol.arm_crash_before_super();
    let file = match poll_once(root.lookup_async(files[2].0)) {
        Some(Ok(file)) => file,
        _ => return Err("lookup failed"),
    };
    if poll_once(file.write(0, b"lost")).is_none() {
        return Err("the write before the failing commit never completed");
    }
    match poll_once(narf_filesystem::sync_all::sync_one(&fs)) {
        Some(Err(_)) => {}
        Some(Ok(())) => return Err("the power-off sync reported success over a failed commit"),
        None => return Err("the failing power-off sync never finished"),
    }
    if !vol.transaction_aborted() {
        return Err("the failed commit did not abort");
    }
    match poll_once(narf_filesystem::sync_all::sync_one(&fs)) {
        Some(Err(_)) => Ok(()),
        _ => Err("a sync of an aborted filesystem reported success"),
    }
}

fn smoke_btrfs_poweroff_sync_makes_unsynced_writes_durable() -> TestResult {
    match poweroff_sync() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/commit",
    smoke_btrfs_poweroff_sync_makes_unsynced_writes_durable
);

/// A cache flush that fails under a commit's superblock (Linux
/// `barrier_all_devices` → `wait_dev_flush`): the superblock is not written,
/// the failure is counted against the device (`BTRFS_DEV_STAT_FLUSH_ERRS`),
/// the filesystem aborts, and the sync — the power-off one included —
/// reports the failure, then and on every later sync.
fn flush_failure() -> Result<(), &'static str> {
    use core::sync::atomic::Ordering;
    use narf_filesystem::FsInstance;
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount_writable(device.clone()).map_err(|_| "fixture did not mount")?;
    let fs: TcbArc<dyn FsInstance> = vol.clone();
    let base = vol.superblock().generation;
    let file = match poll_once(vol.root().create("flushed")) {
        Some(Ok(file)) => file,
        _ => return Err("create failed"),
    };
    if !matches!(poll_once(file.write(0, b"never durable")), Some(Ok(13))) {
        return Err("write failed");
    }
    super::FAIL_FLUSHES.store(true, Ordering::Release);
    let synced = poll_once(narf_filesystem::sync_all::sync_one(&fs));
    super::FAIL_FLUSHES.store(false, Ordering::Release);
    if !matches!(synced, Some(Err(_))) {
        return Err("a sync whose cache flush failed reported success");
    }
    if vol.dev_stats(1)[crate::repair::DEV_STAT_FLUSH_ERRS] == 0 {
        return Err("the failed flush was not counted against the device");
    }
    if !vol.transaction_aborted() || vol.durable_gen() != base {
        return Err("a failed flush did not abort, or a superblock went out past it");
    }
    if !matches!(
        poll_once(narf_filesystem::sync_all::sync_one(&fs)),
        Some(Err(_))
    ) {
        return Err("a later sync of the aborted filesystem reported success");
    }
    let after = mount_writable(crash_image(&device)).map_err(|_| "crash image did not mount")?;
    if after.superblock().generation != base {
        return Err("the device moved past the last durable generation");
    }
    Ok(())
}

fn smoke_btrfs_failed_flush_aborts_and_fails_the_sync() -> TestResult {
    match flush_failure() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/commit",
    smoke_btrfs_failed_flush_aborts_and_fails_the_sync
);

/// Every caller waiting for one failed write-out is told: the first to wait
/// takes the failure with it, and the next finds nothing pending and a device
/// that flushes. An `fsync` that returned success there would report lost
/// data as durable (Linux: every waiter sees `cur_trans->aborted`).
fn failed_write_out_fails_every_waiter() -> Result<(), &'static str> {
    use narf_filesystem::FsInstance;
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount_writable(device).map_err(|_| "fixture did not mount")?;
    let root = vol.root();
    if !matches!(poll_once(root.create("doomed")), Some(Ok(_))) {
        return Err("create failed");
    }
    let target = vol.superblock().generation + 1;
    let hold = HoldWriteOut::new();
    let mut commit = alloc::boxed::Box::pin(crate::write::flush_batch(&vol));
    if poll_n(commit.as_mut(), 64).is_some() || !HoldWriteOut::held() {
        return Err("the commit did not reach its write-out");
    }
    if !matches!(poll_once(root.create("later")), Some(Ok(_))) {
        return Err("an operation beside the held write-out failed");
    }
    let mut waiter = vol.commit_through(target);
    if poll_n(waiter.as_mut(), 64).is_some() {
        return Err("a waiter returned with the write-out held");
    }
    vol.arm_crash_before_super();
    drop(hold);
    if !matches!(poll_n(commit.as_mut(), 1 << 22), Some(Err(_))) {
        return Err("the failing write-out did not fail its own commit");
    }
    match poll_n(waiter.as_mut(), 1 << 22) {
        Some(Err(_)) => Ok(()),
        Some(Ok(())) => Err("a waiter on a failed write-out was told its data is durable"),
        None => Err("a waiter on a failed write-out never returned"),
    }
}

fn smoke_btrfs_failed_write_out_fails_every_waiter() -> TestResult {
    match failed_write_out_fails_every_waiter() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/commit",
    smoke_btrfs_failed_write_out_fails_every_waiter
);

/// A `remount,ro` given up while it waits for a running operation — its task
/// killed — leaves the filesystem as it was: writable, and taking writes. (It
/// used to stay frozen, refusing every write until the next remount.)
fn abandoned_remount_thaws() -> Result<(), &'static str> {
    use narf_filesystem::FsInstance;
    let vol =
        mount_writable(writable_sparse(FIXTURE_FST_SPARSE)).map_err(|_| "fixture did not mount")?;
    let running = match poll_once(vol.begin_data_op()) {
        Some(Ok(op)) => op,
        _ => return Err("joining the transaction failed"),
    };
    let mut remount = alloc::boxed::Box::pin(vol.remount_read_only());
    if poll_n(remount.as_mut(), 64).is_some() {
        return Err("the remount did not wait for the running operation");
    }
    if vol.admits_writes() {
        return Err("the remount does not hold new operations off");
    }
    drop(remount);
    drop(running);
    if !matches!(poll_once(vol.root().create("after")), Some(Ok(_))) {
        return Err("an abandoned remount,ro left the filesystem refusing writes");
    }
    if !matches!(poll_once(vol.remount_read_only()), Some(Ok(()))) || vol.admits_writes() {
        return Err("remount,ro after an abandoned one failed");
    }
    Ok(())
}

fn smoke_btrfs_abandoned_remount_thaws() -> TestResult {
    match abandoned_remount_thaws() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/commit",
    smoke_btrfs_abandoned_remount_thaws
);
