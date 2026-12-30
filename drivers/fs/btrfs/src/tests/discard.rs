// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `discard=async` by default (Linux 6.2+) and the async/sync discard engine:
//! what a durable commit freed is TRIMmed once no running reader can still
//! reference it, never before, and never while the allocator could hand the
//! range out again.

use super::*;
use crate::mount_opts::Discard;
use crate::write::drop_tree::drop_step;
use narf_filesystem::{DirOps, FileOps, FsInstance};
use narf_lib::tcb_arena::TcbArc;

type Vol = TcbArc<BtrfsVolume<narf_block::SyncBlock>>;

fn mount(device: &TcbArc<WritableSparseDevice>) -> Result<Vol, &'static str> {
    mount_writable(device.clone()).map_err(|_| "the image did not mount")
}

fn create(dir: &TcbArc<dyn DirOps>, name: &str) -> Result<TcbArc<dyn FileOps>, &'static str> {
    poll_once(dir.create(name))
        .and_then(|r| r.ok())
        .ok_or("create failed")
}

fn put(file: &TcbArc<dyn FileOps>, data: &[u8]) -> Result<(), &'static str> {
    match poll_once(file.write(0, data)) {
        Some(Ok(n)) if n == data.len() => Ok(()),
        _ => Err("write failed"),
    }
}

fn sync(vol: &Vol) -> Result<(), &'static str> {
    match poll_once(vol.sync_to_disk()) {
        Some(Ok(())) => Ok(()),
        _ => Err("sync failed"),
    }
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ (i >> 8) as u8 ^ seed)
        .collect()
}

/// While live, the sparse device reports trim support and records every
/// TRIM; on drop the flag is cleared and the record emptied, so no other
/// test mounts with trim on.
struct TrimGuard;

impl TrimGuard {
    fn arm() -> Self {
        RECORDED_TRIMS.lock().clear();
        TRIM_ENABLED.store(true, core::sync::atomic::Ordering::SeqCst);
        TrimGuard
    }
}

impl Drop for TrimGuard {
    fn drop(&mut self) {
        TRIM_ENABLED.store(false, core::sync::atomic::Ordering::SeqCst);
        RECORDED_TRIMS.lock().clear();
    }
}

fn recorded_trims() -> Vec<(u64, u64)> {
    RECORDED_TRIMS.lock().clone()
}

/// Whether any recorded TRIM overlaps the LBA range
/// `[lba_start, lba_start + lba_len)`.
fn covers(recorded: &[(u64, u64)], lba_start: u64, lba_len: u64) -> bool {
    recorded
        .iter()
        .any(|&(start, blocks)| start < lba_start + lba_len && start + blocks > lba_start)
}

/// Apply the mount default the way the mount constructor does
/// (`device_opts::apply`, then `set_mount_options`).
fn apply_mount_default(vol: &Vol) {
    let mut opts = crate::mount_opts::MountOptions::default();
    crate::device_opts::apply(vol, &mut opts);
    vol.set_mount_options(opts);
}

/// The default: async on a non-rotational device with trim support, off
/// otherwise; an explicit option always wins.
fn defaults_to_async_when_every_member_trims() -> Result<(), &'static str> {
    // The pure decision, without a mount.
    if crate::device_opts::discard_option(None, false, true) != Some(Discard::Async) {
        return Err("async was not the default for a trimming non-rotational device");
    }
    if crate::device_opts::discard_option(None, true, true).is_some() {
        return Err("a rotating device defaulted to a discard mode");
    }
    if crate::device_opts::discard_option(None, false, false).is_some() {
        return Err("a device without trim support defaulted to a discard mode");
    }
    if crate::device_opts::discard_option(Some(Discard::Off), false, true) != Some(Discard::Off) {
        return Err("an explicit nodiscard did not win over the default");
    }
    if crate::device_opts::discard_option(Some(Discard::Sync), false, true) != Some(Discard::Sync) {
        return Err("an explicit discard=sync did not win over the default");
    }

    // Through a mount, with trim support on: the default lands in the
    // stored options (so `show_options` lists it) and in the core mode.
    let _trim = TrimGuard::arm();
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    apply_mount_default(&vol);
    if vol.mount_options().discard != Some(Discard::Async)
        || vol.core().discard_mode() != Discard::Async
    {
        return Err("a trimming mount did not default to discard=async");
    }
    drop(_trim);

    // Through a mount, with trim support off: no default, mode stays off.
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    apply_mount_default(&vol);
    if vol.core().discard_mode() != Discard::Off {
        return Err("a mount without trim support defaulted to a discard mode");
    }
    Ok(())
}

fn smoke_btrfs_discard_defaults_to_async_when_every_member_trims() -> TestResult {
    match defaults_to_async_when_every_member_trims() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/discard",
    smoke_btrfs_discard_defaults_to_async_when_every_member_trims
);

/// What a commit freed is TRIMmed by one explicit drain pass — and by
/// nothing before it, while the worker is off in kernel-test builds.
/// The freed range is the file's data extent, mapped to its physical
/// copy (single-device fixture: one stripe).
fn async_discard_trims_what_a_commit_freed() -> Result<(), &'static str> {
    let _trim = TrimGuard::arm();
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    apply_mount_default(&vol);
    if vol.core().discard_mode() != Discard::Async {
        return Err("the mount did not default to discard=async");
    }
    let file = create(&vol.root(), "doomed.bin")?;
    let model = pattern(9000, 31);
    put(&file, &model)?;
    sync(&vol)?;
    let (logical, len) = file_data_extent(&vol, file.ino()).ok_or("the file has no data extent")?;
    let physical = vol
        .map_logical_stripes(logical)
        .map_err(|_| "the extent did not map")?
        .into_iter()
        .next()
        .ok_or("the extent mapped nowhere")?
        .physical;
    if !matches!(poll_once(vol.root().unlink("doomed.bin")), Some(Ok(()))) {
        return Err("unlink failed");
    }
    sync(&vol)?;
    // The commit freed the extent; nothing TRIMmed it yet.
    if !recorded_trims().is_empty() {
        return Err("a commit TRIMmed before any drain");
    }
    if !matches!(poll_once(vol.core().drain_discards()), Some(())) {
        return Err("the drain pass did not finish");
    }
    let recorded = recorded_trims();
    if !covers(&recorded, physical / 512, len / 512 + 1) {
        return Err("the drain did not TRIM the freed extent");
    }
    // A second pass has nothing left to TRIM.
    let before = recorded.len();
    if !matches!(poll_once(vol.core().drain_discards()), Some(())) {
        return Err("the second drain pass did not finish");
    }
    if recorded_trims().len() != before {
        return Err("a second drain TRIMmed the same range again");
    }
    Ok(())
}

fn smoke_btrfs_async_discard_trims_what_a_commit_freed() -> TestResult {
    match async_discard_trims_what_a_commit_freed() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/discard",
    smoke_btrfs_async_discard_trims_what_a_commit_freed
);

/// `discard=sync`: the commit that frees a range TRIMs it before the sync
/// returns, with no explicit drain.
fn sync_discard_trims_at_commit() -> Result<(), &'static str> {
    let _trim = TrimGuard::arm();
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    vol.set_mount_options(
        crate::mount_opts::parse("discard=sync").map_err(|_| "options did not parse")?,
    );
    if vol.core().discard_mode() != Discard::Sync {
        return Err("discard=sync did not set sync mode");
    }
    let file = create(&vol.root(), "doomed.bin")?;
    put(&file, &pattern(9000, 32))?;
    sync(&vol)?;
    let (logical, len) = file_data_extent(&vol, file.ino()).ok_or("the file has no data extent")?;
    let physical = vol
        .map_logical_stripes(logical)
        .map_err(|_| "the extent did not map")?
        .into_iter()
        .next()
        .ok_or("the extent mapped nowhere")?
        .physical;
    if !matches!(poll_once(vol.root().unlink("doomed.bin")), Some(Ok(()))) {
        return Err("unlink failed");
    }
    sync(&vol)?;
    if !covers(&recorded_trims(), physical / 512, len / 512 + 1) {
        return Err("the sync commit did not TRIM the freed extent");
    }
    Ok(())
}

fn smoke_btrfs_sync_discard_trims_at_commit() -> TestResult {
    match sync_discard_trims_at_commit() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/discard",
    smoke_btrfs_sync_discard_trims_at_commit
);

/// Turning discard off abandons the queued TRIMs and releases their pins:
/// a drain afterwards issues nothing.
fn discard_off_abandons_queued_trims() -> Result<(), &'static str> {
    let _trim = TrimGuard::arm();
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    apply_mount_default(&vol);
    let file = create(&vol.root(), "doomed.bin")?;
    put(&file, &pattern(9000, 33))?;
    sync(&vol)?;
    if !matches!(poll_once(vol.root().unlink("doomed.bin")), Some(Ok(()))) {
        return Err("unlink failed");
    }
    sync(&vol)?;
    vol.set_mount_options(
        crate::mount_opts::parse("nodiscard").map_err(|_| "options did not parse")?,
    );
    if vol.core().discard_mode() != Discard::Off {
        return Err("nodiscard did not turn discard off");
    }
    if !matches!(poll_once(vol.core().drain_discards()), Some(())) {
        return Err("the drain pass did not finish");
    }
    if !recorded_trims().is_empty() {
        return Err("a drain after nodiscard still TRIMmed");
    }
    Ok(())
}

fn smoke_btrfs_discard_off_abandons_queued_trims() -> TestResult {
    match discard_off_abandons_queued_trims() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/discard",
    smoke_btrfs_discard_off_abandons_queued_trims
);

/// A remount that does not name `discard` keeps the mode — and
/// `show_options` keeps listing it.
fn discard_mode_survives_a_remount_without_the_option() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    vol.set_mount_options(
        crate::mount_opts::parse("discard=async").map_err(|_| "options did not parse")?,
    );
    vol.set_mount_options(
        crate::mount_opts::parse("commit=60").map_err(|_| "options did not parse")?,
    );
    if vol.core().discard_mode() != Discard::Async {
        return Err("a remount without discard= lost async mode");
    }
    if vol.mount_options().discard != Some(Discard::Async) {
        return Err("show_options lost discard=async across the remount");
    }
    if vol.mount_options().render() != ",discard=async,commit=60" {
        return Err("show_options rendering lost the mode or the interval");
    }
    Ok(())
}

fn smoke_btrfs_discard_mode_survives_a_remount_without_the_option() -> TestResult {
    match discard_mode_survives_a_remount_without_the_option() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/discard",
    smoke_btrfs_discard_mode_survives_a_remount_without_the_option
);

/// The queue itself: neighbours merge and wait for the latest reader of any
/// part, one TRIM stops at a 64 MiB boundary, a pass never goes back, and
/// only a completed TRIM or a release lets go of a range.
fn discard_queue_merges_cuts_and_withholds() -> Result<(), &'static str> {
    use crate::discard::{DiscardQueue, MAX_PIECE_BYTES};
    let all = |q: &DiscardQueue| q.withheld().collect::<Vec<_>>();

    let mut q = DiscardQueue::default();
    q.insert(0x1000, 0x1000, 1);
    q.insert(0x3000, 0x1000, 2);
    q.insert(0x9000, 0x1000, 1);
    q.insert(0x2000, 0x1000, 1);
    if all(&q) != [(0x1000, 0x3000), (0x9000, 0x1000)] {
        return Err("a range did not merge with both its neighbours");
    }
    if q.take(0, |epoch| epoch <= 1) != Some((0x9000, 0x1000)) {
        return Err("a merged range did not wait for its latest reader");
    }
    if q.take(0, |_| true) != Some((0x1000, 0x3000)) || q.take(0, |_| true).is_some() {
        return Err("the merged range was not one TRIM");
    }
    if all(&q).len() != 2 {
        return Err("a range with a TRIM at the device was not withheld");
    }
    q.complete(0x9000);
    if all(&q) != [(0x1000, 0x3000)] {
        return Err("a completed TRIM did not release exactly its range");
    }
    q.insert(0x20000, 0x1000, 1);
    q.release_waiting();
    if all(&q) != [(0x1000, 0x3000)] {
        return Err("a release must free what waits and keep what is at the device");
    }
    q.complete(0x1000);
    if !all(&q).is_empty() {
        return Err("the queue still withholds a range it has finished with");
    }

    q.insert(MAX_PIECE_BYTES - 0x1000, 2 * MAX_PIECE_BYTES, 1);
    let mut at = 0;
    let mut pieces = Vec::new();
    while let Some((start, len)) = q.take(at, |_| true) {
        pieces.push((start, len));
        at = start + len;
    }
    if pieces
        != [
            (MAX_PIECE_BYTES - 0x1000, 0x1000),
            (MAX_PIECE_BYTES, MAX_PIECE_BYTES),
            (2 * MAX_PIECE_BYTES, MAX_PIECE_BYTES - 0x1000),
        ]
    {
        return Err("a large range was not cut at 64 MiB boundaries");
    }
    q.insert(0x1000, 0x1000, 1);
    if q.take(at, |_| true).is_some() {
        return Err("a pass went back to a range behind it");
    }
    Ok(())
}

fn smoke_btrfs_discard_queue_merges_cuts_and_withholds() -> TestResult {
    match discard_queue_merges_cuts_and_withholds() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/discard",
    smoke_btrfs_discard_queue_merges_cuts_and_withholds
);

/// A range whose TRIM is at the device stays out of the allocator until the
/// device answers, `nodiscard` in between or not: written again before that,
/// the TRIM would erase the new data. `nodiscard` used to release it at once.
fn a_trim_at_the_device_keeps_its_range() -> Result<(), &'static str> {
    use core::future::Future as _;
    use core::sync::atomic::Ordering;
    use core::task::{Context, Waker};
    let _trim = TrimGuard::arm();
    let device = super::sg_io::LatencyDevice::new(narf_block::SyncBlock::new(writable_sparse(
        FIXTURE_FST_SPARSE,
    )
        as TcbArc<dyn narf_block::BlockDeviceSync>));
    let vol = poll_once(BtrfsVolume::mount(device.clone(), DomainId::DRIVER_0))
        .and_then(|r| r.ok())
        .ok_or("the image did not mount")?;
    vol.core().set_discard_mode(Discard::Async);
    let synced = || matches!(poll_once(vol.sync_to_disk()), Some(Ok(())));
    let file = create(&vol.root(), "doomed.bin")?;
    put(&file, &pattern(9000, 34))?;
    if !synced() || !matches!(poll_once(vol.root().unlink("doomed.bin")), Some(Ok(()))) {
        return Err("creating and unlinking the file failed");
    }
    if !synced() {
        return Err("sync failed");
    }
    let queued = vol.pinned_ranges();
    if queued.len() < 2 {
        return Err("the commits queued too little to TRIM for this test");
    }

    device.hold_discards.store(true, Ordering::Release);
    let core = vol.core().clone();
    let mut pass = alloc::boxed::Box::pin(core.drain_discards());
    let mut cx = Context::from_waker(Waker::noop());
    if pass.as_mut().poll(&mut cx).is_ready() {
        return Err("a pass finished with its TRIM still at the device");
    }
    if device.discards.load(Ordering::Acquire) != 1 {
        return Err("a pass issued its TRIMs all at once");
    }
    let total = |ranges: &[(u64, u64)]| ranges.iter().map(|r| r.1).sum::<u64>();
    if total(&vol.pinned_ranges()) != total(&queued) {
        return Err("a range left the queue before its TRIM completed");
    }
    vol.core().set_discard_mode(Discard::Off);
    let held = vol.pinned_ranges();
    if held.is_empty() {
        return Err("nodiscard released a range whose TRIM is at the device");
    }
    if held.len() != 1 {
        return Err("nodiscard kept ranges that were only waiting");
    }
    device.hold_discards.store(false, Ordering::Release);
    if pass.as_mut().poll(&mut cx).is_pending() {
        return Err("the pass did not finish once the device answered");
    }
    if !vol.pinned_ranges().is_empty() {
        return Err("a range stayed withheld after its TRIM completed");
    }
    if device.discards.load(Ordering::Acquire) != 1 {
        return Err("a pass went on after nodiscard");
    }
    Ok(())
}

fn smoke_btrfs_trim_at_the_device_keeps_its_range() -> TestResult {
    match a_trim_at_the_device_keeps_its_range() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/discard",
    smoke_btrfs_trim_at_the_device_keeps_its_range
);

/// An operation that runs out of space commits and retries. What that commit
/// freed must be allocatable for the retry, not parked behind a TRIM: Linux's
/// untrimmed free space is allocatable all along.
fn out_of_space_takes_back_waiting_ranges() -> Result<(), &'static str> {
    use core::cell::Cell;
    let _trim = TrimGuard::arm();
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    apply_mount_default(&vol);
    let file = create(&vol.root(), "doomed.bin")?;
    put(&file, &pattern(9000, 35))?;
    sync(&vol)?;
    if !matches!(poll_once(vol.root().unlink("doomed.bin")), Some(Ok(()))) {
        return Err("unlink failed");
    }
    let tries = Cell::new(0);
    let retried = poll_once(crate::write::with_space_retry(&vol, || {
        tries.set(tries.get() + 1);
        let result = match tries.get() {
            1 => Err(FsError::NoSpace),
            _ => Ok(vol.pinned_ranges().len()),
        };
        async move { result }
    }));
    match retried {
        Some(Ok(0)) => {}
        Some(Ok(_)) => return Err("the retry still found freed space withheld for a TRIM"),
        _ => return Err("the operation was not retried"),
    }
    if !recorded_trims().is_empty() {
        return Err("the retry waited for TRIMs");
    }
    Ok(())
}

fn smoke_btrfs_out_of_space_takes_back_waiting_ranges() -> TestResult {
    match out_of_space_takes_back_waiting_ranges() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/discard",
    smoke_btrfs_out_of_space_takes_back_waiting_ranges
);

/// A commit that fails before it publishes freed nothing, whatever it was
/// about to free. The delete of a subvolume that fails leaves the subvolume
/// in place, and so does a step of the drop that gives back the space of a
/// deleted one. The next commit, which takes the same generation, must not
/// TRIM the subvolume's blocks: they used to stay pinned by the failed commit,
/// and that superblock released them to the discard queue.
fn a_failed_commit_leaves_nothing_to_trim() -> Result<(), &'static str> {
    let _trim = TrimGuard::arm();
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    apply_mount_default(&vol);
    let root = vol.root();
    let id = poll_once(crate::write::create_subvolume(
        &vol,
        root.ino(),
        "kept",
        false,
    ))
    .and_then(|r| r.ok())
    .ok_or("subvolume creation failed")?;
    let model = pattern(9000, 36);
    // The file's data extent and the subvolume's root block, by physical
    // address. The handles are gone before the delete, which refuses a
    // subvolume something is mounted at.
    let in_use = {
        let child = poll_once(root.lookup_dir_async("kept"))
            .and_then(|r| r.ok())
            .ok_or("the subvolume was not found")?;
        let file = create(&child, "data.bin")?;
        put(&file, &model)?;
        sync(&vol)?;
        let view = BtrfsVolume::view_for_tree(vol.core(), id);
        let data = file_data_extent(&view, file.ino()).ok_or("the file has no data extent")?;
        let node = (view.fs_tree_root().0, vol.nodesize() as u64);
        let mut ranges = Vec::new();
        for (logical, len) in [data, node] {
            let physical = vol
                .map_logical_stripes(logical)
                .map_err(|_| "an extent did not map")?
                .into_iter()
                .next()
                .ok_or("an extent mapped nowhere")?
                .physical;
            ranges.push((physical / 512, len / 512));
        }
        ranges
    };
    let drain = || match poll_once(vol.core().drain_discards()) {
        Some(()) => Ok(()),
        None => Err("the drain pass did not finish"),
    };
    let delete = || {
        poll_once(crate::write::destroy_subvolume(
            &vol,
            root.ino(),
            Some("kept"),
            None,
        ))
    };
    // Nothing of the subvolume is freed by `failing`, whose commit fails, nor
    // by the commit after it, which writes the file `next`.
    let frees_nothing = |failing: &dyn Fn() -> bool, next: &str| -> Result<(), &'static str> {
        drain()?;
        RECORDED_TRIMS.lock().clear();
        if !vol.pinned_extents().is_empty() {
            return Err("extents stayed pinned after a sync");
        }
        let generation = vol.superblock().generation;
        vol.arm_fail_before_publish();
        if !failing() {
            return Err("the operation did not fail with the commit's error");
        }
        if vol.transaction_aborted() || vol.superblock().generation != generation {
            return Err("the failed commit aborted or published: this test needs neither");
        }
        let left_pinned = !vol.pinned_extents().is_empty();

        // The next commit takes the failed one's generation number.
        put(&create(&root, next)?, &pattern(9000, 37))?;
        sync(&vol)?;
        if vol.superblock().generation == generation {
            return Err("nothing was committed after the failed operation");
        }
        drain()?;
        let recorded = recorded_trims();
        if in_use.iter().any(|&(lba, n)| covers(&recorded, lba, n)) {
            return Err("a failed commit had the subvolume's blocks TRIMmed");
        }
        if left_pinned {
            return Err("a commit that failed before publishing left its frees pinned");
        }
        Ok(())
    };
    frees_nothing(
        &|| matches!(delete(), Some(Err(FsError::Io(_)))),
        "after-delete.bin",
    )?;
    if !matches!(delete(), Some(Ok(()))) {
        return Err("the subvolume could not be deleted after the failed try");
    }
    sync(&vol)?;
    // The commit that frees the blocks is the drop's.
    let step = || poll_once(drop_step(&vol, id, 4096, &mut None));
    frees_nothing(
        &|| matches!(step(), Some(Err(FsError::Io(_)))),
        "after-drop.bin",
    )?;

    // The same drop, not failed, does TRIM them: the check above can fail.
    if !drop_deleted_subvolumes(&vol) {
        return Err("the deleted subvolume was not dropped");
    }
    sync(&vol)?;
    drain()?;
    let recorded = recorded_trims();
    if !in_use.iter().all(|&(lba, n)| covers(&recorded, lba, n)) {
        return Err("deleting the subvolume did not TRIM its blocks");
    }
    Ok(())
}

fn smoke_btrfs_a_failed_commit_leaves_nothing_to_trim() -> TestResult {
    match a_failed_commit_leaves_nothing_to_trim() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/discard",
    smoke_btrfs_a_failed_commit_leaves_nothing_to_trim
);
