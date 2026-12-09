// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `discard=async` by default (Linux 6.2+) and the async/sync discard engine:
//! what a durable commit freed is TRIMmed once no running reader can still
//! reference it, never before, and never while the allocator could hand the
//! range out again.

use super::*;
use crate::mount_opts::Discard;
use narf_filesystem::{DirOps, FileOps};

type Vol = Arc<BtrfsVolume<narf_block::SyncBlock>>;

fn mount(device: &Arc<WritableSparseDevice>) -> Result<Vol, &'static str> {
    mount_writable(device.clone()).map_err(|_| "the image did not mount")
}

fn create(dir: &Arc<dyn DirOps>, name: &str) -> Result<Arc<dyn FileOps>, &'static str> {
    poll_once(dir.create(name))
        .and_then(|r| r.ok())
        .ok_or("create failed")
}

fn put(file: &Arc<dyn FileOps>, data: &[u8]) -> Result<(), &'static str> {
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
    recorded.iter().any(|&(start, blocks)| {
        start < lba_start + lba_len && start + blocks > lba_start
    })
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
    if crate::device_opts::discard_option(Some(Discard::Off), false, true)
        != Some(Discard::Off)
    {
        return Err("an explicit nodiscard did not win over the default");
    }
    if crate::device_opts::discard_option(Some(Discard::Sync), false, true)
        != Some(Discard::Sync)
    {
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
    let (logical, len) = file_data_extent(&vol, file.ino())
        .ok_or("the file has no data extent")?;
    let physical = vol
        .map_logical_stripes(logical)
        .map_err(|_| "the extent did not map")?
        .into_iter()
        .next()
        .ok_or("the extent mapped nowhere")?
        .physical;
    if !matches!(
        poll_once(vol.root().unlink("doomed.bin")),
        Some(Ok(()))
    ) {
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
    let (logical, len) = file_data_extent(&vol, file.ino())
        .ok_or("the file has no data extent")?;
    let physical = vol
        .map_logical_stripes(logical)
        .map_err(|_| "the extent did not map")?
        .into_iter()
        .next()
        .ok_or("the extent mapped nowhere")?
        .physical;
    if !matches!(
        poll_once(vol.root().unlink("doomed.bin")),
        Some(Ok(()))
    ) {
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
    if !matches!(
        poll_once(vol.root().unlink("doomed.bin")),
        Some(Ok(()))
    ) {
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
