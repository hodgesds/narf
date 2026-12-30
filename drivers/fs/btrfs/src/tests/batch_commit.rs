// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_filesystem::{FileOps, FsInstance};
use narf_lib::tcb_arena::TcbArc;

/// A small workload that fits this fixture still amortizes its commit once.
/// The larger workloads exercise metadata-pressure reclamation; they may need
/// several transactions to preserve commit space.
fn smoke_btrfs_small_batch_commits_once() -> TestResult {
    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        _ => return TestResult::Fail("batch fixture did not mount"),
    };
    let root = vol.root();
    if !matches!(poll_once(root.create("warmup")), Some(Ok(_)))
        || !matches!(poll_once(vol.sync_to_disk()), Some(Ok(())))
    {
        return TestResult::Fail("batch warmup failed");
    }
    let before = vol.superblock().generation;
    for i in 0..8 {
        if !matches!(
            poll_once(root.create(&alloc::format!("small-{i}"))),
            Some(Ok(_))
        ) {
            return TestResult::Fail("small batch create failed");
        }
    }
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(())))
        || vol.superblock().generation != before + 1
    {
        return TestResult::Fail("small batch did not commit exactly once");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_small_batch_commits_once);

/// Operations of one transaction, counted by the commits and reservation
/// refusals around them.
fn many_operations() -> Result<(), &'static str> {
    use core::sync::atomic::Ordering::Relaxed;
    let vol = mount_sparse(FIXTURE_FST_SPARSE).map_err(|_| "fixture did not mount")?;
    let file: TcbArc<dyn FileOps> = poll_once(vol.root().create("ops.dat"))
        .and_then(|r| r.ok())
        .ok_or("create failed")?;
    if !matches!(poll_once(file.write(0, b"seed")), Some(Ok(4)))
        || !matches!(poll_once(vol.sync_to_disk()), Some(Ok(())))
    {
        return Err("seed write failed");
    }
    let generation = vol.superblock().generation;
    let commits = vol.commit_stats().commits.load(Relaxed);
    let refusals = vol.commit_stats().reserve_refusals.load(Relaxed);
    // Each write rewrites the same inline extent and inode item: one staged
    // operation, no growth in what the commit has to record.
    for i in 0..600u32 {
        if !matches!(poll_once(file.write(0, &i.to_le_bytes())), Some(Ok(4))) {
            return Err("write failed");
        }
    }
    if vol.commit_stats().reserve_refusals.load(Relaxed) != refusals {
        return Err("the workload ran into the metadata reserve: it no longer tests the count");
    }
    if vol.superblock().generation != generation
        || vol.commit_stats().commits.load(Relaxed) != commits
    {
        return Err("a transaction committed on its operation count");
    }
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(())))
        || vol.superblock().generation != generation + 1
        || vol.commit_stats().commits.load(Relaxed) != commits + 1
    {
        return Err("600 operations did not commit as one transaction");
    }
    let mut last = [0u8; 4];
    if !matches!(poll_once(file.read(0, &mut last)), Some(Ok(4))) || last != 599u32.to_le_bytes() {
        return Err("the file does not hold the last write");
    }
    Ok(())
}

/// Linux ends a transaction on its age, on space pressure or on request,
/// never on a count of operations (`transaction_kthread`, `flush_space`):
/// 600 small writes stay in the transaction they started in. The cap this
/// driver had committed after the 512th.
fn smoke_btrfs_many_operations_one_transaction() -> TestResult {
    match many_operations() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_many_operations_one_transaction
);
