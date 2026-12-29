// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4): mm/shmem.c (shmem_recalc_inode, shmem_undo_range,
// shmem_fallocate, shmem_writeout), fs/quota/dquot.c (__dquot_transfer).
// Linux kernel credits: see LICENSES.md.

//! Whose quota the blocks of a tmpfs file count against, and what reclaim gets of them while
//! a call makes them.

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

/// What `run` answers for a future of a tmpfs, which never waits.
fn run<T>(mut future: FsFuture<'_, T>) -> Result<T, FsError> {
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    match core::future::Future::poll(future.as_mut(), &mut context) {
        core::task::Poll::Ready(done) => done,
        core::task::Poll::Pending => Err(FsError::TryAgain),
    }
}

/// A file that changes its group while a truncate of it lets the pages go takes
/// the whole charge along: the old group is left with none, and the new one with
/// what the file still has.
fn tmpfs_truncate_releases_the_blocks_of_the_owner() -> TestResult {
    const OLD: u32 = 4301;
    const NEW: u32 = 4302;
    const PAGE: &[u8] = &[1; PAGE_SIZE as usize];
    let Ok(fs) = TmpFs::from_options_with_total("grpquota,size=1M", 4096, 0, 0) else {
        return TestResult::Fail("tmpfs with group quota was refused");
    };
    let superblock = &fs.inner.superblock;
    let used = |gid| {
        fs.quota_get(QuotaKind::Group, gid)
            .map_or(0, |quota| quota.blocks_used)
    };
    let Ok(file) = MemFile::new_with_attrs(superblock, &[], 0o600, 0, OLD) else {
        return TestResult::Fail("no file");
    };
    // Something else of the new group's, which stays charged.
    let Ok(other) = MemFile::new_with_attrs(superblock, &[], 0o600, 0, NEW) else {
        return TestResult::Fail("no second file");
    };
    for index in 0..4 {
        if run(file.write(index * PAGE_SIZE, PAGE)) != Ok(PAGE.len()) {
            return TestResult::Fail("write failed");
        }
    }
    if run(other.write(0, PAGE)) != Ok(PAGE.len()) || used(OLD) != 4 || used(NEW) != 1 {
        return TestResult::Fail("the writes were not charged to the groups of the files");
    }
    file.data.lock().len = PAGE_SIZE;
    let Ok(removed) = file.take_tail(PAGE_SIZE) else {
        return TestResult::Fail("a page is not in memory");
    };
    if removed.len() != 3 || run(file.set_owners(0, NEW)).is_err() {
        return TestResult::Fail("chown during a truncate failed");
    }
    if used(OLD) != 0 || used(NEW) != 5 {
        return TestResult::Fail("chown left a part of the charge behind");
    }
    file.let_go(PAGE_SIZE, removed);
    if used(OLD) != 0 || used(NEW) != 2 {
        return TestResult::Fail("the blocks were not given back to the file's group");
    }
    drop(file);
    if used(NEW) != 1 {
        return TestResult::Fail("a file that is gone is still charged");
    }
    if run(other.truncate(0)).is_err() || used(NEW) != 0 {
        return TestResult::Fail("a truncate does not give the block back");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/tmpfs",
    tmpfs_truncate_releases_the_blocks_of_the_owner
);

/// While a `fallocate` is under way reclaim leaves the pages that it has made alone, and the
/// call counts how often it was asked. Once that is more often than it has made pages, it ends
/// with `ENOMEM` (`shmem_falloc.nr_unswapped`). Afterwards they are pages like others.
fn tmpfs_fallocate_keeps_its_pages_until_it_is_done() -> TestResult {
    let Ok(fs) = TmpFs::from_options_with_total("size=64K", 4096, 0, 0) else {
        return TestResult::Fail("no tmpfs");
    };
    let Ok(file) = MemFile::new(&fs.inner.superblock, &[]) else {
        return TestResult::Fail("no file");
    };
    let running = RunningCall::begin(&file.data);
    let (call, pages) = (running.call, &file);
    let preallocate = |first, stop| {
        run(Box::pin(async move {
            Ok(pages.preallocate_all(first, stop, call).await)
        }))
    };
    if preallocate(0, 2) != Ok(Ok(())) {
        return TestResult::Fail("preallocation failed");
    }
    if !file.data.refuses(0) || !file.data.refuses(1) || file.data.refuses(2) {
        return TestResult::Fail("reclaim gets the pages of a call that is not done");
    }
    if preallocate(2, 3) != Ok(Ok(())) {
        return TestResult::Fail("a call must go on while it is asked for no more than it made");
    }
    if !file.data.refuses(0) || !file.data.refuses(0) {
        return TestResult::Fail("a page of the call is no longer its own");
    }
    let ended = preallocate(3, 4);
    drop(running);
    if ended != Ok(Err((4, FsError::OutOfMemory))) {
        return TestResult::Fail("a call that reclaim presses for its pages goes on");
    }
    if file.data.refuses(0) {
        return TestResult::Fail("a page is kept after its call has ended");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/tmpfs",
    tmpfs_fallocate_keeps_its_pages_until_it_is_done
);
