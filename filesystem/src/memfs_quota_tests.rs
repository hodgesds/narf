// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): mm/shmem.c (shmem_recalc_inode,
// shmem_undo_range), fs/quota/dquot.c (__dquot_transfer).
// Linux kernel credits: see LICENSES.md.

//! Whose quota the blocks of a tmpfs file count against.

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
    // One of the pages that go is mapped, and stays charged for it.
    if file.mmap_fault(3 * PAGE_SIZE).is_err() {
        return TestResult::Fail("fault failed");
    }
    file.data.lock().len = PAGE_SIZE;
    let removed = file.take_tail(PAGE_SIZE);
    if removed.len() != 3 || run(file.set_owners(0, NEW)).is_err() {
        return TestResult::Fail("chown during a truncate failed");
    }
    if used(OLD) != 0 || used(NEW) != 5 {
        return TestResult::Fail("chown left a part of the charge behind");
    }
    file.let_go(removed);
    if used(OLD) != 0 || used(NEW) != 3 {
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
