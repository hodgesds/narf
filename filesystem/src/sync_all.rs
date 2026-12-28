// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! System-wide sync — Linux `fs/sync.c::ksys_sync`.
//!
//! ```text
//! void ksys_sync(void)
//! {
//!         wakeup_flusher_threads(WB_REASON_SYNC);
//!         iterate_supers(sync_inodes_one_sb, NULL);
//!         iterate_supers(sync_fs_one_sb, &nowait);
//!         iterate_supers(sync_fs_one_sb, &wait);
//!         sync_bdevs(false);
//!         sync_bdevs(true);
//! }
//! ```
//!
//! A filesystem's `syncfs` hook is Linux `sync_filesystem(sb)` for its
//! superblock: one that buffers writes runs `writeback_inodes_sb` and
//! `sync_inodes_sb` ([`crate::writeback`]) and then its own `->sync_fs`; one
//! that writes through commits what it holds (btrfs: a full transaction
//! commit plus device flush). So after waking every flusher the walk here is
//! one `syncfs` per superblock — every filesystem mounted anywhere,
//! deduplicated ([`crate::all_mounted_filesystems`]) — followed by one cache
//! flush per physical disk that this boot may have written.
//!
//! Two callers: `sync(2)`, and `narf_power::orderly::emergency_sync` — the
//! forced fallback of an orderly power-off whose userspace poweroff command
//! could not be started. `reboot(2)` does not sync (Linux: "reboot doesn't
//! sync: do that yourself before calling this").

use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbArc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// [`sync_all`] passes started this boot.
static RUNS: AtomicU64 = AtomicU64::new(0);

/// How many [`sync_all`] passes have started this boot — lets a test prove
/// a path did NOT sync.
pub fn runs() -> u64 {
    RUNS.load(Ordering::Acquire)
}

use crate::{FsError, FsInstance};

/// What one [`sync_all`] pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Distinct filesystems whose `syncfs` was called.
    pub filesystems: usize,
    /// Of those, how many returned an error.
    pub fs_errors: usize,
    /// Disks whose volatile write cache was flushed.
    pub disks_flushed: usize,
    /// Of those, how many flushes failed.
    pub flush_errors: usize,
}

/// `syncfs` one filesystem through its root (or, for a file-rooted mount,
/// its root file).
pub async fn sync_one(fs: &Arc<dyn FsInstance>) -> Result<(), FsError> {
    match fs.root_file() {
        Some(file) => file.syncfs().await,
        None => fs.root().syncfs().await,
    }
}

/// `iterate_supers(sync_fs_one_sb, &wait)` over `filesystems`: every one is
/// synced even if an earlier one fails (Linux `sync(2)` ignores per-sb
/// errors). Returns `(synced, failed)`.
pub async fn sync_filesystems(filesystems: &[Arc<dyn FsInstance>]) -> (usize, usize) {
    let mut failed = 0;
    for fs in filesystems {
        if sync_one(fs).await.is_err() {
            failed += 1;
        }
    }
    (filesystems.len(), failed)
}

/// `sync_bdevs(true)`: flush the volatile write cache of every disk this boot
/// can have written. One flush per physical disk ([`narf_block::disk_policy::DiskId`]) —
/// a partition's flush is the disk's flush — sent through an entry the
/// `narf.disks` policy currently lets write. A disk with no writable entry
/// never received a write from this kernel, so there is nothing of ours in
/// its cache and it is left alone. A device that holds requests back (a
/// suspended mapping) is left alone too: its flush would wait for whoever
/// suspended it, and Linux's `sync(2)` sends a clean block device nothing.
/// So is one of no size, a mapping without a table. Returns
/// `(flushed, failed)`.
pub fn flush_block_devices() -> (usize, usize) {
    // Not held over the flushes: a device someone holds is in use, and
    // cannot be removed, reset or have its partitions read again. A disk in
    // RAM has no cache to flush.
    let mut entries = narf_block::block_devices();
    // A disk before its partitions: one of those only where the disk is
    // read-only.
    entries.sort_by_key(|entry| entry.partno.is_some());
    let devices: Vec<_> = entries
        .into_iter()
        .filter(|entry| !entry.dev.is_ram_backed())
        .map(|entry| (entry.disk, TcbArc::downgrade(&entry.dev)))
        .collect();
    let mut done: Vec<narf_block::disk_policy::DiskId> = Vec::new();
    let mut flushed = 0;
    let mut failed = 0;
    for (disk, dev) in devices {
        let Some(dev) = dev.upgrade() else {
            continue;
        };
        if done.contains(&disk) || dev.is_read_only() || dev.capacity() == 0 || dev.is_suspended() {
            continue;
        }
        done.push(disk);
        flushed += 1;
        if dev.flush().is_err() {
            failed += 1;
        }
    }
    (flushed, failed)
}

/// Linux `ksys_sync`: `syncfs` every mounted filesystem, then flush every
/// disk. Never fails as a whole; the report says what went wrong.
pub async fn sync_all() -> SyncReport {
    RUNS.fetch_add(1, Ordering::AcqRel);
    // Every device starts writing while the walk below syncs them one at a
    // time.
    crate::writeback::wakeup_flusher_threads(crate::writeback::WbReason::Sync);
    let filesystems = crate::all_mounted_filesystems();
    let (n, fs_errors) = sync_filesystems(&filesystems).await;
    let (disks_flushed, flush_errors) = flush_block_devices();
    SyncReport {
        filesystems: n,
        fs_errors,
        disks_flushed,
        flush_errors,
    }
}

mod tests {
    extern crate alloc;

    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::tcb_arena::TcbArc;

    use crate::{DirEntry, DirOps, FileOps, FsFuture, FsInstance};

    #[derive(Debug, Default)]
    struct CountDir {
        syncs: AtomicUsize,
    }

    impl DirOps for CountDir {
        fn lookup(&self, _name: &str) -> Option<Arc<dyn FileOps>> {
            None
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
        fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
            self.syncs.fetch_add(1, Ordering::AcqRel);
            Box::pin(async { Ok(()) })
        }
    }

    #[derive(Debug, Default)]
    struct CountFs {
        root: Arc<CountDir>,
    }

    impl FsInstance for CountFs {
        fn root(&self) -> Arc<dyn DirOps> {
            self.root.clone()
        }
        fn name(&self) -> &str {
            "syncfs-count"
        }
    }

    #[derive(Debug, Default)]
    struct FlushDev {
        flushes: AtomicUsize,
    }

    impl narf_block::BlockDeviceSync for FlushDev {
        fn lba_size(&self) -> u32 {
            512
        }
        fn capacity(&self) -> u64 {
            64
        }
        fn read(
            &self,
            _lba: u64,
            _n: u16,
            _out: &mut [u8],
        ) -> Result<(), narf_block::BlockIoError> {
            Ok(())
        }
        fn write(&self, _lba: u64, _n: u16, _data: &[u8]) -> Result<(), narf_block::BlockIoError> {
            Ok(())
        }
        fn flush(&self) -> Result<(), narf_block::BlockIoError> {
            self.flushes.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
    }

    /// One `sync(2)` pass, waited the way boot code waits a filesystem
    /// future. `sync_all` walks every mount in the kernel, including the
    /// device-backed ones earlier tests left mounted, and their `syncfs`
    /// completes on a device interrupt, so a bounded poll with a no-op
    /// waker cannot finish it.
    /// `sync(2)` from the test runner, with executor rounds between polls
    /// (`__test_drive`): the halting `mount_wait` never ran the writeback
    /// and shutdown workers its passes wait on.
    fn run_sync_all() -> Option<super::SyncReport> {
        crate::__test_drive(super::sync_all(), "sync_all")
    }

    /// `sync(2)`'s walk reaches every superblock exactly once: a
    /// filesystem mounted twice, bind-mounted, and one mounted only in a
    /// private mount namespace are each synced once; then every disk is
    /// flushed once (a disk and its partition are one flush), and a disk the
    /// policy keeps read-only is not touched.
    fn smoke_sync_all_reaches_every_superblock_once() -> TestResult {
        // `sync_all` walks every mount and disk in the kernel, including any
        // an earlier test left behind. Judge the report against a baseline
        // taken before this test's fixtures exist, so only their outcome
        // counts.
        let Some(baseline) = run_sync_all() else {
            return TestResult::Fail("the baseline sync(2) did not finish");
        };
        let auth = crate::bootstrap_mount_authority();
        let shared = Arc::new(CountFs::default());
        let private = Arc::new(CountFs::default());
        let a = "/__narf_sync_a";
        let b = "/__narf_sync_b";
        let c = "/__narf_sync_bind";
        let p = "/__narf_sync_private";
        let reg = crate::registry();
        let Ok(ha) = reg.mount_arc(&auth, a, shared.clone()) else {
            return TestResult::Fail("mount a failed");
        };
        let Ok(hb) = reg.mount_arc(&auth, b, shared.clone()) else {
            return TestResult::Fail("mount b failed");
        };
        let Ok(hc) = reg.bind_mount(&auth, a, c) else {
            return TestResult::Fail("bind mount failed");
        };
        let ns = crate::MountNamespace::snapshot_global();
        if ns.mount_arc(&auth, p, private.clone()).is_err() {
            return TestResult::Fail("private-namespace mount failed");
        }

        let disk = TcbArc::new(FlushDev::default());
        narf_block::register_block_device("narfsync0", disk.clone());
        narf_block::register_partition_device("narfsync0p1", "narfsync0", disk.clone(), None);

        let report = run_sync_all();
        let shared_syncs = shared.root.syncs.load(Ordering::Acquire);
        let private_syncs = private.root.syncs.load(Ordering::Acquire);
        let flushes = disk.flushes.load(Ordering::Acquire);

        // Tearing the private namespace down drops the filesystem's last
        // mount, whose shutdown syncs it once (`deactivate_super`); a second
        // `sync(2)` pass after that skips it.
        drop(ns);
        let settled = crate::__test_flush_deactivations();
        let private_shutdown = private.root.syncs.load(Ordering::Acquire);
        let _ = run_sync_all();
        let private_after = private.root.syncs.load(Ordering::Acquire);

        narf_block::unregister_block_device("narfsync0p1");
        narf_block::unregister_block_device("narfsync0");
        let _ = reg.unmount(&hc, c);
        let _ = reg.unmount(&hb, b);
        let _ = reg.unmount(&ha, a);

        let Some(report) = report else {
            return TestResult::Fail("sync(2) did not finish");
        };
        if !settled {
            return TestResult::Fail("the dropped namespace's shutdown did not settle");
        }
        if shared_syncs != 1 {
            return TestResult::Fail("a filesystem mounted three ways must be synced exactly once");
        }
        if private_syncs != 1 {
            return TestResult::Fail("a filesystem in a private mount namespace was not synced");
        }
        if private_shutdown != 2 {
            return TestResult::Fail("tearing a namespace down did not sync its last mount");
        }
        if private_after != private_shutdown {
            return TestResult::Fail("a dropped namespace's filesystem was still synced");
        }
        if flushes != 1 {
            return TestResult::Fail("a disk and its partition must get exactly one flush");
        }
        if report.fs_errors > baseline.fs_errors
            || report.flush_errors > baseline.flush_errors
            || report.filesystems < baseline.filesystems + 2
        {
            return TestResult::Fail("sync report inconsistent");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/sync",
        smoke_sync_all_reaches_every_superblock_once
    );

    /// A disk that the `narf.disks` policy keeps read-only received no write
    /// from this boot, so it gets no flush either.
    fn smoke_sync_all_skips_read_only_disks() -> TestResult {
        use narf_block::disk_policy::{self, DiskPolicy};
        let disk = TcbArc::new(FlushDev::default());
        disk_policy::__set_policy_for_test(Some(DiskPolicy::RootRo));
        narf_block::register_block_device("narfsyncro0", disk.clone());
        let (_, _) = super::flush_block_devices();
        let flushes = disk.flushes.load(Ordering::Acquire);
        narf_block::unregister_block_device("narfsyncro0");
        disk_policy::__set_policy_for_test(None);
        if flushes != 0 {
            return TestResult::Fail("a read-only disk was flushed");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/sync", smoke_sync_all_skips_read_only_disks);
}
