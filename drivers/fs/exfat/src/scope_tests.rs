// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the driver may have reclaimed for an allocation that it makes with a lock of the
//! volume held.

use alloc::sync::Arc;
use core::future::Future;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_block::ram::RamBlockDevice;
use narf_block::{
    BlockCompletion, BlockDevice, BlockFeature, BlockRequest, CancelResult, LbaRange,
};
use narf_filesystem::{FileOps, FsError, FsInstance};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_memory::context::alloc_flags;

use super::tests::{build_exfat_image, poll_once};
use super::volume::ExfatVolume;

/// A disk that counts the requests whose maker could have a filesystem entered for memory.
struct Watched {
    disk: Arc<RamBlockDevice>,
    outside: AtomicU32,
}

impl Watched {
    fn look(&self) {
        if alloc_flags().may_enter_fs() {
            self.outside.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl BlockDevice for Watched {
    fn logical_block_size(&self) -> u32 {
        self.disk.logical_block_size()
    }
    fn physical_block_size(&self) -> u32 {
        self.disk.physical_block_size()
    }
    fn capacity_blocks(&self) -> u64 {
        self.disk.capacity_blocks()
    }
    fn supports(&self, feature: BlockFeature) -> bool {
        self.disk.supports(feature)
    }
    fn submit(&self, req: BlockRequest) -> impl Future<Output = BlockCompletion> + Send {
        self.look();
        self.disk.submit(req)
    }
    async fn flush(&self) {
        self.look();
    }
    async fn discard(&self, _range: LbaRange) {}
    async fn cancel(&self, _tag: u64) -> CancelResult {
        CancelResult::NotFound
    }
}

/// Reclaim enters no filesystem for what an operation allocates, since the volume is locked
/// meanwhile (`exfat_cache_alloc` has `GFP_NOFS`).
fn smoke_exfat_allocates_without_a_filesystem() -> TestResult {
    const LEN: usize = 1536;

    if !alloc_flags().may_enter_fs() {
        return TestResult::Skip("the test itself is in a scope");
    }
    let device = Arc::new(Watched {
        disk: RamBlockDevice::from_image(512, build_exfat_image("HELLO.TXT", b"hello")),
        outside: AtomicU32::new(0),
    });
    let mounted = poll_once(ExfatVolume::mount(device.clone(), DomainId::DRIVER_0));
    let Some(Ok(volume)) = mounted else {
        return TestResult::Fail("mount failed");
    };
    if device.outside.swap(0, Ordering::Relaxed) == 0 {
        return TestResult::Fail("the disk did not see the requests of a mount");
    }
    let root = volume.root();
    let used = || -> Option<Result<(), FsError>> {
        let file: narf_lib::tcb_arena::TcbArc<dyn FileOps> = match poll_once(root.create("NEW"))? {
            Ok(file) => file,
            Err(error) => return Some(Err(error)),
        };
        let wrote = poll_once(file.write(0, &[7; LEN]))?;
        let read = poll_once(file.read(0, &mut [0; LEN]))?;
        Some(
            wrote
                .and(read)
                .and(poll_once(file.truncate(512))?)
                .and(poll_once(file.fsync(false))?)
                .and(poll_once(root.lookup_async("NEW"))?.map(drop))
                .and(poll_once(root.unlink("NEW"))?),
        )
    };
    if used() != Some(Ok(())) {
        return TestResult::Fail("the file could not be used");
    }
    if device.outside.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("an operation could enter a filesystem to have memory");
    }
    if !alloc_flags().may_enter_fs() {
        return TestResult::Fail("the scope of an operation outlived it");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_allocates_without_a_filesystem
);
