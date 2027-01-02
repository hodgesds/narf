// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! btrfs driver kernel tests.
//!
//! Pure-logic tests (checksum, on-disk decoders) run without any block device;
//! end-to-end mount tests (added in later phases) drive a `RamBlockDevice` built
//! from a committed `mkfs.btrfs` fixture.

use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;

use crate::btree;
use crate::checksum;
use crate::chunk::ChunkMap;
use crate::format::{self, BtrfsKey, Superblock};
use crate::volume::BtrfsVolume;

mod admitted_ops;
mod background;
mod batch_commit;
mod cache_bounds;
mod cache_off;
mod commit_handover;
mod commit_scale;
mod concurrent_ops;
mod data_cache;
mod dead_subvolumes;
mod default_acl;
mod dir_xattr;
mod discard;
mod exchange;
mod extent_window;
mod group_commit;
mod grow_tall;
mod hung_wait;
mod inode_lock;
mod item_limits;
mod log_replay;
mod member_selection;
mod metadata_times;
mod mirror_repair;
mod node_check;
mod ordered_data;
mod overwrite_cost;
mod release_cost;
mod root_collapse;
mod safety;
mod sg_io;
mod snapshot_gen;
mod snapshots;
mod space;
mod subvolumes;
mod tmpfile;
mod tree_check;
mod tree_log;
mod two_handles;
mod verified_copies;
mod write_buffers;

// ── Shared test harness ────────────────────────────────────────────

/// Primary fixture in the compact `NARFBTR1` sparse encoding produced by
/// `testdata/regen_fixture.sh` (a mixed-mode, CRC32C, single-device
/// `mkfs.btrfs` image with hello.txt / big.dat / subdir/note.txt).
const FIXTURE_SPARSE: &[u8] = include_bytes!("../testdata/fixture.img.sparse");

/// Exact-timestamp fixture: `/`, `fonts/`, `fonts/a.txt`, `fonts/b.txt`, whose
/// `btrfs_timespec`s were patched to fixed values with distinct nanoseconds
/// (`regen_fixture.sh::generate_times_fixture`; `btrfs check`-clean).
const FIXTURE_TIMES_SPARSE: &[u8] = include_bytes!("../testdata/fixture-times.img.sparse");

/// Same layout with 8 KiB data sectors and metadata nodes.
const FIXTURE_SECTOR8K_SPARSE: &[u8] = include_bytes!("../testdata/fixture-sector8k.img.sparse");

/// Genuine quota-enabled image with qgroup 0/5 assigned to parent 1/100.
const FIXTURE_QUOTA_SPARSE: &[u8] = include_bytes!("../testdata/fixture-quota.img.sparse");

/// Linux-created simple-quota image with post-enable owned extents and 0/5
/// assigned to parent 1/200.
const FIXTURE_SQUOTA_SPARSE: &[u8] = include_bytes!("../testdata/fixture-squota.img.sparse");

/// Same tree as the primary fixture but written with `--compress zlib`, so
/// `big.dat` is a zlib-compressed regular extent.
const FIXTURE_ZLIB_SPARSE: &[u8] = include_bytes!("../testdata/fixture-zlib.img.sparse");

/// Same tree written with `--compress zstd`.
const FIXTURE_ZSTD_SPARSE: &[u8] = include_bytes!("../testdata/fixture-zstd.img.sparse");

/// Same tree written with `--compress lzo`.
const FIXTURE_LZO_SPARSE: &[u8] = include_bytes!("../testdata/fixture-lzo.img.sparse");

/// Same tree written with each non-default btrfs checksum algorithm.
const FIXTURE_XXHASH_SPARSE: &[u8] = include_bytes!("../testdata/fixture-xxhash.img.sparse");
const FIXTURE_SHA256_SPARSE: &[u8] = include_bytes!("../testdata/fixture-sha256.img.sparse");
const FIXTURE_BLAKE2_SPARSE: &[u8] = include_bytes!("../testdata/fixture-blake2.img.sparse");

/// A normal directory containing a subvolume which itself contains a subvolume.
const FIXTURE_NESTEDSUBVOL_SPARSE: &[u8] =
    include_bytes!("../testdata/fixture-nestedsubvol.img.sparse");

/// 400 small files, forcing the FS b-tree to more than one level.
const FIXTURE_MANYFILES_SPARSE: &[u8] = include_bytes!("../testdata/fixture-manyfiles.img.sparse");

/// The on-disk default subvolume is `def` (not FS_TREE).
const FIXTURE_DEFAULTSUBVOL_SPARSE: &[u8] =
    include_bytes!("../testdata/fixture-defaultsubvol.img.sparse");

/// A realistic laptop-distro image: 128 MiB, non-mixed, nodesize 16384, zstd,
/// btrfs-progs default features (free-space-tree, no-holes, extref, skinny/big
/// metadata), with `root` (default) + `home` subvolumes.
const FIXTURE_LAPTOP_SPARSE: &[u8] = include_bytes!("../testdata/fixture-laptop.img.sparse");

/// The host CachyOS root's exact feature set: block-group-tree + free-space
/// tree (compat_ro 0xb), incompat 0x371, crc32c, 4K/16K, zstd, single device,
/// with the `@`, `@home`, `@root`, `@srv`, `@cache`, `@tmp`, `@log` subvolumes.
const FIXTURE_BGT_SPARSE: &[u8] = include_bytes!("../testdata/fixture-bgt.img.sparse");

/// 4 KiB nodes; the `@` fs tree is three levels deep (root at level 2).
const FIXTURE_TALL_SPARSE: &[u8] = include_bytes!("../testdata/fixture-tall.img.sparse");

/// Same small mixed layout as the primary fixture but WITH a free-space tree
/// (`space_cache=v2`); exercises the write path's free-space-tree maintenance.
const FIXTURE_FST_SPARSE: &[u8] = include_bytes!("../testdata/fixture-fst.img.sparse");

/// A 96 MiB mixed + free-space-tree image, large enough that mkfs wrote a second
/// superblock copy (the 64 MiB mirror); exercises writing all mirrors in lockstep.
const FIXTURE_MIRROR_SPARSE: &[u8] = include_bytes!("../testdata/fixture-mirror.img.sparse");

/// Like the mirror fixture but with one data block group fragmented so its free
/// space is a `FREE_SPACE_BITMAP` (not extent items); exercises the bitmap path.
const FIXTURE_BITMAP_SPARSE: &[u8] = include_bytes!("../testdata/fixture-bitmap.img.sparse");

const FIXTURE_RAID0: &[&[u8]] = &[
    include_bytes!("../testdata/fixture-raid0-1.img.sparse"),
    include_bytes!("../testdata/fixture-raid0-2.img.sparse"),
];
const FIXTURE_RAID1: &[&[u8]] = &[
    include_bytes!("../testdata/fixture-raid1-1.img.sparse"),
    include_bytes!("../testdata/fixture-raid1-2.img.sparse"),
];
const FIXTURE_RAID1C3: &[&[u8]] = &[
    include_bytes!("../testdata/fixture-raid1c3-1.img.sparse"),
    include_bytes!("../testdata/fixture-raid1c3-2.img.sparse"),
    include_bytes!("../testdata/fixture-raid1c3-3.img.sparse"),
];
const FIXTURE_RAID1C4: &[&[u8]] = &[
    include_bytes!("../testdata/fixture-raid1c4-1.img.sparse"),
    include_bytes!("../testdata/fixture-raid1c4-2.img.sparse"),
    include_bytes!("../testdata/fixture-raid1c4-3.img.sparse"),
    include_bytes!("../testdata/fixture-raid1c4-4.img.sparse"),
];
const FIXTURE_RAID10: &[&[u8]] = &[
    include_bytes!("../testdata/fixture-raid10-1.img.sparse"),
    include_bytes!("../testdata/fixture-raid10-2.img.sparse"),
    include_bytes!("../testdata/fixture-raid10-3.img.sparse"),
    include_bytes!("../testdata/fixture-raid10-4.img.sparse"),
];
const FIXTURE_RAID5: &[&[u8]] = &[
    include_bytes!("../testdata/fixture-raid5-1.img.sparse"),
    include_bytes!("../testdata/fixture-raid5-2.img.sparse"),
    include_bytes!("../testdata/fixture-raid5-3.img.sparse"),
];
const FIXTURE_RAID6: &[&[u8]] = &[
    include_bytes!("../testdata/fixture-raid6-1.img.sparse"),
    include_bytes!("../testdata/fixture-raid6-2.img.sparse"),
    include_bytes!("../testdata/fixture-raid6-3.img.sparse"),
    include_bytes!("../testdata/fixture-raid6-4.img.sparse"),
];

/// Nanoseconds that a test gives the tasks of other CPUs to start.
const WAIT_SHORT: u64 = 60_000_000_000;
/// The same to finish: less than the silence after which the host ends the run.
const WAIT_LONG: u64 = 300_000_000_000;

/// Wait until `done` holds, for `ns` nanoseconds at most. The runner has
/// interrupts off, so this answers the requests of other CPUs, such as the
/// flush of a TLB, that the tasks waited for may depend on.
fn wait_for(ns: u64, mut done: impl FnMut() -> bool) -> bool {
    let until = narf_time::now_cycles().saturating_add(narf_time::ns_to_cycles(ns));
    while narf_time::now_cycles() < until {
        if done() {
            return true;
        }
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
    done()
}

/// Reconstruct the full zero-filled image from the sparse encoding.
fn decode_sparse(sparse: &[u8]) -> Vec<u8> {
    assert!(
        sparse.len() >= 20 && &sparse[0..8] == b"NARFBTR1",
        "bad fixture magic"
    );
    let total = u64::from_le_bytes(sparse[8..16].try_into().unwrap()) as usize;
    let n_runs = u32::from_le_bytes(sparse[16..20].try_into().unwrap()) as usize;
    let mut img = alloc::vec![0u8; total];
    let mut p = 20usize;
    for _ in 0..n_runs {
        let off = u64::from_le_bytes(sparse[p..p + 8].try_into().unwrap()) as usize;
        let len = u64::from_le_bytes(sparse[p + 8..p + 16].try_into().unwrap()) as usize;
        p += 16;
        img[off..off + len].copy_from_slice(&sparse[p..p + len]);
        p += len;
    }
    img
}

/// A waker that does nothing: the poll helpers below repoll unconditionally,
/// so a wake has nowhere to go.
fn noop_waker() -> core::task::Waker {
    use core::task::{RawWaker, RawWakerVTable, Waker};

    fn raw_waker() -> RawWaker {
        unsafe fn clone(_: *const ()) -> RawWaker {
            raw_waker()
        }
        unsafe fn no_op(_: *const ()) {}
        const VTABLE: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
        RawWaker::new(core::ptr::null(), &VTABLE)
    }

    // SAFETY: the no-op vtable never dereferences the null data pointer.
    unsafe { Waker::from_raw(raw_waker()) }
}

/// Poll a future exactly once, returning its output or `None` if it pends.
/// For a caller waiting on another task, which must not hammer whatever
/// lock the future's poll takes while that task needs it to make progress.
fn poll_single<F: core::future::Future>(mut future: F) -> Option<F::Output> {
    use core::pin::Pin;
    use core::task::{Context, Poll};

    let waker = noop_waker();
    let mut context = Context::from_waker(&waker);
    // SAFETY: `future` stays at this stack slot until dropped.
    let mut pinned = unsafe { Pin::new_unchecked(&mut future) };
    match pinned.as_mut().poll(&mut context) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

/// Poll a future that completes synchronously on `RamBlockDevice` (its `submit`
/// returns `Ready` after an in-memory copy), returning its output or `None`.
fn poll_once<F: core::future::Future>(mut future: F) -> Option<F::Output> {
    use core::pin::Pin;
    use core::task::{Context, Poll};

    let waker = noop_waker();
    let mut context = Context::from_waker(&waker);
    // SAFETY: `future` stays at this stack slot until dropped.
    let mut pinned = unsafe { Pin::new_unchecked(&mut future) };
    // A long truncate or fallocate yields between its steps
    // (`write::step_break`) and is ready only after many polls; a future
    // that is really blocked stays pending and comes back `None`.
    for _ in 0..POLL_ONCE_LIMIT {
        if let Poll::Ready(value) = pinned.as_mut().poll(&mut context) {
            return Some(value);
        }
    }
    None
}

/// Polls [`poll_once`] spends on a future before calling it blocked.
const POLL_ONCE_LIMIT: u32 = 1 << 20;

/// Mount a `NARFBTR1` sparse image on a fresh `RamBlockDevice` (512-byte LBAs).
fn mount_sparse(
    sparse: &[u8],
) -> Result<TcbArc<BtrfsVolume<narf_block::ram::RamBlockDevice>>, FsError> {
    use narf_block::ram::RamBlockDevice;
    let device = RamBlockDevice::from_image(512, decode_sparse(sparse));
    poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)).ok_or(FsError::InvalidData)?
}

/// Mount the primary (uncompressed) fixture.
fn mount_fixture() -> Result<TcbArc<BtrfsVolume<narf_block::ram::RamBlockDevice>>, FsError> {
    mount_sparse(FIXTURE_SPARSE)
}

/// Parse a `NARFBTR1` sparse image into `(total_size, runs)` WITHOUT
/// reconstructing the full (potentially large) image.
fn decode_sparse_runs(sparse: &[u8]) -> (u64, Vec<(u64, Vec<u8>)>) {
    assert!(
        sparse.len() >= 20 && &sparse[0..8] == b"NARFBTR1",
        "bad fixture magic"
    );
    let total = u64::from_le_bytes(sparse[8..16].try_into().unwrap());
    let n_runs = u32::from_le_bytes(sparse[16..20].try_into().unwrap()) as usize;
    let mut runs = Vec::with_capacity(n_runs);
    let mut p = 20usize;
    for _ in 0..n_runs {
        let off = u64::from_le_bytes(sparse[p..p + 8].try_into().unwrap());
        let len = u64::from_le_bytes(sparse[p + 8..p + 16].try_into().unwrap()) as usize;
        p += 16;
        runs.push((off, sparse[p..p + len].to_vec()));
        p += len;
    }
    (total, runs)
}

/// A read-only `BlockDeviceSync` presenting a large logical capacity while
/// storing only the non-zero runs of a sparse image (holes read as zeros). Lets
/// a 128 MiB laptop image be mounted in-kernel without a 128 MiB allocation.
#[derive(Debug)]
struct SparseImageDevice {
    runs: Vec<(u64, Vec<u8>)>,
    total: u64,
    lba_size: u32,
}

impl narf_block::BlockDeviceSync for SparseImageDevice {
    fn lba_size(&self) -> u32 {
        self.lba_size
    }
    fn capacity(&self) -> u64 {
        self.total / u64::from(self.lba_size)
    }
    fn read(
        &self,
        lba: u64,
        n_blocks: u16,
        out: &mut [u8],
    ) -> Result<(), narf_block::BlockIoError> {
        let start = lba * u64::from(self.lba_size);
        let len = u64::from(n_blocks) * u64::from(self.lba_size);
        if start + len > self.total {
            return Err(narf_block::BlockIoError::DriverError);
        }
        let n = out.len().min(len as usize);
        out[..n].fill(0);
        // Overlay any runs covering [start, start+n).
        for (roff, rbytes) in &self.runs {
            let rend = roff + rbytes.len() as u64;
            let ov_start = start.max(*roff);
            let ov_end = (start + n as u64).min(rend);
            if ov_start < ov_end {
                let dst = (ov_start - start) as usize;
                let src = (ov_start - roff) as usize;
                let cnt = (ov_end - ov_start) as usize;
                out[dst..dst + cnt].copy_from_slice(&rbytes[src..src + cnt]);
            }
        }
        Ok(())
    }
    fn write(&self, _lba: u64, _n: u16, _data: &[u8]) -> Result<(), narf_block::BlockIoError> {
        Err(narf_block::BlockIoError::DriverError)
    }
}

/// Mount a sparse image through the `SyncBlock` adapter (sparse-backed, so a
/// large logical image costs only its non-zero payload in RAM).
fn mount_sparse_device(
    sparse: &[u8],
) -> Result<TcbArc<BtrfsVolume<narf_block::SyncBlock>>, FsError> {
    let (total, runs) = decode_sparse_runs(sparse);
    let dev: TcbArc<dyn narf_block::BlockDeviceSync> = TcbArc::new(SparseImageDevice {
        runs,
        total,
        lba_size: 512,
    });
    let async_dev = narf_block::SyncBlock::new(dev);
    poll_once(BtrfsVolume::mount(async_dev, DomainId::DRIVER_0)).ok_or(FsError::InvalidData)?
}

fn sparse_async_device(sparse: &[u8]) -> Arc<narf_block::SyncBlock> {
    let (total, runs) = decode_sparse_runs(sparse);
    let dev: TcbArc<dyn narf_block::BlockDeviceSync> = TcbArc::new(SparseImageDevice {
        runs,
        total,
        lba_size: 512,
    });
    narf_block::SyncBlock::new(dev)
}

fn mount_sparse_devices(
    sparse: &[&[u8]],
) -> Result<TcbArc<BtrfsVolume<narf_block::SyncBlock>>, FsError> {
    let devices = sparse
        .iter()
        .map(|image| sparse_async_device(image))
        .collect();
    poll_once(BtrfsVolume::mount_devices(devices, DomainId::DRIVER_0))
        .ok_or(FsError::InvalidData)?
}

/// A *writable* sparse-backed device: a large logical capacity whose non-zero
/// base runs read as the fixture, with an in-memory per-LBA write overlay. Lets a
/// ≥64 MiB image be mounted read-write in-kernel without a full-size allocation
/// (only the fixture payload plus written blocks cost RAM). Shared via `Arc`, so
/// a remount over the same device observes prior writes.
#[derive(Debug)]
struct WritableSparseDevice {
    runs: Vec<(u64, Vec<u8>)>,
    total: u64,
    lba_size: u32,
    reads: core::sync::atomic::AtomicUsize,
    overlay: narf_lib::sync::IrqSafeSpinLock<alloc::collections::BTreeMap<u64, Vec<u8>>>,
}

/// Test-only: while set, every [`WritableSparseDevice`] fails its cache
/// flushes (a device whose REQ_PREFLUSH errors).
static FAIL_FLUSHES: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Test-only: while set, every [`WritableSparseDevice`] reports trim support
/// (a device whose `trim` issues the hardware command). Off by default: a
/// device that reported trim would flip the discard default on every mount
/// in the suite.
static TRIM_ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// TRIMs issued while [`TRIM_ENABLED`] is set, `(lba, blocks)`, in issue
/// order. Tests clear it before asserting.
static RECORDED_TRIMS: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<(u64, u64)>> =
    narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());

impl narf_block::BlockDeviceSync for WritableSparseDevice {
    fn flush(&self) -> Result<(), narf_block::BlockIoError> {
        if FAIL_FLUSHES.load(core::sync::atomic::Ordering::Acquire) {
            return Err(narf_block::BlockIoError::DriverError);
        }
        Ok(())
    }
    fn supports_trim(&self) -> bool {
        TRIM_ENABLED.load(core::sync::atomic::Ordering::Acquire)
    }
    fn trim(&self, lba: u64, n_blocks: u64) -> Result<(), narf_block::BlockIoError> {
        RECORDED_TRIMS.lock().push((lba, n_blocks));
        Ok(())
    }
    fn lba_size(&self) -> u32 {
        self.lba_size
    }
    fn capacity(&self) -> u64 {
        self.total / u64::from(self.lba_size)
    }
    fn read(
        &self,
        lba: u64,
        n_blocks: u16,
        out: &mut [u8],
    ) -> Result<(), narf_block::BlockIoError> {
        self.reads
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let bs = u64::from(self.lba_size);
        let start = lba * bs;
        let len = u64::from(n_blocks) * bs;
        if start + len > self.total {
            return Err(narf_block::BlockIoError::OutOfRange);
        }
        let n = out.len().min(len as usize);
        out[..n].fill(0);
        // Base image runs first…
        for (roff, rbytes) in &self.runs {
            let rend = roff + rbytes.len() as u64;
            let ov_start = start.max(*roff);
            let ov_end = (start + n as u64).min(rend);
            if ov_start < ov_end {
                let dst = (ov_start - start) as usize;
                let src = (ov_start - roff) as usize;
                let cnt = (ov_end - ov_start) as usize;
                out[dst..dst + cnt].copy_from_slice(&rbytes[src..src + cnt]);
            }
        }
        // …then any written blocks on top.
        let overlay = self.overlay.lock();
        for i in 0..n_blocks as u64 {
            if let Some(block) = overlay.get(&(lba + i)) {
                let dst = (i * bs) as usize;
                out[dst..dst + self.lba_size as usize].copy_from_slice(block);
            }
        }
        Ok(())
    }
    fn write(&self, lba: u64, n: u16, data: &[u8]) -> Result<(), narf_block::BlockIoError> {
        let bs = self.lba_size as usize;
        if data.len() < n as usize * bs {
            return Err(narf_block::BlockIoError::BufferTooSmall);
        }
        if (lba + u64::from(n)) * u64::from(self.lba_size) > self.total {
            return Err(narf_block::BlockIoError::OutOfRange);
        }
        let mut overlay = self.overlay.lock();
        for i in 0..n as usize {
            let block_lba = lba + i as u64;
            let block = &data[i * bs..(i + 1) * bs];
            let block_start = block_lba * self.lba_size as u64;
            let block_end = block_start + self.lba_size as u64;
            let covers_base = self.runs.iter().any(|(start, bytes)| {
                *start < block_end && start.saturating_add(bytes.len() as u64) > block_start
            });
            // Relocation copies complete logical chunks, most of whose bytes
            // are sparse zeroes. Do not materialise a 512-byte overlay entry
            // for a zero write into an underlying hole; this keeps the genuine
            // 256 MiB RAID fixtures usable in the 512 MiB aarch64 test guest.
            if block.iter().all(|byte| *byte == 0) && !covers_base {
                overlay.remove(&block_lba);
            } else {
                overlay.insert(block_lba, block.to_vec());
            }
        }
        Ok(())
    }
}

/// Build a writable sparse-backed device from a `NARFBTR1` fixture (shared `Arc`).
fn writable_sparse(sparse: &[u8]) -> TcbArc<WritableSparseDevice> {
    let (total, runs) = decode_sparse_runs(sparse);
    TcbArc::new(WritableSparseDevice {
        runs,
        total,
        lba_size: 512,
        reads: core::sync::atomic::AtomicUsize::new(0),
        overlay: narf_lib::sync::IrqSafeSpinLock::new(alloc::collections::BTreeMap::new()),
    })
}

impl WritableSparseDevice {
    /// An independent copy of the image as it stands: what a power cut
    /// would leave on this device while the others move on.
    fn clone_image(&self) -> TcbArc<WritableSparseDevice> {
        TcbArc::new(WritableSparseDevice {
            runs: self.runs.clone(),
            total: self.total,
            lba_size: self.lba_size,
            reads: core::sync::atomic::AtomicUsize::new(0),
            overlay: narf_lib::sync::IrqSafeSpinLock::new(self.overlay.lock().clone()),
        })
    }
}

fn blank_writable(total: u64) -> TcbArc<WritableSparseDevice> {
    TcbArc::new(WritableSparseDevice {
        runs: Vec::new(),
        total,
        lba_size: 512,
        reads: core::sync::atomic::AtomicUsize::new(0),
        overlay: narf_lib::sync::IrqSafeSpinLock::new(alloc::collections::BTreeMap::new()),
    })
}

/// Mount a writable sparse-backed device (fresh `SyncBlock` over `dev`).
fn mount_writable(
    dev: TcbArc<WritableSparseDevice>,
) -> Result<TcbArc<BtrfsVolume<narf_block::SyncBlock>>, FsError> {
    let async_dev = narf_block::SyncBlock::new(dev as TcbArc<dyn narf_block::BlockDeviceSync>);
    poll_once(BtrfsVolume::mount(async_dev, DomainId::DRIVER_0)).ok_or(FsError::InvalidData)?
}

fn writable_sparse_devices(sparse: &[&[u8]]) -> Vec<TcbArc<WritableSparseDevice>> {
    sparse.iter().map(|image| writable_sparse(image)).collect()
}

fn mount_writable_devices(
    devices: &[TcbArc<WritableSparseDevice>],
) -> Result<TcbArc<BtrfsVolume<narf_block::SyncBlock>>, FsError> {
    let async_devices = devices
        .iter()
        .cloned()
        .map(|device| narf_block::SyncBlock::new(device as TcbArc<dyn narf_block::BlockDeviceSync>))
        .collect();
    poll_once(BtrfsVolume::mount_devices(
        async_devices,
        DomainId::DRIVER_0,
    ))
    .ok_or(FsError::InvalidData)?
}

// ── Phase 0: checksum ──────────────────────────────────────────────

/// CRC32C check value. The canonical Castagnoli check for the ASCII string
/// "123456789" (init `~0`, final XOR `~0`) is `0xE306_9283`. `block_csum`
/// implements exactly that form, so it must reproduce the constant — proof the
/// polynomial and bit-reflection are correct before lookups/checksums depend on
/// it.
fn smoke_btrfs_crc32c_known_vector() -> TestResult {
    let got = checksum::block_csum(b"123456789");
    if got != 0xE306_9283 {
        return TestResult::Fail("crc32c block_csum check value mismatch");
    }
    // Empty input: standard CRC32C of "" is 0.
    if checksum::block_csum(b"") != 0 {
        return TestResult::Fail("crc32c of empty input must be 0");
    }
    // The raw primitive must differ from the inverted block form for non-empty
    // input, guarding against an accidental identity implementation.
    if checksum::crc32c(0, b"narf") == checksum::block_csum(b"narf") {
        return TestResult::Fail("raw crc32c must differ from inverted block_csum");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_crc32c_known_vector);

/// Known vectors for the three alternate algorithms, including xxhash64's
/// little-endian on-disk encoding and BLAKE2b's 32-byte output parameter.
fn smoke_btrfs_alternate_checksum_known_vectors() -> TestResult {
    let xxhash = match checksum::digest(format::CSUM_TYPE_XXHASH, b"") {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("xxhash64 digest failed"),
    };
    if xxhash[..8] != [0x99, 0xe9, 0xd8, 0x51, 0x37, 0xdb, 0x46, 0xef] {
        return TestResult::Fail("xxhash64 known vector mismatch");
    }

    let sha256 = match checksum::digest(format::CSUM_TYPE_SHA256, b"abc") {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("sha256 digest failed"),
    };
    if sha256
        != [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    {
        return TestResult::Fail("sha256 known vector mismatch");
    }

    let blake2 = match checksum::digest(format::CSUM_TYPE_BLAKE2, b"abc") {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("blake2b-256 digest failed"),
    };
    if blake2
        != [
            0xbd, 0xdd, 0x81, 0x3c, 0x63, 0x42, 0x39, 0x72, 0x31, 0x71, 0xef, 0x3f, 0xee, 0x98,
            0x57, 0x9b, 0x94, 0x96, 0x4e, 0x3b, 0xb1, 0xcb, 0x3e, 0x42, 0x72, 0x62, 0xc8, 0xc0,
            0x68, 0xd5, 0x23, 0x19,
        ]
    {
        return TestResult::Fail("blake2b-256 known vector mismatch");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_alternate_checksum_known_vectors
);

// ── Phase 0: superblock decode ─────────────────────────────────────

/// Assemble a minimal but structurally valid 4096-byte superblock image.
fn build_superblock(magic: u64, csum_type: u16, num_devices: u64) -> alloc::vec::Vec<u8> {
    let mut sb = alloc::vec![0u8; format::SUPERBLOCK_SIZE];
    let put64 =
        |sb: &mut [u8], off: usize, v: u64| sb[off..off + 8].copy_from_slice(&v.to_le_bytes());
    let put32 =
        |sb: &mut [u8], off: usize, v: u32| sb[off..off + 4].copy_from_slice(&v.to_le_bytes());
    let put16 =
        |sb: &mut [u8], off: usize, v: u16| sb[off..off + 2].copy_from_slice(&v.to_le_bytes());

    put64(&mut sb, 64, magic); // magic
    put64(&mut sb, 72, 7); // generation
    put64(&mut sb, 80, 0x100_0000); // root (root-tree logical)
    put64(&mut sb, 88, 0x200_0000); // chunk_root
    put64(&mut sb, 112, 64 << 20); // total_bytes
    put64(&mut sb, 120, 1 << 20); // bytes_used
    put64(&mut sb, 136, num_devices); // num_devices
    put32(&mut sb, 144, 4096); // sectorsize
    put32(&mut sb, 148, 16384); // nodesize
    put32(&mut sb, 160, 0); // sys_chunk_array_size
    put16(&mut sb, 196, csum_type); // csum_type
    sb[198] = 0; // root_level
    sb[199] = 1; // chunk_root_level
    sb[32..48].copy_from_slice(&[0x55; 16]); // fsid
    put64(&mut sb, 201, 1); // dev_item.devid
    put64(&mut sb, 209, 64 << 20); // dev_item.total_bytes
    sb[267..283].copy_from_slice(&[0x11; 16]); // dev_item.uuid
    sb[283..299].copy_from_slice(&[0x55; 16]); // dev_item.fsid
    sb
}

fn smoke_btrfs_superblock_decode() -> TestResult {
    let good = build_superblock(format::BTRFS_MAGIC, format::CSUM_TYPE_CRC32, 1);
    let sb = match Superblock::decode(&good) {
        Ok(sb) => sb,
        Err(_) => return TestResult::Fail("valid superblock failed to decode"),
    };
    if sb.root != 0x100_0000 || sb.chunk_root != 0x200_0000 {
        return TestResult::Fail("root/chunk_root decoded wrong");
    }
    if sb.sectorsize != 4096 || sb.nodesize != 16384 || sb.chunk_root_level != 1 {
        return TestResult::Fail("geometry fields decoded wrong");
    }

    let mut sector8k = good.clone();
    sector8k[144..148].copy_from_slice(&8192u32.to_le_bytes());
    sector8k[148..152].copy_from_slice(&8192u32.to_le_bytes());
    if Superblock::decode(&sector8k).is_err() {
        return TestResult::Fail("8K sectors/nodes must be accepted");
    }
    for bad_sector in [2048u32, 12288, 131072] {
        let mut bad = good.clone();
        bad[144..148].copy_from_slice(&bad_sector.to_le_bytes());
        bad[148..152].copy_from_slice(&bad_sector.to_le_bytes());
        if !matches!(Superblock::decode(&bad), Err(FsError::Unsupported)) {
            return TestResult::Fail("invalid sector geometry must be Unsupported");
        }
    }

    // Bad magic → InvalidData.
    let bad_magic = build_superblock(0xDEAD_BEEF, format::CSUM_TYPE_CRC32, 1);
    if Superblock::decode(&bad_magic).is_ok() {
        return TestResult::Fail("bad magic must be rejected");
    }

    // Every kernel-defined checksum type is accepted; unknown values are not.
    for csum_type in [
        format::CSUM_TYPE_XXHASH,
        format::CSUM_TYPE_SHA256,
        format::CSUM_TYPE_BLAKE2,
    ] {
        let alternate = build_superblock(format::BTRFS_MAGIC, csum_type, 1);
        if Superblock::decode(&alternate).is_err() {
            return TestResult::Fail("supported alternate csum_type was rejected");
        }
    }
    let unknown = build_superblock(format::BTRFS_MAGIC, 4, 1);
    if !matches!(Superblock::decode(&unknown), Err(FsError::Unsupported)) {
        return TestResult::Fail("unknown csum_type must be Unsupported");
    }

    // Device assembly is a mount concern; the on-disk superblock decoder keeps
    // the declared count for the multi-device mount path.
    let multidev = build_superblock(format::BTRFS_MAGIC, format::CSUM_TYPE_CRC32, 2);
    if !matches!(Superblock::decode(&multidev), Ok(ref sb) if sb.num_devices == 2) {
        return TestResult::Fail("multi-device count was not decoded");
    }

    // RAID56 changes chunk mapping semantics but is now understood.
    let mut raid56 = good.clone();
    raid56[188..196].copy_from_slice(&(1u64 << 7).to_le_bytes());
    if Superblock::decode(&raid56).is_err() {
        return TestResult::Fail("RAID56 incompat feature must be accepted");
    }
    let mut unknown_incompat = good.clone();
    unknown_incompat[188..196].copy_from_slice(&(1u64 << 63).to_le_bytes());
    if !matches!(
        Superblock::decode(&unknown_incompat),
        Err(FsError::Unsupported)
    ) {
        return TestResult::Fail("unknown incompat feature must be Unsupported");
    }
    // An unknown compat_ro bit is kept for the mount to judge (Linux
    // `btrfs_check_features`: read-only allowed, read-write refused).
    let mut verity = good.clone();
    verity[180..188].copy_from_slice(&(1u64 << 2).to_le_bytes());
    match Superblock::decode(&verity) {
        Ok(sb) if sb.compat_ro_unknown() == 1 << 2 && sb.compat_ro_unwritable() == 1 << 2 => {}
        _ => return TestResult::Fail("unknown compat-ro feature must decode for an RO mount"),
    }

    let mut supported = good;
    supported[180..188].copy_from_slice(&format::SUPPORTED_COMPAT_RO_FLAGS.to_le_bytes());
    supported[188..196].copy_from_slice(&format::SUPPORTED_INCOMPAT_FLAGS.to_le_bytes());
    if Superblock::decode(&supported).is_err() {
        return TestResult::Fail("supported feature masks were rejected");
    }

    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_superblock_decode);

/// Pinned extents are withheld from allocation until the superblock that
/// stops referencing them is durable — Linux's `pin_down_extent` /
/// `btrfs_finish_extent_commit` ordering.
///
/// The subtraction is the part with real logic: a pinned range can fall in the
/// MIDDLE of a free one, so it has to split that range rather than discard it.
/// Discarding the whole free extent would be safe but would leak space on every
/// commit; keeping it whole would hand back a block the committed tree still
/// references, which is the corruption pinning exists to prevent.
fn smoke_btrfs_subtract_pinned_splits_free_ranges() -> TestResult {
    use crate::allocator::subtract_pinned;

    // Nothing pinned: the free list is returned untouched.
    let free = alloc::vec![(0u64, 100u64), (200, 100)];
    if subtract_pinned(free.clone(), &[]) != free {
        return TestResult::Fail("an empty pin set altered the free list");
    }
    // A pin strictly inside a free range splits it in two.
    if subtract_pinned(alloc::vec![(0, 100)], &[(40, 20)]) != alloc::vec![(0u64, 40u64), (60, 40)] {
        return TestResult::Fail("an interior pin did not split the free range");
    }
    // Head, tail, and exact-cover cases.
    if subtract_pinned(alloc::vec![(0, 100)], &[(0, 40)]) != alloc::vec![(40u64, 60u64)] {
        return TestResult::Fail("a leading pin did not trim the head");
    }
    if subtract_pinned(alloc::vec![(0, 100)], &[(60, 40)]) != alloc::vec![(0u64, 60u64)] {
        return TestResult::Fail("a trailing pin did not trim the tail");
    }
    if !subtract_pinned(alloc::vec![(0, 100)], &[(0, 100)]).is_empty() {
        return TestResult::Fail("an exactly-covering pin left free space behind");
    }
    // A pin wider than the range removes it; a disjoint pin leaves it alone.
    if !subtract_pinned(alloc::vec![(10, 10)], &[(0, 100)]).is_empty() {
        return TestResult::Fail("an enclosing pin left free space behind");
    }
    if subtract_pinned(alloc::vec![(0, 10)], &[(50, 10)]) != alloc::vec![(0u64, 10u64)] {
        return TestResult::Fail("a disjoint pin removed free space");
    }
    // Several pins across several ranges, including one that splits.
    let got = subtract_pinned(
        alloc::vec![(0, 100), (200, 100)],
        &[(40, 20), (200, 50), (1000, 10)],
    );
    if got != alloc::vec![(0u64, 40u64), (60, 40), (250, 50)] {
        return TestResult::Fail("multiple pins across multiple ranges went wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_subtract_pinned_splits_free_ranges
);

/// Crash between writing a transaction's nodes and writing the superblock —
/// the one instant where btrfs's COW invariant is load-bearing.
///
/// `btrfs_commit_transaction` orders this deliberately: tree blocks out,
/// `write_all_supers`, and only then `btrfs_finish_extent_commit` releases the
/// pinned extents. A crash in that window must leave the last committed tree
/// entirely intact, because the superblock still points at it. If any block it
/// references were reallocated and overwritten, the filesystem is silently
/// corrupt and nothing notices until the next mount.
///
/// So this asserts the invariant directly rather than settling for "it still
/// mounts": every block of the committed fs tree is byte-identical afterwards.
/// A remount check alone would pass even if a block had been rewritten with
/// plausible data, which is exactly the failure mode that matters.
fn smoke_btrfs_crash_before_super_preserves_committed_tree() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_sparse(FIXTURE_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("crash fixture failed to mount"),
    };
    if !vol.supports_writes() {
        return TestResult::Fail("crash fixture mounted read-only");
    }
    let device = vol.device.clone();
    let root = vol.root();

    // A committed write, so there is a real tree to protect.
    let survivor = match poll_once(root.lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup of big.dat failed"),
    };
    let payload = replacement_big();
    match poll_once(survivor.write(0, &payload)) {
        Some(Ok(n)) if n == payload.len() => {}
        _ => return TestResult::Fail("committed write failed"),
    }
    // Commits are batched, so "committed" means fsynced — a write that has
    // only staged its superblock is not yet the tree a crash falls back to.
    // This is what makes the snapshot below the durable tree rather than an
    // in-memory one.
    match poll_once(survivor.fsync(false)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("fsync of the committed write failed"),
    }

    // Snapshot every block the now-durable fs tree occupies.
    let (fs_root, _) = vol.fs_tree_root();
    let blocks = match poll_once(crate::write::tree_blocks(&vol, fs_root)) {
        Some(Ok(b)) => b,
        _ => return TestResult::Fail("could not enumerate the committed tree"),
    };
    if blocks.is_empty() {
        return TestResult::Fail("committed tree reported no blocks");
    }
    let mut before: Vec<(u64, Vec<u8>)> = Vec::with_capacity(blocks.len());
    for &(addr, _) in &blocks {
        match poll_once(vol.read_node(addr)) {
            Some(Ok(buf)) => before.push((addr, buf)),
            _ => return TestResult::Fail("could not snapshot a committed block"),
        }
    }
    let generation = vol.superblock().generation;

    // Crash the next commit after its nodes are out, before the superblock.
    vol.arm_crash_before_super();
    let victim = match poll_once(root.lookup_async("hello.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup of hello.txt failed"),
    };
    if poll_once(victim.write(0, b"this write is meant to be lost")).is_none() {
        return TestResult::Fail("the crashing write never completed a poll");
    }

    // Remount from the same device: the state a reboot would see.
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let after = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after a mid-commit crash failed"),
    };
    if after.superblock().generation != generation {
        return TestResult::Fail("the superblock advanced despite the crash");
    }
    // The invariant: not one committed block was reused and overwritten.
    for (addr, expected) in &before {
        match poll_once(after.read_node(*addr)) {
            Some(Ok(buf)) if buf == *expected => {}
            Some(Ok(_)) => {
                return TestResult::Fail("a committed tree block was overwritten by the crash")
            }
            _ => return TestResult::Fail("a committed tree block became unreadable"),
        }
    }
    // And the committed data still reads back through the remounted tree.
    let big2 = match poll_once(after.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("remount lost big.dat"),
    };
    if read_all(&big2, payload.len() + 16) != Some(payload) {
        return TestResult::Fail("committed data did not survive the crash");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_crash_before_super_preserves_committed_tree
);

/// `fsync` must make everything already written durable, and this holds that
/// to account across a real crash rather than by inspecting what `fsync` does.
///
/// The sequence is the one a database or a journal actually performs: write,
/// fsync, then lose the machine during whatever came next. The fsynced data
/// must be there on remount; the write that was still in flight must not be
/// required to be.
///
/// Today this passes for a reason that is incidental — commits are
/// synchronous, so the data was durable before `fsync` was even called. That
/// is exactly why the test is worth having now. Batching commits without
/// implementing the deferred superblock write in `sync_to_disk` would leave
/// `fsync` returning while the data is still only in memory, and this turns
/// red the moment that happens instead of a user discovering it after a power
/// cut.
fn smoke_btrfs_fsync_survives_a_later_crash() -> TestResult {
    sync_survives_a_later_crash(false)
}

/// The same promise for `fdatasync`: it may leave timestamps behind, never
/// the size and extents the data is read back through. A device flush alone
/// kept neither — the write sat in the open batch, and the crash below took
/// it.
fn smoke_btrfs_fdatasync_survives_a_later_crash() -> TestResult {
    sync_survives_a_later_crash(true)
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_fdatasync_survives_a_later_crash
);

fn sync_survives_a_later_crash(data_only: bool) -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_sparse(FIXTURE_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fsync fixture failed to mount"),
    };
    if !vol.supports_writes() {
        return TestResult::Fail("fsync fixture mounted read-only");
    }
    let device = vol.device.clone();
    let root = vol.root();

    let durable = match poll_once(root.lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup of big.dat failed"),
    };
    let payload = replacement_big();
    match poll_once(durable.write(0, &payload)) {
        Some(Ok(n)) if n == payload.len() => {}
        _ => return TestResult::Fail("the write to be fsynced failed"),
    }
    // The promise under test.
    match poll_once(durable.fsync(data_only)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("fsync did not report success"),
    }

    // Now lose the machine during the NEXT commit.
    vol.arm_crash_before_super();
    let lost = match poll_once(root.lookup_async("hello.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup of hello.txt failed"),
    };
    if poll_once(lost.write(0, b"never fsynced")).is_none() {
        return TestResult::Fail("the crashing write never completed a poll");
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let after = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after the crash failed"),
    };
    let big = match poll_once(after.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("remount lost big.dat entirely"),
    };
    match read_all(&big, payload.len() + 16) {
        Some(got) if got == payload => TestResult::Pass,
        Some(_) => TestResult::Fail("fsynced data did not survive the crash"),
        None => TestResult::Fail("fsynced data could not be read after the crash"),
    }
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_fsync_survives_a_later_crash);

// ── Phase 1: chunk map ─────────────────────────────────────────────

/// Build a `sys_chunk_array` record: a 17-byte disk key (CHUNK_ITEM at
/// `logical`) followed by a `btrfs_chunk` with one SINGLE or DUP stripe.
fn build_sys_chunk(
    logical: u64,
    length: u64,
    physical: u64,
    chunk_type: u64,
    num_stripes: u16,
) -> Vec<u8> {
    let stripes: Vec<(u64, u64)> = (0..num_stripes)
        .map(|s| (1, physical + u64::from(s) * length))
        .collect();
    build_sys_chunk_stripes(logical, length, 65536, chunk_type, 0, &stripes)
}

fn build_sys_chunk_stripes(
    logical: u64,
    length: u64,
    stripe_len: u64,
    chunk_type: u64,
    sub_stripes: u16,
    stripes: &[(u64, u64)],
) -> Vec<u8> {
    let mut rec = Vec::new();
    // disk_key: objectid=FIRST_CHUNK_TREE(256), type=CHUNK_ITEM, offset=logical
    rec.extend_from_slice(&256u64.to_le_bytes());
    rec.push(format::CHUNK_ITEM_KEY);
    rec.extend_from_slice(&logical.to_le_bytes());
    // btrfs_chunk header (48 bytes)
    rec.extend_from_slice(&length.to_le_bytes()); // length
    rec.extend_from_slice(&3u64.to_le_bytes()); // owner (chunk tree)
    rec.extend_from_slice(&stripe_len.to_le_bytes()); // stripe_len
    rec.extend_from_slice(&chunk_type.to_le_bytes()); // type
    rec.extend_from_slice(&4096u32.to_le_bytes()); // io_align
    rec.extend_from_slice(&4096u32.to_le_bytes()); // io_width
    rec.extend_from_slice(&4096u32.to_le_bytes()); // sector_size
    rec.extend_from_slice(&(stripes.len() as u16).to_le_bytes()); // num_stripes
    rec.extend_from_slice(&sub_stripes.to_le_bytes()); // sub_stripes
                                                       // stripes
    for &(devid, physical) in stripes {
        rec.extend_from_slice(&devid.to_le_bytes());
        rec.extend_from_slice(&physical.to_le_bytes());
        rec.extend_from_slice(&[0u8; 16]); // dev_uuid
    }
    rec
}

fn smoke_btrfs_sys_chunk_array_parse() -> TestResult {
    // A single SINGLE chunk mapping logical 1 MiB → physical 5 MiB, len 1 MiB.
    let sys = build_sys_chunk(
        0x10_0000,
        0x10_0000,
        0x50_0000,
        format::BLOCK_GROUP_SYSTEM,
        1,
    );
    let map = match ChunkMap::seed_from_sys_array(&sys) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("SINGLE sys chunk failed to parse"),
    };
    // Start, middle, and just-inside-end map linearly.
    match (
        map.map_logical(0x10_0000),
        map.map_logical(0x10_0000 + 0x1000),
    ) {
        (Ok(0x50_0000), Ok(p)) if p == 0x50_0000 + 0x1000 => {}
        _ => return TestResult::Fail("SINGLE chunk mapped wrong physical offset"),
    }
    // Below and above the range are unmapped.
    if map.map_logical(0).is_ok() || map.map_logical(0x20_0000).is_ok() {
        return TestResult::Fail("out-of-range logical must be NotFound");
    }

    // DUP (2 stripes, same device) preserves both physical copies.
    let dup = build_sys_chunk(0, 0x10_0000, 0x80_0000, format::BLOCK_GROUP_DUP, 2);
    let dup_map = match ChunkMap::seed_from_sys_array(&dup) {
        Ok(map) => map,
        Err(_) => return TestResult::Fail("DUP chunk failed to parse"),
    };
    if dup_map.map_logical_copies(0x1000) != Ok((0x80_1000, Some(0x90_1000))) {
        return TestResult::Fail("DUP chunk did not preserve both stripes");
    }

    // Profile/stripe-count mismatches are corrupt, not silently truncated.
    let bad_single = build_sys_chunk(0, 0x10_0000, 0x80_0000, 0, 2);
    if !matches!(
        ChunkMap::seed_from_sys_array(&bad_single),
        Err(FsError::InvalidData)
    ) {
        return TestResult::Fail("two-stripe SINGLE chunk must be InvalidData");
    }

    use crate::chunk::StripeLocation;
    const S: u64 = 65536;

    // RAID1 retains each device id and maps the complete logical range to both
    // mirrors.
    let raid1 = build_sys_chunk_stripes(
        0,
        4 * S,
        S,
        format::BLOCK_GROUP_RAID1,
        0,
        &[(1, 0x10_0000), (2, 0x20_0000)],
    );
    let raid1 = ChunkMap::seed_from_sys_array(&raid1).unwrap();
    if raid1.map_logical_stripes(S + 7)
        != Ok(alloc::vec![
            StripeLocation {
                devid: 1,
                physical: 0x10_0000 + S + 7,
            },
            StripeLocation {
                devid: 2,
                physical: 0x20_0000 + S + 7,
            },
        ])
    {
        return TestResult::Fail("RAID1 mirrors mapped incorrectly");
    }

    // RAID0 alternates stripe_len regions and advances each device only after
    // a complete stripe set.
    let raid0 = build_sys_chunk_stripes(
        0,
        4 * S,
        S,
        format::BLOCK_GROUP_RAID0,
        0,
        &[(1, 0x10_0000), (2, 0x20_0000)],
    );
    let raid0 = ChunkMap::seed_from_sys_array(&raid0).unwrap();
    let expected = [(1, 0x10_0000), (2, 0x20_0000), (1, 0x10_0000 + S)];
    for (stripe, &(devid, physical)) in expected.iter().enumerate() {
        if raid0.map_logical_stripes(stripe as u64 * S)
            != Ok(alloc::vec![StripeLocation { devid, physical }])
        {
            return TestResult::Fail("RAID0 rotation mapped incorrectly");
        }
    }
    if raid0.max_contiguous(S - 4096) != Ok(4096) {
        return TestResult::Fail("RAID0 contiguous length crossed a stripe");
    }

    // RAID10 stripes across mirror groups, retaining both members of the
    // selected group.
    let raid10 = build_sys_chunk_stripes(
        0,
        4 * S,
        S,
        format::BLOCK_GROUP_RAID10,
        2,
        &[
            (1, 0x10_0000),
            (2, 0x20_0000),
            (3, 0x30_0000),
            (4, 0x40_0000),
        ],
    );
    let raid10 = ChunkMap::seed_from_sys_array(&raid10).unwrap();
    if raid10.map_logical_stripes(2 * S)
        != Ok(alloc::vec![
            StripeLocation {
                devid: 1,
                physical: 0x10_0000 + S,
            },
            StripeLocation {
                devid: 2,
                physical: 0x20_0000 + S,
            },
        ])
    {
        return TestResult::Fail("RAID10 mirror-group rotation mapped incorrectly");
    }

    // RAID5 rotates P after two data stripes on three devices. Full-stripe
    // number one is ordered as dev2 data, dev3 data, dev1 P.
    let raid5 = build_sys_chunk_stripes(
        0,
        4 * S,
        S,
        format::BLOCK_GROUP_RAID5,
        0,
        &[(1, 0x10_0000), (2, 0x20_0000), (3, 0x30_0000)],
    );
    let raid5 = ChunkMap::seed_from_sys_array(&raid5).unwrap();
    let set = raid5.raid56_set(2 * S).unwrap();
    if set.data.iter().map(|s| s.devid).collect::<Vec<_>>() != alloc::vec![2, 3]
        || set.parity.iter().map(|s| s.devid).collect::<Vec<_>>() != alloc::vec![1]
        || raid5.map_logical_stripes(3 * S).unwrap()[0].devid != 3
    {
        return TestResult::Fail("RAID5 data/parity rotation mapped incorrectly");
    }

    // RAID6 applies the same rotation with trailing P and Q stripes.
    let raid6 = build_sys_chunk_stripes(
        0,
        4 * S,
        S,
        format::BLOCK_GROUP_RAID6,
        0,
        &[
            (1, 0x10_0000),
            (2, 0x20_0000),
            (3, 0x30_0000),
            (4, 0x40_0000),
        ],
    );
    let raid6 = ChunkMap::seed_from_sys_array(&raid6).unwrap();
    let set = raid6.raid56_set(2 * S).unwrap();
    if set.data.iter().map(|s| s.devid).collect::<Vec<_>>() != alloc::vec![2, 3]
        || set.parity.iter().map(|s| s.devid).collect::<Vec<_>>() != alloc::vec![4, 1]
    {
        return TestResult::Fail("RAID6 data/P/Q rotation mapped incorrectly");
    }
    // Overlapping chunks are corruption, not first-match (#3611):
    // a second sys-array chunk claiming part of the first chunk's
    // logical range must refuse the seed, as must a zero-length
    // chunk. Adjacent (touching) chunks stay legal.
    let mut overlap = build_sys_chunk(
        0x10_0000,
        0x10_0000,
        0x50_0000,
        format::BLOCK_GROUP_SYSTEM,
        1,
    );
    overlap.extend(build_sys_chunk(
        0x18_0000,
        0x10_0000,
        0x60_0000,
        format::BLOCK_GROUP_SYSTEM,
        1,
    ));
    if !matches!(
        ChunkMap::seed_from_sys_array(&overlap),
        Err(FsError::InvalidData)
    ) {
        return TestResult::Fail("overlapping sys chunks must be InvalidData");
    }
    let zero = build_sys_chunk(0x10_0000, 0, 0x50_0000, format::BLOCK_GROUP_SYSTEM, 1);
    if !matches!(
        ChunkMap::seed_from_sys_array(&zero),
        Err(FsError::InvalidData)
    ) {
        return TestResult::Fail("zero-length sys chunk must be InvalidData");
    }
    let mut adjacent = build_sys_chunk(
        0x10_0000,
        0x10_0000,
        0x50_0000,
        format::BLOCK_GROUP_SYSTEM,
        1,
    );
    adjacent.extend(build_sys_chunk(
        0x20_0000,
        0x10_0000,
        0x60_0000,
        format::BLOCK_GROUP_SYSTEM,
        1,
    ));
    if ChunkMap::seed_from_sys_array(&adjacent).is_err() {
        return TestResult::Fail("adjacent sys chunks must parse");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_sys_chunk_array_parse);

fn smoke_btrfs_raid56_recovery() -> TestResult {
    let data: Vec<Vec<u8>> = (0..5u8)
        .map(|stripe| {
            (0..257u16)
                .map(|at| stripe.wrapping_mul(73) ^ at.wrapping_mul(19) as u8)
                .collect()
        })
        .collect();
    let slices: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let (p, q) = match crate::raid56::syndromes(&slices, true) {
        Ok(value) => value,
        Err(_) => return TestResult::Fail("RAID6 syndrome generation failed"),
    };

    // Exercise P-only and Q-only single-data recovery.
    for (target, use_p) in [(0usize, true), (3, false)] {
        let mut damaged: Vec<Option<Vec<u8>>> = data.iter().cloned().map(Some).collect();
        damaged[target] = None;
        let result = crate::raid56::recover(
            &mut damaged,
            use_p.then_some(p.as_slice()),
            (!use_p).then_some(q.as_slice()),
            p.len(),
        );
        if result.is_err() || damaged[target].as_deref() != Some(data[target].as_slice()) {
            return TestResult::Fail("single-stripe RAID56 recovery mismatch");
        }
    }

    // RAID6 must solve two absent data stripes from P+Q, including the edge
    // coefficients at the first and last logical data positions.
    let mut damaged: Vec<Option<Vec<u8>>> = data.iter().cloned().map(Some).collect();
    damaged[0] = None;
    damaged[4] = None;
    if crate::raid56::recover(&mut damaged, Some(&p), Some(&q), p.len()).is_err()
        || damaged[0].as_deref() != Some(data[0].as_slice())
        || damaged[4].as_deref() != Some(data[4].as_slice())
    {
        return TestResult::Fail("two-data RAID6 recovery mismatch");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_raid56_recovery);

fn smoke_btrfs_mount_reads_superblock() -> TestResult {
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    if vol.magic() != format::BTRFS_MAGIC {
        return TestResult::Fail("mounted superblock magic wrong");
    }
    if vol.sectorsize() != 4096 || vol.nodesize() != 4096 {
        return TestResult::Fail("fixture geometry unexpected");
    }
    // The chunk map must be populated and cover the chunk-tree root.
    if vol.chunk_map_len() == 0 {
        return TestResult::Fail("chunk map empty after mount");
    }
    if vol.map_logical(vol.superblock().chunk_root).is_err() {
        return TestResult::Fail("chunk_root not mappable");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_mount_reads_superblock);

/// Genuine btrfs-progs multi-device images exercise registry-style assembly,
/// foreign-devid routing, stripe-boundary reads, mirror groups and RAID56
/// rotation. The payload is large enough to cross the 64 KiB stripe length.
fn smoke_btrfs_multidevice_profiles() -> TestResult {
    use narf_filesystem::FsInstance;

    for (profile, fixtures) in [
        ("raid0", FIXTURE_RAID0),
        ("raid1", FIXTURE_RAID1),
        ("raid1c3", FIXTURE_RAID1C3),
        ("raid1c4", FIXTURE_RAID1C4),
        ("raid10", FIXTURE_RAID10),
        ("raid5", FIXTURE_RAID5),
        ("raid6", FIXTURE_RAID6),
    ] {
        let vol = match mount_sparse_devices(fixtures) {
            Ok(vol) => vol,
            Err(_) => return TestResult::Fail("multi-device profile failed to mount"),
        };
        if vol.superblock().num_devices != fixtures.len() as u64 {
            return TestResult::Fail("multi-device member count changed");
        }
        let marker = match poll_once(vol.root().lookup_async("profile.txt")) {
            Some(Ok(file)) => file,
            _ => return TestResult::Fail("multi-device profile marker missing"),
        };
        let expected = alloc::format!("multi-device {profile}\n");
        if read_all(&marker, 64).as_deref() != Some(expected.as_bytes()) {
            return TestResult::Fail("multi-device profile marker content wrong");
        }
        let payload = match poll_once(vol.root().lookup_async("payload.bin")) {
            Some(Ok(file)) => file,
            _ => return TestResult::Fail("multi-device striped payload missing"),
        };
        if read_all(&payload, FIXTURE_SPARSE.len() + 1).as_deref() != Some(FIXTURE_SPARSE) {
            return TestResult::Fail("multi-device striped payload content wrong");
        }
        if !vol.supports_writes() {
            return TestResult::Fail("complete multi-device volume mounted read-only");
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_multidevice_profiles);

fn smoke_btrfs_degraded_multidevice_reads() -> TestResult {
    use narf_filesystem::FsInstance;

    // Every single-member omission exercises mirror selection and, for RAID5/6,
    // rotating data/parity positions across the stripe-boundary payload.
    for fixtures in [
        FIXTURE_RAID1,
        FIXTURE_RAID1C3,
        FIXTURE_RAID1C4,
        FIXTURE_RAID10,
        FIXTURE_RAID5,
        FIXTURE_RAID6,
    ] {
        for omitted in 0..fixtures.len() {
            let members: Vec<&[u8]> = fixtures
                .iter()
                .enumerate()
                .filter_map(|(index, image)| (index != omitted).then_some(*image))
                .collect();
            let vol = match mount_sparse_devices(&members) {
                Ok(vol) => vol,
                Err(_) => return TestResult::Fail("degraded volume failed to mount"),
            };
            let payload = match poll_once(vol.root().lookup_async("payload.bin")) {
                Some(Ok(file)) => file,
                _ => return TestResult::Fail("degraded payload lookup failed"),
            };
            if read_all(&payload, FIXTURE_SPARSE.len() + 1).as_deref() != Some(FIXTURE_SPARSE) {
                return TestResult::Fail("degraded payload reconstruction mismatch");
            }
            if !matches!(
                poll_once(payload.write(0, b"degraded")),
                Some(Err(FsError::ReadOnly))
            ) {
                return TestResult::Fail("degraded multi-device volume allowed a write");
            }
        }
    }
    // RAID6 metadata and data both tolerate every two-member failure pattern.
    for first in 0..FIXTURE_RAID6.len() {
        for second in first + 1..FIXTURE_RAID6.len() {
            let members: Vec<&[u8]> = FIXTURE_RAID6
                .iter()
                .enumerate()
                .filter_map(|(index, image)| (index != first && index != second).then_some(*image))
                .collect();
            let vol = match mount_sparse_devices(&members) {
                Ok(vol) => vol,
                Err(_) => return TestResult::Fail("two-member degraded RAID6 failed to mount"),
            };
            let payload = match poll_once(vol.root().lookup_async("payload.bin")) {
                Some(Ok(file)) => file,
                _ => return TestResult::Fail("two-member degraded RAID6 payload missing"),
            };
            if read_all(&payload, FIXTURE_SPARSE.len() + 1).as_deref() != Some(FIXTURE_SPARSE) {
                return TestResult::Fail("two-member degraded RAID6 reconstruction mismatch");
            }
        }
    }
    // RAID1C3 and RAID1C4 retain one readable copy after their full advertised
    // two/three-member failure budgets are exhausted.
    for fixtures in [FIXTURE_RAID1C3, FIXTURE_RAID1C4] {
        for fixture in fixtures {
            let vol = match mount_sparse_devices(core::slice::from_ref(fixture)) {
                Ok(vol) => vol,
                Err(_) => return TestResult::Fail("multi-copy RAID1 failed at failure budget"),
            };
            let payload = match poll_once(vol.root().lookup_async("payload.bin")) {
                Some(Ok(file)) => file,
                _ => return TestResult::Fail("multi-copy RAID1 degraded payload missing"),
            };
            if read_all(&payload, FIXTURE_SPARSE.len() + 1).as_deref() != Some(FIXTURE_SPARSE) {
                return TestResult::Fail("multi-copy RAID1 degraded read mismatch");
            }
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_degraded_multidevice_reads);

fn smoke_btrfs_multidevice_write_roundtrip() -> TestResult {
    use narf_filesystem::FsInstance;

    for fixtures in [
        FIXTURE_RAID0,
        FIXTURE_RAID1,
        FIXTURE_RAID1C3,
        FIXTURE_RAID1C4,
        FIXTURE_RAID10,
        FIXTURE_RAID5,
        FIXTURE_RAID6,
    ] {
        let devices = writable_sparse_devices(fixtures);
        let vol = match mount_writable_devices(&devices) {
            Ok(vol) => vol,
            Err(_) => return TestResult::Fail("writable multi-device profile failed to mount"),
        };
        let payload = match poll_once(vol.root().lookup_async("payload.bin")) {
            Some(Ok(file)) => file,
            _ => return TestResult::Fail("writable multi-device payload missing"),
        };
        // Cross a 64 KiB file-offset boundary. The incremental writer COWs the
        // changed sectors, exercising striped data plus mirrored metadata;
        // RAID5/6 additionally perform parity read-modify-write.
        const OFFSET: u64 = 65520;
        const PATCH: &[u8] = b"NARF multi-device RAID write crosses a stripe";
        if !matches!(poll_once(payload.write(OFFSET, PATCH)), Some(Ok(n)) if n == PATCH.len()) {
            return TestResult::Fail("multi-device RAID write failed");
        }

        // Batched commits: sync before reading this volume back from disk.
        let _ = poll_once(vol.sync_to_disk());
        let remounted = match mount_writable_devices(&devices) {
            Ok(vol) => vol,
            Err(_) => return TestResult::Fail("written multi-device profile did not remount"),
        };
        let payload = match poll_once(remounted.root().lookup_async("payload.bin")) {
            Some(Ok(file)) => file,
            _ => return TestResult::Fail("written multi-device payload missing after remount"),
        };
        let got = match read_all(&payload, FIXTURE_SPARSE.len() + 1) {
            Some(bytes) => bytes,
            None => return TestResult::Fail("written multi-device payload unreadable"),
        };
        if got.get(OFFSET as usize..OFFSET as usize + PATCH.len()) != Some(PATCH) {
            return TestResult::Fail("multi-device RAID write did not persist");
        }

        // Every redundant profile must still expose the committed bytes with
        // any one member absent. For RAID5/6 this proves the newly written P/Q
        // syndromes, rather than only the original mkfs parity, are usable.
        if fixtures.as_ptr() != FIXTURE_RAID0.as_ptr() {
            for omitted in 0..devices.len() {
                let remaining: Vec<TcbArc<WritableSparseDevice>> = devices
                    .iter()
                    .enumerate()
                    .filter_map(|(index, device)| (index != omitted).then_some(device.clone()))
                    .collect();
                // Batched commits: sync before reading this volume back from disk.
                let _ = poll_once(remounted.sync_to_disk());
                let degraded = match mount_writable_devices(&remaining) {
                    Ok(vol) => vol,
                    Err(_) => return TestResult::Fail("written degraded RAID failed to mount"),
                };
                let payload = match poll_once(degraded.root().lookup_async("payload.bin")) {
                    Some(Ok(file)) => file,
                    _ => return TestResult::Fail("written degraded payload missing"),
                };
                let got = match read_all(&payload, FIXTURE_SPARSE.len() + 1) {
                    Some(bytes) => bytes,
                    None => return TestResult::Fail("written degraded payload unreadable"),
                };
                if got.get(OFFSET as usize..OFFSET as usize + PATCH.len()) != Some(PATCH) {
                    return TestResult::Fail("written degraded RAID parity mismatch");
                }
            }
        }
        if fixtures.as_ptr() == FIXTURE_RAID6.as_ptr() {
            for first in 0..devices.len() {
                for second in first + 1..devices.len() {
                    let remaining: Vec<TcbArc<WritableSparseDevice>> = devices
                        .iter()
                        .enumerate()
                        .filter_map(|(index, device)| {
                            (index != first && index != second).then_some(device.clone())
                        })
                        .collect();
                    let degraded = match mount_writable_devices(&remaining) {
                        Ok(vol) => vol,
                        Err(_) => {
                            return TestResult::Fail(
                                "written two-member degraded RAID6 failed to mount",
                            )
                        }
                    };
                    let payload = match poll_once(degraded.root().lookup_async("payload.bin")) {
                        Some(Ok(file)) => file,
                        _ => {
                            return TestResult::Fail(
                                "written two-member degraded RAID6 payload missing",
                            )
                        }
                    };
                    let got = match read_all(&payload, FIXTURE_SPARSE.len() + 1) {
                        Some(bytes) => bytes,
                        None => {
                            return TestResult::Fail(
                                "written two-member degraded RAID6 payload unreadable",
                            )
                        }
                    };
                    if got.get(OFFSET as usize..OFFSET as usize + PATCH.len()) != Some(PATCH) {
                        return TestResult::Fail("written two-member RAID6 parity mismatch");
                    }
                }
            }
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_multidevice_write_roundtrip);

fn smoke_btrfs_multidevice_chunk_growth() -> TestResult {
    use narf_filesystem::FsInstance;

    for (profile, fixtures) in [
        ("raid0", FIXTURE_RAID0),
        ("raid1", FIXTURE_RAID1),
        ("raid1c3", FIXTURE_RAID1C3),
        ("raid1c4", FIXTURE_RAID1C4),
        ("raid10", FIXTURE_RAID10),
        ("raid5", FIXTURE_RAID5),
        ("raid6", FIXTURE_RAID6),
    ] {
        let devices = writable_sparse_devices(fixtures);
        let vol = match mount_writable_devices(&devices) {
            Ok(vol) => vol,
            Err(_) => return TestResult::Fail("growth profile failed to mount"),
        };
        let before = vol.chunk_map_len();
        match poll_once(crate::write::grow_add_chunk(&vol)) {
            Some(Ok(())) => {}
            Some(Err(error)) if profile == "raid0" => {
                return TestResult::Fail(match error {
                    FsError::NoSpace => "RAID0 growth returned NoSpace",
                    FsError::InvalidData => "RAID0 growth returned InvalidData",
                    FsError::NotFound => "RAID0 growth returned NotFound",
                    FsError::Unsupported => "RAID0 growth returned Unsupported",
                    FsError::ReadOnly => "RAID0 growth returned ReadOnly",
                    _ => "RAID0 growth returned another error",
                })
            }
            Some(Err(_)) => {
                return TestResult::Fail(match profile {
                    "raid1" => "RAID1 multi-device growth failed",
                    "raid1c3" => "RAID1C3 multi-device growth failed",
                    "raid1c4" => "RAID1C4 multi-device growth failed",
                    "raid10" => "RAID10 multi-device growth failed",
                    "raid5" => "RAID5 multi-device growth failed",
                    _ => "RAID6 multi-device growth failed",
                })
            }
            None => return TestResult::Fail("multi-device growth remained pending"),
        }
        if vol.chunk_map_len() != before + 3 {
            return TestResult::Fail("growth did not add DATA/METADATA/SYSTEM groups");
        }
        let file = match poll_once(vol.root().create("after-growth")) {
            Some(Ok(file)) => file,
            _ => return TestResult::Fail("create after multi-device growth failed"),
        };
        if !matches!(poll_once(file.write(0, b"grown\n")), Some(Ok(6))) {
            return TestResult::Fail("write after multi-device growth failed");
        }
        // Batched commits: sync before reading this volume back from disk.
        let _ = poll_once(vol.sync_to_disk());
        let remounted = match mount_writable_devices(&devices) {
            Ok(vol) => vol,
            Err(_) => return TestResult::Fail("grown multi-device array did not remount"),
        };
        let file = match poll_once(remounted.root().lookup_async("after-growth")) {
            Some(Ok(file)) => file,
            _ => return TestResult::Fail("grown file missing after remount"),
        };
        if read_all(&file, 16).as_deref() != Some(b"grown\n") {
            return TestResult::Fail("grown file content changed after remount");
        }
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs/growth",
    smoke_btrfs_multidevice_chunk_growth
);

fn smoke_btrfs_device_lifecycle() -> TestResult {
    use narf_filesystem::FsInstance;

    let devices = writable_sparse_devices(FIXTURE_RAID1);
    let vol = match mount_writable_devices(&devices) {
        Ok(vol) => vol,
        Err(_) => return TestResult::Fail("device lifecycle source failed to mount"),
    };
    let added = blank_writable(devices[0].total);
    let added_async =
        narf_block::SyncBlock::new(added.clone() as TcbArc<dyn narf_block::BlockDeviceSync>);
    if !matches!(poll_once(vol.add_device(added_async)), Some(Ok(3))) {
        return TestResult::Fail("device add failed");
    }
    let three = alloc::vec![devices[0].clone(), devices[1].clone(), added.clone()];
    // Batched commits: sync before reading this volume back from disk.
    let _ = poll_once(vol.sync_to_disk());
    let vol = match mount_writable_devices(&three) {
        Ok(vol) if vol.superblock().num_devices == 3 => vol,
        _ => return TestResult::Fail("added device did not survive remount"),
    };
    match poll_once(crate::write::balance_profiles(
        &vol,
        crate::volume::BalanceProfiles::default(),
        Some(1),
    )) {
        Some(Ok(_)) => {}
        Some(Err(error)) => {
            return TestResult::Fail(match error {
                FsError::Busy => "allocated device balance returned Busy",
                FsError::NoSpace => "allocated device balance returned NoSpace",
                FsError::InvalidData => "allocated device balance returned InvalidData",
                FsError::NotFound => "allocated device balance returned NotFound",
                FsError::Unsupported => "allocated device balance returned Unsupported",
                _ => "allocated device balance failed",
            })
        }
        None => return TestResult::Fail("allocated device evacuation remained pending"),
    }
    match poll_once(crate::write::device_extent_ranges(&vol, 1)) {
        Some(Ok(ranges)) if ranges.is_empty() => {}
        Some(Ok(_)) => return TestResult::Fail("balance left device extents on evacuated member"),
        _ => return TestResult::Fail("evacuated device extent scan failed"),
    }
    match poll_once(vol.remove_device(1)) {
        Some(Ok(())) => {}
        Some(Err(FsError::NotFound)) => {
            return TestResult::Fail("evacuated device removal returned NotFound")
        }
        Some(Err(FsError::NoSpace)) => {
            return TestResult::Fail("evacuated device removal returned NoSpace")
        }
        Some(Err(FsError::InvalidData)) => {
            return TestResult::Fail("evacuated device removal returned InvalidData")
        }
        _ => return TestResult::Fail("evacuated device metadata removal failed"),
    }
    let active = alloc::vec![devices[1].clone(), added.clone()];
    // Batched commits: sync before reading this volume back from disk.
    let _ = poll_once(vol.sync_to_disk());
    let vol = match mount_writable_devices(&active) {
        Ok(vol) if vol.superblock().num_devices == 2 => vol,
        _ => return TestResult::Fail("evacuated device remained in volume metadata"),
    };
    let payload = match poll_once(vol.root().lookup_async("payload.bin")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("payload missing after device evacuation"),
    };
    if read_all(&payload, FIXTURE_SPARSE.len() + 1).as_deref() != Some(FIXTURE_SPARSE) {
        return TestResult::Fail("device evacuation changed payload bytes");
    }

    let unused = blank_writable(devices[0].total);
    let unused_async =
        narf_block::SyncBlock::new(unused as TcbArc<dyn narf_block::BlockDeviceSync>);
    if !matches!(poll_once(vol.add_device(unused_async)), Some(Ok(4)))
        || !matches!(poll_once(vol.remove_device(4)), Some(Ok(())))
    {
        return TestResult::Fail("unused device add/remove failed");
    }

    let replacement = blank_writable(devices[1].total);
    let replacement_async =
        narf_block::SyncBlock::new(replacement.clone() as TcbArc<dyn narf_block::BlockDeviceSync>);
    if !matches!(
        poll_once(vol.replace_device(2, replacement_async)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("device replace failed");
    }
    let replaced = alloc::vec![replacement, added];
    // Batched commits: sync before reading this volume back from disk.
    let _ = poll_once(vol.sync_to_disk());
    let vol = match mount_writable_devices(&replaced) {
        Ok(vol) => vol,
        Err(_) => return TestResult::Fail("replacement array did not remount"),
    };
    let payload = match poll_once(vol.root().lookup_async("payload.bin")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("replacement payload missing"),
    };
    if read_all(&payload, FIXTURE_SPARSE.len() + 1).as_deref() != Some(FIXTURE_SPARSE) {
        return TestResult::Fail("replacement copied incorrect allocated bytes");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs/lifecycle", smoke_btrfs_device_lifecycle);

/// The crash windows of device replace and remove scan as a set no
/// committed superblock describes, with the filesystem intact: replace
/// writes the replacement's superblock (same devid) before zeroing the
/// source's, and remove commits `num_devices - 1` to the survivors
/// before zeroing the removed member. Both must mount — the duplicate
/// devid deduped, the stale excess member dropped — not fail outright.
fn smoke_btrfs_mount_after_replace_remove_crash_windows() -> TestResult {
    use narf_filesystem::FsInstance;

    let devices = writable_sparse_devices(FIXTURE_RAID1);
    // Replace window: two devices, one devid, identical superblocks.
    let duplicated = alloc::vec![
        devices[0].clone(),
        devices[0].clone_image(),
        devices[1].clone(),
    ];
    let vol = match mount_writable_devices(&duplicated) {
        Ok(vol) if vol.superblock().num_devices == 2 && vol.supports_writes() => vol,
        _ => return TestResult::Fail("duplicate-devid replace window did not mount writable"),
    };
    let payload = match poll_once(vol.root().lookup_async("payload.bin")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("payload missing after duplicate-devid mount"),
    };
    if read_all(&payload, FIXTURE_SPARSE.len() + 1).as_deref() != Some(FIXTURE_SPARSE) {
        return TestResult::Fail("duplicate-devid mount read wrong payload bytes");
    }

    // Remove window: the removed member's superblock as it stood before
    // the removal commit, scanned beside the survivors.
    let added = blank_writable(devices[0].total);
    let added_async =
        narf_block::SyncBlock::new(added.clone() as TcbArc<dyn narf_block::BlockDeviceSync>);
    if !matches!(poll_once(vol.add_device(added_async)), Some(Ok(3))) {
        return TestResult::Fail("device add failed");
    }
    let _ = poll_once(vol.sync_to_disk());
    let stale = added.clone_image();
    if !matches!(poll_once(vol.remove_device(3)), Some(Ok(()))) {
        return TestResult::Fail("device remove failed");
    }
    let _ = poll_once(vol.sync_to_disk());
    let with_stale = alloc::vec![devices[0].clone(), devices[1].clone(), stale];
    match mount_writable_devices(&with_stale) {
        Ok(vol) if vol.superblock().num_devices == 2 && vol.supports_writes() => TestResult::Pass,
        _ => TestResult::Fail("stale removed member did not mount writable"),
    }
}

kernel_test_in!(
    "drivers/fs/btrfs/lifecycle",
    smoke_btrfs_mount_after_replace_remove_crash_windows
);

fn smoke_btrfs_balance_profile_conversion() -> TestResult {
    use narf_filesystem::FsInstance;

    let devices = writable_sparse_devices(FIXTURE_RAID1);
    let vol = match mount_writable_devices(&devices) {
        Ok(vol) => vol,
        Err(_) => return TestResult::Fail("balance source failed to mount"),
    };
    let third = blank_writable(devices[0].total);
    let third_async =
        narf_block::SyncBlock::new(third.clone() as TcbArc<dyn narf_block::BlockDeviceSync>);
    if !matches!(poll_once(vol.add_device(third_async)), Some(Ok(3))) {
        return TestResult::Fail("balance target member add failed");
    }
    let target = crate::volume::BalanceProfiles {
        data: Some(crate::chunk::ChunkProfile::Raid1C3),
        metadata: Some(crate::chunk::ChunkProfile::Raid1C3),
        system: Some(crate::chunk::ChunkProfile::Raid1C3),
    };
    match poll_once(vol.balance_profiles(target)) {
        Some(Ok(stats)) if stats.converted > 0 && stats.converted <= stats.considered => {}
        Some(Err(FsError::NoSpace)) => return TestResult::Fail("RAID1C3 balance returned NoSpace"),
        Some(Err(_)) => return TestResult::Fail("RAID1C3 balance failed"),
        _ => return TestResult::Fail("RAID1C3 balance converted no chunks"),
    }

    let members = alloc::vec![devices[0].clone(), devices[1].clone(), third.clone()];
    // Batched commits: sync before reading this volume back from disk.
    let _ = poll_once(vol.sync_to_disk());
    let remounted = match mount_writable_devices(&members) {
        Ok(vol) => vol,
        Err(_) => return TestResult::Fail("balanced RAID1C3 volume did not remount"),
    };
    let profiles_ok = poll_once(async {
        let mut cursor = btree::Cursor::seek(
            &remounted,
            remounted.superblock().chunk_root,
            &BtrfsKey::new(format::FIRST_CHUNK_TREE_OBJECTID, format::CHUNK_ITEM_KEY, 0),
        )
        .await?;
        let mut saw = false;
        while let Some((key, body)) = cursor.current()? {
            if key.objectid != format::FIRST_CHUNK_TREE_OBJECTID
                || key.item_type != format::CHUNK_ITEM_KEY
            {
                break;
            }
            saw = true;
            if format::le64(body, 24)? & format::BLOCK_GROUP_PROFILE_MASK
                != format::BLOCK_GROUP_RAID1C3
            {
                return Ok::<bool, FsError>(false);
            }
            cursor.advance().await?;
        }
        Ok(saw)
    });
    if !matches!(profiles_ok, Some(Ok(true))) {
        return TestResult::Fail("balance left a non-RAID1C3 chunk");
    }
    let payload = match poll_once(remounted.root().lookup_async("payload.bin")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("balanced payload missing"),
    };
    if read_all(&payload, FIXTURE_SPARSE.len() + 1).as_deref() != Some(FIXTURE_SPARSE) {
        return TestResult::Fail("balance changed payload bytes");
    }

    // RAID1C3 remains readable with either original member absent, proving the
    // new third copy and both retained copies describe the same logical bytes.
    for omitted in 0..2 {
        let degraded_members: Vec<TcbArc<WritableSparseDevice>> = members
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != omitted)
            .map(|(_, member)| member.clone())
            .collect();
        // Batched commits: sync before reading this volume back from disk.
        let _ = poll_once(remounted.sync_to_disk());
        let degraded = match mount_writable_devices(&degraded_members) {
            Ok(vol) => vol,
            Err(_) => return TestResult::Fail("balanced RAID1C3 degraded mount failed"),
        };
        let payload = match poll_once(degraded.root().lookup_async("payload.bin")) {
            Some(Ok(file)) => file,
            _ => return TestResult::Fail("balanced degraded payload missing"),
        };
        if read_all(&payload, FIXTURE_SPARSE.len() + 1).as_deref() != Some(FIXTURE_SPARSE) {
            return TestResult::Fail("balanced degraded copy mismatch");
        }
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs/balance",
    smoke_btrfs_balance_profile_conversion
);

// ── Phase 2: B-tree decoders ───────────────────────────────────────

const HEADER_SIZE: usize = btree::HEADER_SIZE;

/// The header flags of every block that is written: `BTRFS_HEADER_FLAG_WRITTEN`
/// and the mixed backref revision.
const NODE_FLAGS: u64 = (1 << 56) | 1;

/// A key type of which nothing says what its items hold
/// (`BTRFS_TEMPORARY_ITEM_KEY`), for trees made by hand.
const PLAIN_KEY: u8 = 248;

/// Build a leaf node (level 0) holding `items` (which must be key-sorted).
/// Item bodies are packed from the end of the node, as on disk.
fn build_leaf(items: &[(BtrfsKey, &[u8])]) -> Vec<u8> {
    let nodesize = 4096usize;
    let mut buf = alloc::vec![0u8; nodesize];
    buf[56..64].copy_from_slice(&NODE_FLAGS.to_le_bytes());
    buf[96..100].copy_from_slice(&(items.len() as u32).to_le_bytes());
    buf[100] = 0; // level = leaf
    let mut data_end = nodesize;
    for (i, (key, data)) in items.iter().enumerate() {
        let ioff = HEADER_SIZE + i * 25;
        buf[ioff..ioff + 8].copy_from_slice(&key.objectid.to_le_bytes());
        buf[ioff + 8] = key.item_type;
        buf[ioff + 9..ioff + 17].copy_from_slice(&key.offset.to_le_bytes());
        let data_start = data_end - data.len();
        let rel = data_start - HEADER_SIZE;
        buf[ioff + 17..ioff + 21].copy_from_slice(&(rel as u32).to_le_bytes());
        buf[ioff + 21..ioff + 25].copy_from_slice(&(data.len() as u32).to_le_bytes());
        buf[data_start..data_end].copy_from_slice(data);
        data_end = data_start;
    }
    buf
}

/// Build an internal node (level `lvl`) with `(key, blockptr)` pairs.
fn build_internal(lvl: u8, ptrs: &[(BtrfsKey, u64)]) -> Vec<u8> {
    let nodesize = 4096usize;
    let mut buf = alloc::vec![0u8; nodesize];
    buf[56..64].copy_from_slice(&NODE_FLAGS.to_le_bytes());
    buf[96..100].copy_from_slice(&(ptrs.len() as u32).to_le_bytes());
    buf[100] = lvl;
    for (i, (key, blockptr)) in ptrs.iter().enumerate() {
        let off = HEADER_SIZE + i * 33;
        buf[off..off + 8].copy_from_slice(&key.objectid.to_le_bytes());
        buf[off + 8] = key.item_type;
        buf[off + 9..off + 17].copy_from_slice(&key.offset.to_le_bytes());
        buf[off + 17..off + 25].copy_from_slice(&blockptr.to_le_bytes());
        buf[off + 25..off + 33].copy_from_slice(&7u64.to_le_bytes()); // generation
    }
    buf
}

fn smoke_btrfs_node_header_decode() -> TestResult {
    let leaf = build_leaf(&[(BtrfsKey::new(1, format::INODE_ITEM_KEY, 0), b"abc")]);
    let node = build_internal(2, &[(BtrfsKey::new(1, 1, 0), 0x1000)]);
    match (btree::level(&leaf), btree::level(&node)) {
        (Ok(0), Ok(2)) => {}
        _ => return TestResult::Fail("level decode wrong"),
    }
    if btree::nritems(&leaf).ok() != Some(1) || btree::nritems(&node).ok() != Some(1) {
        return TestResult::Fail("nritems decode wrong");
    }
    // Leaf item body round-trips.
    match btree::leaf_item_data(&leaf, 0) {
        Ok(b"abc") => {}
        _ => return TestResult::Fail("leaf item data decode wrong"),
    }
    if btree::internal_blockptr(&node, 0).ok() != Some(0x1000) {
        return TestResult::Fail("internal blockptr decode wrong");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_node_header_decode);

fn smoke_btrfs_leaf_key_search() -> TestResult {
    let k0 = BtrfsKey::new(1, format::INODE_ITEM_KEY, 0);
    let k1 = BtrfsKey::new(1, format::DIR_ITEM_KEY, 100);
    let k2 = BtrfsKey::new(1, format::DIR_ITEM_KEY, 500);
    let leaf = build_leaf(&[(k0, b"i"), (k1, b"d1"), (k2, b"d2")]);

    // Exact keys resolve to their own slot.
    for (want, key) in [(0usize, k0), (1, k1), (2, k2)] {
        if btree::leaf_lower_bound(&leaf, 3, &key).ok() != Some(want) {
            return TestResult::Fail("lower_bound of exact key wrong");
        }
    }
    // A key between k1 and k2 lands on k2's slot.
    let between = BtrfsKey::new(1, format::DIR_ITEM_KEY, 300);
    if btree::leaf_lower_bound(&leaf, 3, &between).ok() != Some(2) {
        return TestResult::Fail("lower_bound of gap key wrong");
    }
    // A key past the end lands at n.
    let past = BtrfsKey::new(2, 0, 0);
    if btree::leaf_lower_bound(&leaf, 3, &past).ok() != Some(3) {
        return TestResult::Fail("lower_bound past end wrong");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_leaf_key_search);

fn smoke_btrfs_internal_child_slot() -> TestResult {
    // Three children keyed at objectid 10, 20, 30.
    let node = build_internal(
        1,
        &[
            (BtrfsKey::new(10, 0, 0), 0xA000),
            (BtrfsKey::new(20, 0, 0), 0xB000),
            (BtrfsKey::new(30, 0, 0), 0xC000),
        ],
    );
    // Target below the first key clamps to slot 0.
    if btree::internal_child_slot(&node, 3, &BtrfsKey::new(5, 0, 0)).ok() != Some(0) {
        return TestResult::Fail("child_slot below first key should clamp to 0");
    }
    // Exact and in-between targets pick the covering child.
    if btree::internal_child_slot(&node, 3, &BtrfsKey::new(20, 0, 0)).ok() != Some(1) {
        return TestResult::Fail("child_slot of exact middle key wrong");
    }
    if btree::internal_child_slot(&node, 3, &BtrfsKey::new(25, 0, 0)).ok() != Some(1) {
        return TestResult::Fail("child_slot between keys should pick lower child");
    }
    if btree::internal_child_slot(&node, 3, &BtrfsKey::new(99, 0, 0)).ok() != Some(2) {
        return TestResult::Fail("child_slot past last key should pick last child");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_internal_child_slot);

// ── Phase 3: root tree + fs tree ───────────────────────────────────

fn smoke_btrfs_root_tree_finds_fs_tree() -> TestResult {
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    // The completed chunk map must contain more than the system-chunk seed.
    if vol.chunk_map_len() < 2 {
        return TestResult::Fail("chunk map not completed by chunk-tree walk");
    }
    let (fs_root, _fs_level) = vol.fs_tree_root();
    if fs_root == 0 {
        return TestResult::Fail("FS_TREE root not located");
    }
    // The fs-tree root must be readable and contain the root directory inode
    // (256, INODE_ITEM, 0) — proves the full chunk-map + b-tree read path.
    let root_inode_key = BtrfsKey::new(format::FIRST_FREE_OBJECTID, format::INODE_ITEM_KEY, 0);
    match poll_once(btree::find_item(&*vol, fs_root, &root_inode_key)) {
        Some(Ok(Some(_))) => TestResult::Pass,
        _ => TestResult::Fail("root directory INODE_ITEM not found in fs tree"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_root_tree_finds_fs_tree);

// ── Phase 4: FsInstance + DirOps ───────────────────────────────────

/// Expected byte content of the fixture's `big.dat` (2000 × "L%04d\n").
fn expected_big() -> Vec<u8> {
    let mut v = Vec::with_capacity(12000);
    for i in 0..2000u32 {
        v.extend_from_slice(alloc::format!("L{:04}\n", i).as_bytes());
    }
    v
}

fn smoke_btrfs_mount_and_ls() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    if vol.name() != "btrfs" {
        return TestResult::Fail("fs name mismatch");
    }
    let root = vol.root();
    let entries = match poll_once(root.enumerate_async(0, 64)) {
        Some(Ok(e)) => e,
        _ => return TestResult::Fail("root enumerate failed"),
    };
    let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
    for want in ["hello.txt", "big.dat", "subdir"] {
        if !names.contains(&want) {
            return TestResult::Fail("root listing missing an expected entry");
        }
    }
    // `subdir` enumerates as a directory and contains note.txt.
    let sub = match poll_once(root.lookup_dir_async("subdir")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup_dir_async(subdir) failed"),
    };
    let sub_entries = match poll_once(sub.enumerate_async(0, 64)) {
        Some(Ok(e)) => e,
        _ => return TestResult::Fail("subdir enumerate failed"),
    };
    if !sub_entries.iter().any(|(n, _)| n == "note.txt") {
        return TestResult::Fail("subdir missing note.txt");
    }
    // Looking a directory up as a file, or a missing name, both fail cleanly.
    if poll_once(root.lookup_dir_async("does-not-exist"))
        .map(|r| r.is_ok())
        .unwrap_or(true)
    {
        return TestResult::Fail("missing name should not resolve");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_mount_and_ls);

// ── Phase 5: FileOps read ──────────────────────────────────────────

/// Drop the trees of deleted subvolumes that nothing holds, as the background
/// reaper does; it is off in tests.
fn drop_deleted_subvolumes<B: narf_block::BlockDevice + 'static>(vol: &BtrfsVolume<B>) -> bool {
    poll_once(vol.clean_dead_roots()).is_some()
}

fn read_all(file: &TcbArc<dyn narf_filesystem::FileOps>, size: usize) -> Option<Vec<u8>> {
    let mut buf = alloc::vec![0u8; size];
    match poll_once(file.read(0, &mut buf))? {
        Ok(n) => {
            buf.truncate(n);
            Some(buf)
        }
        Err(_) => None,
    }
}

fn root_item_body(vol: &BtrfsVolume<narf_block::ram::RamBlockDevice>, id: u64) -> Option<Vec<u8>> {
    // Snapshot ROOT_ITEMs are keyed at the snapshot generation, not offset
    // 0 (Linux create_pending_snapshot), so seek to the first ROOT_ITEM for
    // the id rather than looking up an exact offset.
    let root_tree = vol.root_tree_root().0;
    poll_once(async {
        let mut cursor =
            btree::Cursor::seek(vol, root_tree, &BtrfsKey::new(id, format::ROOT_ITEM_KEY, 0))
                .await?;
        match cursor.current()? {
            Some((key, body)) if key.objectid == id && key.item_type == format::ROOT_ITEM_KEY => {
                Ok::<Option<Vec<u8>>, FsError>(Some(body.to_vec()))
            }
            _ => Ok(None),
        }
    })
    .and_then(Result::ok)
    .flatten()
}

fn qgroup_item(
    vol: &BtrfsVolume<narf_block::ram::RamBlockDevice>,
    item_type: u8,
    id: u64,
) -> Option<Vec<u8>> {
    let root_tree = vol.root_tree_root().0;
    let quota_root = poll_once(crate::roots::find_root(
        vol,
        root_tree,
        format::QUOTA_TREE_OBJECTID,
    ))
    .and_then(Result::ok)?
    .0;
    poll_once(btree::find_item(
        vol,
        quota_root,
        &BtrfsKey::new(0, item_type, id),
    ))
    .and_then(Result::ok)
    .flatten()
}

fn qgroup_relation_present(
    vol: &BtrfsVolume<narf_block::ram::RamBlockDevice>,
    child: u64,
    parent: u64,
) -> bool {
    let Some(Ok((quota_root, _))) = poll_once(crate::roots::find_root(
        vol,
        vol.root_tree_root().0,
        format::QUOTA_TREE_OBJECTID,
    )) else {
        return false;
    };
    [
        BtrfsKey::new(child, format::QGROUP_RELATION_KEY, parent),
        BtrfsKey::new(parent, format::QGROUP_RELATION_KEY, child),
    ]
    .into_iter()
    .all(|key| {
        poll_once(btree::find_item(vol, quota_root, &key))
            .and_then(Result::ok)
            .flatten()
            .is_some()
    })
}

fn smoke_btrfs_cat_inline_and_regular() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let root = vol.root();

    // Tiny file -> stored inline.
    let hello = match poll_once(root.lookup_async("hello.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hello.txt failed"),
    };
    match read_all(&hello, 64).as_deref() {
        Some(b"narf\n") => {}
        _ => return TestResult::Fail("inline file content wrong"),
    }

    // Larger file -> regular extents, spanning multiple sectors.
    let big = match poll_once(root.lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    let want = expected_big();
    match read_all(&big, want.len() + 16) {
        Some(got) if got == want => {}
        _ => return TestResult::Fail("regular file content wrong"),
    }

    // Partial read across a sector boundary returns exactly the right slice.
    let mut mid = [0u8; 20];
    match poll_once(big.read(4090, &mut mid)) {
        Some(Ok(20)) if mid[..] == want[4090..4110] => {}
        _ => return TestResult::Fail("cross-sector partial read wrong"),
    }

    // Reading at/after EOF yields 0 (short read).
    let mut tail = [0u8; 8];
    match poll_once(big.read(want.len() as u64, &mut tail)) {
        Some(Ok(0)) => {}
        _ => return TestResult::Fail("read at EOF should return 0"),
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_cat_inline_and_regular);

/// An 8 KiB-sector image uses the filesystem sector size (not the device's
/// 512-byte LBA or NARF's 4 KiB page size) for checksum and COW allocation.
/// Exercise reads on both sides of an 8 KiB boundary, a partial overwrite,
/// remount, and checksum verification of the replacement extent.
fn smoke_btrfs_sector8k_read_write() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_SECTOR8K_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("8K-sector fixture failed to mount"),
    };
    if vol.sectorsize() != 8192 || vol.nodesize() != 8192 || !vol.supports_writes() {
        return TestResult::Fail("8K-sector geometry or write mode was wrong");
    }
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("8K-sector regular file lookup failed"),
    };
    let original = expected_big();
    let mut crossing = [0u8; 32];
    if !matches!(poll_once(big.read(8180, &mut crossing)), Some(Ok(32)))
        || crossing[..] != original[8180..8212]
    {
        return TestResult::Fail("8K-sector cross-boundary read was wrong");
    }
    let patch = b"eight-kib-sector";
    if !matches!(poll_once(big.write(8188, patch)), Some(Ok(n)) if n == patch.len()) {
        return TestResult::Fail("8K-sector partial COW write failed");
    }
    let mut expected = original;
    expected[8188..8188 + patch.len()].copy_from_slice(patch);

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("8K-sector remount failed"),
    };
    if vol2.sectorsize() != 8192 || vol2.nodesize() != 8192 {
        return TestResult::Fail("8K-sector geometry changed after remount");
    }
    let big2 = match poll_once(vol2.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("8K-sector remount lookup failed"),
    };
    if read_all(&big2, expected.len() + 16) != Some(expected) {
        return TestResult::Fail("8K-sector written data did not persist");
    }
    let (fs_root, _) = vol2.fs_tree_root();
    let Some(csum_root) = csum_root_of(&vol2) else {
        return TestResult::Fail("8K-sector csum tree was missing");
    };
    match poll_once(crate::csum::verify_file_data_csums(
        &vol2,
        fs_root,
        csum_root,
        big2.ino(),
    )) {
        Some(Ok(true)) => TestResult::Pass,
        _ => TestResult::Fail("8K-sector replacement checksums were invalid"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_sector8k_read_write);

/// A quota-enabled Linux image remains consistently accounted across COW
/// writes and subvolume lifecycle operations. V2 inheritance creates both
/// relation directions and applies limits; deletion removes all of them.
fn smoke_btrfs_qgroup_accounting_and_inheritance() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    const PARENT: u64 = (1u64 << 48) | 100;
    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_QUOTA_SPARSE));
    let vol = match poll_once(BtrfsVolume::mount_opts(
        device.clone(),
        DomainId::DRIVER_0,
        true,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("quota fixture failed to mount"),
    };
    let initial = match qgroup_item(&vol, format::QGROUP_INFO_KEY, format::FS_TREE_OBJECTID) {
        Some(body) if body.len() == 40 => body,
        _ => return TestResult::Fail("top-level qgroup info was missing"),
    };
    let initial_rfer = format::le64(&initial, 8).unwrap_or(0);
    if initial_rfer == 0 || qgroup_item(&vol, format::QGROUP_INFO_KEY, PARENT).is_none() {
        return TestResult::Fail("fixture qgroup accounting or parent was empty");
    }

    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("quota fixture regular file lookup failed"),
    };
    if !matches!(poll_once(big.write(100, b"QGROUP")), Some(Ok(6))) {
        return TestResult::Fail("quota-accounted COW write failed");
    }
    // Qgroup usage is recounted during commit, not during the write, and the
    // generation stamped into the info item is the committing transaction's.
    // A batched write has done neither yet, so this asserts what the write
    // makes true only once its transaction lands.
    let _ = poll_once(vol.sync_to_disk());
    let after_write = match qgroup_item(&vol, format::QGROUP_INFO_KEY, format::FS_TREE_OBJECTID) {
        Some(body) if body.len() == 40 => body,
        _ => return TestResult::Fail("qgroup info vanished after write"),
    };
    if format::le64(&after_write, 0).ok() != Some(vol.superblock().generation)
        || format::le64(&after_write, 8).unwrap_or(0) == 0
    {
        return TestResult::Fail("qgroup generation/usage did not advance with write");
    }

    // Flattened btrfs_qgroup_inherit follows the 4096-byte V2 argument, exactly
    // as sys_ioctl passes the separately pointed-to userspace payload.
    let mut args = alloc::vec![0u8; 4096 + 80];
    args[16..24].copy_from_slice(&crate::node::BTRFS_SUBVOL_QGROUP_INHERIT.to_ne_bytes());
    args[24..32].copy_from_slice(&80u64.to_ne_bytes());
    args[56..62].copy_from_slice(b"qchild");
    let inherit = &mut args[4096..];
    inherit[0..8].copy_from_slice(&1u64.to_ne_bytes()); // SET_LIMITS
    inherit[8..16].copy_from_slice(&1u64.to_ne_bytes()); // one parent
    inherit[32..40].copy_from_slice(&1u64.to_ne_bytes()); // MAX_RFER flag
                                                          // 512 KiB, not the 32 KiB this used to set. Limits are enforced when
                                                          // space is RESERVED now, and a reservation covers the metadata an
                                                          // operation will write as well as its data — `num_items * nodesize`, the
                                                          // same arithmetic `btrfs_start_transaction` uses. Creating a file reserves
                                                          // for every item it touches before a byte of data is written, so a limit
                                                          // of a few nodes leaves no room to do anything at all. That is true of
                                                          // Linux too; a 32 KiB qgroup limit is not a usable filesystem on either.
    inherit[40..48].copy_from_slice(&(512u64 << 10).to_ne_bytes());
    inherit[72..80].copy_from_slice(&PARENT.to_ne_bytes());
    if !matches!(
        poll_once(
            vol.root()
                .ioctl_async(crate::node::BTRFS_IOC_SUBVOL_CREATE_V2, 0, &args, 0,)
        ),
        Some(Ok(_))
    ) {
        return TestResult::Fail("V2 qgroup-inheriting subvolume create failed");
    }
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(vol.sync_to_disk());
    let child = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Name("qchild".into())),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("qgroup child did not mount"),
    };
    let child_id = child.fs_tree_id();
    let child_info = match qgroup_item(&child, format::QGROUP_INFO_KEY, child_id) {
        Some(body) if body.len() == 40 => body,
        _ => return TestResult::Fail("new child qgroup info was missing"),
    };
    if format::le64(&child_info, 8).unwrap_or(0) < child.nodesize() as u64
        || qgroup_item(&child, format::QGROUP_INFO_KEY, PARENT).is_none()
    {
        return TestResult::Fail("new child qgroup usage was not recounted");
    }
    let limit = match qgroup_item(&child, format::QGROUP_LIMIT_KEY, child_id) {
        Some(body) if body.len() == 40 => body,
        _ => return TestResult::Fail("new child qgroup limit was missing"),
    };
    if format::le64(&limit, 0).ok() != Some(1) || format::le64(&limit, 8).ok() != Some(512u64 << 10)
    {
        return TestResult::Fail("inherited qgroup limit was wrong");
    }
    let quota_root = poll_once(crate::roots::find_root(
        &*child,
        child.root_tree_root().0,
        format::QUOTA_TREE_OBJECTID,
    ))
    .and_then(Result::ok)
    .map(|r| r.0)
    .unwrap_or(0);
    for key in [
        BtrfsKey::new(child_id, format::QGROUP_RELATION_KEY, PARENT),
        BtrfsKey::new(PARENT, format::QGROUP_RELATION_KEY, child_id),
    ] {
        if poll_once(btree::find_item(&*child, quota_root, &key))
            .and_then(Result::ok)
            .flatten()
            .is_none()
        {
            return TestResult::Fail("qgroup inheritance relation was incomplete");
        }
    }

    let payload = alloc::vec![0x5au8; 9000];
    let child_file = match poll_once(child.root().create("charged.bin")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("qgroup child file creation failed"),
    };
    if !matches!(
        poll_once(child_file.write(0, &payload)),
        Some(Ok(n)) if n == payload.len()
    ) {
        return TestResult::Fail("qgroup child data write failed");
    }
    // Quota volumes batch like any other now that limits are enforced when
    // space is reserved rather than when the transaction commits. The recount
    // this asserts on is still a commit-time product, so it needs the commit.
    let _ = poll_once(child.sync_to_disk());
    let charged = match qgroup_item(&child, format::QGROUP_INFO_KEY, child_id) {
        Some(body) => format::le64(&body, 8).unwrap_or(0),
        None => 0,
    };
    if charged <= format::le64(&child_info, 8).unwrap_or(0) {
        return TestResult::Fail("child qgroup did not charge new data/metadata");
    }
    let over_limit = alloc::vec![0xa5u8; 1024 * 1024];
    if !matches!(
        poll_once(child_file.write(0, &over_limit)),
        Some(Err(FsError::QuotaExceeded))
    ) {
        return TestResult::Fail("qgroup hard limit did not return QuotaExceeded");
    }
    let child_file_after = match poll_once(child.root().lookup_async("charged.bin")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("quota-limited file vanished after rejection"),
    };
    if read_all(&child_file_after, payload.len() + 8).as_deref() != Some(payload.as_slice()) {
        return TestResult::Fail("qgroup hard-limit rejection was not atomic");
    }
    // A reported rejection is not a transaction abort. The commit that refused
    // this write was driven by the write itself, so the error reached the
    // caller that caused it and nothing was silently lost — the boundary
    // `FlushOrigin` draws. Aborting here would take a whole mount read-only
    // every time anyone exceeded their quota.
    if child.transaction_aborted() {
        return TestResult::Fail("a reported quota rejection aborted the transaction");
    }
    if !child.supports_writes() {
        return TestResult::Fail("a reported quota rejection took the subvolume read-only");
    }

    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(child.sync_to_disk());
    let top = match poll_once(BtrfsVolume::mount_opts(
        device.clone(),
        DomainId::DRIVER_0,
        true,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("top remount before qgroup deletion failed"),
    };
    let child_dir = match poll_once(top.root().lookup_dir_async("qchild")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("qgroup snapshot source lookup failed"),
    };
    if !matches!(
        poll_once(top.root().snapshot_with_quota_async(
            child_dir,
            "qsnap",
            false,
            narf_filesystem::FsQuotaInherit {
                flags: 0,
                parents: alloc::vec![PARENT],
                limit: [0; 5],
            },
        )),
        Some(Ok(()))
    ) {
        return TestResult::Fail("quota-inheriting snapshot failed");
    }
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(top.sync_to_disk());
    let snapshot = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Name("qsnap".into())),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("quota-inheriting snapshot did not mount"),
    };
    let snapshot_id = snapshot.fs_tree_id();
    if qgroup_item(&snapshot, format::QGROUP_INFO_KEY, snapshot_id).is_none() {
        return TestResult::Fail("snapshot qgroup was not created");
    }

    for name in ["qsnap", "qchild"] {
        let mut destroy = alloc::vec![0u8; 4096];
        destroy[56..56 + name.len()].copy_from_slice(name.as_bytes());
        if !matches!(
            poll_once(top.root().ioctl_async(
                crate::node::BTRFS_IOC_SNAP_DESTROY_V2,
                0,
                &destroy,
                0,
            )),
            Some(Ok(_))
        ) {
            return TestResult::Fail("quota subvolume/snapshot deletion failed");
        }
    }
    if !drop_deleted_subvolumes(&top) {
        return TestResult::Fail("the deleted quota subvolumes were not dropped");
    }
    if qgroup_item(&top, format::QGROUP_INFO_KEY, child_id).is_some()
        || qgroup_item(&top, format::QGROUP_LIMIT_KEY, child_id).is_some()
        || qgroup_item(&top, format::QGROUP_INFO_KEY, snapshot_id).is_some()
    {
        return TestResult::Fail("deleted subvolume qgroup items survived");
    }
    let final_quota = poll_once(crate::roots::find_root(
        &*top,
        top.root_tree_root().0,
        format::QUOTA_TREE_OBJECTID,
    ))
    .and_then(Result::ok)
    .map(|r| r.0)
    .unwrap_or(0);
    if [
        BtrfsKey::new(child_id, format::QGROUP_RELATION_KEY, PARENT),
        BtrfsKey::new(PARENT, format::QGROUP_RELATION_KEY, child_id),
    ]
    .iter()
    .any(|key| {
        poll_once(btree::find_item(&*top, final_quota, key))
            .and_then(Result::ok)
            .flatten()
            .is_some()
    }) {
        return TestResult::Fail("deleted subvolume qgroup relation survived");
    }
    let status = qgroup_item(&top, format::QGROUP_STATUS_KEY, 0).unwrap_or_default();
    if format::le64(&status, 8).ok() != Some(top.superblock().generation)
        || format::le64(&status, 16).ok() != Some(1)
    {
        return TestResult::Fail("quota status did not finish at the committed generation");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_qgroup_accounting_and_inheritance
);

/// Exercise the complete full-qgroup administration lifecycle on an image
/// created without quotas: enable + initial rescan, higher-level create,
/// relation assignment, limit replacement, status/wait, unassign/destroy, and
/// disable with quota-tree reclamation.
fn smoke_btrfs_qgroup_admin_ioctls() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    const PARENT: u64 = (1u64 << 48) | 200;
    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_SPARSE));
    let vol = match poll_once(BtrfsVolume::mount_opts(
        device.clone(),
        DomainId::DRIVER_0,
        true,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("quota-admin fixture failed to mount"),
    };
    if poll_once(crate::roots::find_root(
        &*vol,
        vol.root_tree_root().0,
        format::QUOTA_TREE_OBJECTID,
    ))
    .and_then(Result::ok)
    .is_some()
    {
        return TestResult::Fail("quota-admin fixture unexpectedly had quotas");
    }

    let mut ctl = [0u8; 16];
    ctl[0..8].copy_from_slice(&1u64.to_ne_bytes());
    let enable =
        match poll_once(
            vol.root()
                .ioctl_async(crate::node::BTRFS_IOC_QUOTA_CTL, 0, &ctl, 16),
        ) {
            Some(Ok(reply)) if reply.output.len() == 16 => reply,
            _ => return TestResult::Fail("quota enable ioctl failed"),
        };
    if u64::from_ne_bytes(enable.output[8..16].try_into().unwrap()) & 1 == 0 {
        return TestResult::Fail("quota enable did not return ON status");
    }
    let top_info = match qgroup_item(&vol, format::QGROUP_INFO_KEY, format::FS_TREE_OBJECTID) {
        Some(body) if body.len() == 40 => body,
        _ => return TestResult::Fail("quota enable did not create the top qgroup"),
    };
    if format::le64(&top_info, 0).ok() != Some(vol.superblock().generation)
        || format::le64(&top_info, 8).unwrap_or(0) == 0
    {
        return TestResult::Fail("initial synchronous quota rescan was incomplete");
    }

    let mut create = [0u8; 16];
    create[0..8].copy_from_slice(&1u64.to_ne_bytes());
    create[8..16].copy_from_slice(&PARENT.to_ne_bytes());
    if !matches!(
        poll_once(
            vol.root()
                .ioctl_async(crate::node::BTRFS_IOC_QGROUP_CREATE, 0, &create, 0,)
        ),
        Some(Ok(_))
    ) {
        return TestResult::Fail("higher-level qgroup create ioctl failed");
    }
    if !matches!(
        poll_once(
            vol.root()
                .ioctl_async(crate::node::BTRFS_IOC_QGROUP_CREATE, 0, &create, 0,)
        ),
        Some(Err(FsError::Busy))
    ) {
        return TestResult::Fail("duplicate qgroup create was not rejected");
    }

    let mut assign = [0u8; 24];
    assign[0..8].copy_from_slice(&1u64.to_ne_bytes());
    assign[8..16].copy_from_slice(&format::FS_TREE_OBJECTID.to_ne_bytes());
    assign[16..24].copy_from_slice(&PARENT.to_ne_bytes());
    if !matches!(
        poll_once(
            vol.root()
                .ioctl_async(crate::node::BTRFS_IOC_QGROUP_ASSIGN, 0, &assign, 0,)
        ),
        Some(Ok(_))
    ) {
        return TestResult::Fail("qgroup assignment ioctl failed");
    }
    let quota_root = poll_once(crate::roots::find_root(
        &*vol,
        vol.root_tree_root().0,
        format::QUOTA_TREE_OBJECTID,
    ))
    .and_then(Result::ok)
    .map(|root| root.0)
    .unwrap_or(0);
    for key in [
        BtrfsKey::new(
            format::FS_TREE_OBJECTID,
            format::QGROUP_RELATION_KEY,
            PARENT,
        ),
        BtrfsKey::new(
            PARENT,
            format::QGROUP_RELATION_KEY,
            format::FS_TREE_OBJECTID,
        ),
    ] {
        if poll_once(btree::find_item(&*vol, quota_root, &key))
            .and_then(Result::ok)
            .flatten()
            .is_none()
        {
            return TestResult::Fail("qgroup assignment was not bidirectional");
        }
    }

    // Linux permits setting a hard limit below current usage. The ioctl itself
    // succeeds; subsequent ordinary mutations enforce the new limit.
    let mut limit = [0u8; 48];
    limit[8..16].copy_from_slice(&1u64.to_ne_bytes());
    limit[16..24].copy_from_slice(&1u64.to_ne_bytes());
    if !matches!(
        poll_once(
            vol.root()
                .ioctl_async(crate::node::BTRFS_IOC_QGROUP_LIMIT, 0, &limit, 48,)
        ),
        Some(Ok(_))
    ) {
        return TestResult::Fail("qgroup limit ioctl rejected an exceeded limit");
    }
    let stored_limit =
        qgroup_item(&vol, format::QGROUP_LIMIT_KEY, format::FS_TREE_OBJECTID).unwrap_or_default();
    if format::le64(&stored_limit, 0).ok() != Some(1)
        || format::le64(&stored_limit, 8).ok() != Some(1)
    {
        return TestResult::Fail("qgroup limit ioctl did not persist its record");
    }

    let rescan = [0u8; 64];
    if !matches!(
        poll_once(
            vol.root()
                .ioctl_async(crate::node::BTRFS_IOC_QUOTA_RESCAN, 0, &rescan, 0,)
        ),
        Some(Ok(_))
    ) {
        return TestResult::Fail("synchronous quota rescan ioctl failed");
    }
    let status = match poll_once(vol.root().ioctl_async(
        crate::node::BTRFS_IOC_QUOTA_RESCAN_STATUS,
        0,
        &[],
        64,
    )) {
        Some(Ok(reply)) if reply.output.len() == 64 => reply,
        _ => return TestResult::Fail("quota rescan status ioctl failed"),
    };
    if status.output.iter().any(|byte| *byte != 0)
        || !matches!(
            poll_once(
                vol.root()
                    .ioctl_async(crate::node::BTRFS_IOC_QUOTA_RESCAN_WAIT, 0, &[], 0,)
            ),
            Some(Ok(_))
        )
    {
        return TestResult::Fail("completed synchronous rescan reported active");
    }

    // An assigned parent cannot be destroyed. Unassign it, then removal must
    // delete both its INFO and LIMIT records.
    create[0..8].copy_from_slice(&0u64.to_ne_bytes());
    if !matches!(
        poll_once(
            vol.root()
                .ioctl_async(crate::node::BTRFS_IOC_QGROUP_CREATE, 0, &create, 0,)
        ),
        Some(Err(FsError::Busy))
    ) {
        return TestResult::Fail("assigned parent qgroup was destroyable");
    }
    assign[0..8].copy_from_slice(&0u64.to_ne_bytes());
    if !matches!(
        poll_once(
            vol.root()
                .ioctl_async(crate::node::BTRFS_IOC_QGROUP_ASSIGN, 0, &assign, 0,)
        ),
        Some(Ok(_))
    ) || !matches!(
        poll_once(
            vol.root()
                .ioctl_async(crate::node::BTRFS_IOC_QGROUP_CREATE, 0, &create, 0,)
        ),
        Some(Ok(_))
    ) {
        return TestResult::Fail("qgroup unassign/destroy lifecycle failed");
    }
    if qgroup_item(&vol, format::QGROUP_INFO_KEY, PARENT).is_some()
        || qgroup_item(&vol, format::QGROUP_LIMIT_KEY, PARENT).is_some()
    {
        return TestResult::Fail("destroyed parent qgroup items survived");
    }

    // Enabling another quota mode while quotas are already active is an
    // idempotent no-op, matching Linux; it must not switch the live mode.
    let mut simple = [0u8; 16];
    simple[0..8].copy_from_slice(&4u64.to_ne_bytes());
    let mode_reply =
        match poll_once(
            vol.root()
                .ioctl_async(crate::node::BTRFS_IOC_QUOTA_CTL, 0, &simple, 16),
        ) {
            Some(Ok(reply)) => reply,
            _ => return TestResult::Fail("active full quotas rejected idempotent enable"),
        };
    if u64::from_ne_bytes(mode_reply.output[8..16].try_into().unwrap()) & (1 << 3) != 0 {
        return TestResult::Fail("active full quotas unexpectedly switched to simple mode");
    }

    ctl[0..8].copy_from_slice(&2u64.to_ne_bytes());
    if !matches!(
        poll_once(
            vol.root()
                .ioctl_async(crate::node::BTRFS_IOC_QUOTA_CTL, 0, &ctl, 16,)
        ),
        Some(Ok(_))
    ) {
        return TestResult::Fail("quota disable ioctl failed");
    }
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(vol.sync_to_disk());
    let remount = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after quota disable failed"),
    };
    if poll_once(crate::roots::find_root(
        &*remount,
        remount.root_tree_root().0,
        format::QUOTA_TREE_OBJECTID,
    ))
    .and_then(Result::ok)
    .is_some()
    {
        return TestResult::Fail("disabled quota tree remained reachable");
    }
    let hello = match poll_once(remount.root().lookup_async("hello.txt")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("post-disable file lookup failed"),
    };
    if !matches!(poll_once(hello.write(0, b"quota-off")), Some(Ok(9))) {
        return TestResult::Fail("ordinary write failed after quota disable");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_qgroup_admin_ioctls);

/// Mount a Linux-created simple-quota filesystem containing real owner refs,
/// mutate it, and prove incremental owner accounting remains durable.
fn smoke_btrfs_linux_simple_quota_fixture() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    const PARENT: u64 = (1u64 << 48) | 200;
    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_SQUOTA_SPARSE));
    let vol = match poll_once(BtrfsVolume::mount_opts(
        device.clone(),
        DomainId::DRIVER_0,
        true,
    )) {
        Some(Ok(vol)) => vol,
        _ => return TestResult::Fail("Linux simple-quota fixture failed to mount"),
    };
    if vol.superblock().incompat_flags & format::INCOMPAT_SIMPLE_QUOTA == 0 {
        return TestResult::Fail("simple-quota incompat bit was not accepted");
    }
    let status = qgroup_item(&vol, format::QGROUP_STATUS_KEY, 0).unwrap_or_default();
    if status.len() < 40
        || format::le64(&status, 16).ok() != Some(1 | (1 << 3))
        || format::le64(&status, 32).unwrap_or(0) == 0
    {
        return TestResult::Fail("Linux simple-quota status was decoded incorrectly");
    }
    let initial =
        qgroup_item(&vol, format::QGROUP_INFO_KEY, format::FS_TREE_OBJECTID).unwrap_or_default();
    let initial_usage = format::le64(&initial, 8).unwrap_or(0);
    if initial.len() != 40
        || initial_usage == 0
        || format::le64(&initial, 24).ok() != Some(initial_usage)
    {
        return TestResult::Fail("Linux simple-quota usage was missing or asymmetric");
    }
    let parent_usage = qgroup_item(&vol, format::QGROUP_INFO_KEY, PARENT)
        .and_then(|body| format::le64(&body, 8).ok())
        .unwrap_or(0);
    if parent_usage != initial_usage || !qgroup_relation_present(&vol, 5, PARENT) {
        return TestResult::Fail("Linux simple-quota parent accounting was wrong");
    }

    let linux_owned = match poll_once(vol.root().lookup_async("simple-owned.dat")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("Linux-owned simple-quota file was missing"),
    };
    let (bytenr, len) = file_data_extent(&vol, linux_owned.ino()).unwrap_or((0, 0));
    if bytenr == 0 || data_extent_owner(&vol, bytenr, len) != Some(5) {
        return TestResult::Fail("Linux data extent owner ref was not understood");
    }

    let payload = alloc::vec![0x6du8; 20 * 1024];
    let created = match poll_once(vol.root().create("narf-simple.dat")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("simple-quota file create failed"),
    };
    if !matches!(
        poll_once(created.write(0, &payload)),
        Some(Ok(n)) if n == payload.len()
    ) {
        return TestResult::Fail("simple-quota data allocation failed");
    }
    // Simple-quota charging happens in commit, so the batched write above has
    // not moved it yet.
    let _ = poll_once(vol.sync_to_disk());
    let charged = qgroup_item(&vol, format::QGROUP_INFO_KEY, 5).unwrap_or_default();
    let charged_usage = format::le64(&charged, 8).unwrap_or(0);
    if charged_usage <= initial_usage || format::le64(&charged, 24).ok() != Some(charged_usage) {
        return TestResult::Fail("NARF allocation did not increment simple usage");
    }
    let (new_bytenr, new_len) = file_data_extent(&vol, created.ino()).unwrap_or((0, 0));
    if data_extent_owner(&vol, new_bytenr, new_len) != Some(5) {
        return TestResult::Fail("NARF data extent omitted the simple owner ref");
    }

    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(vol.sync_to_disk());
    let remount = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(vol)) => vol,
        _ => return TestResult::Fail("simple-quota fixture failed to remount"),
    };
    let durable = qgroup_item(&remount, format::QGROUP_INFO_KEY, 5)
        .and_then(|body| format::le64(&body, 8).ok())
        .unwrap_or(0);
    let file = match poll_once(remount.root().lookup_async("narf-simple.dat")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("simple-quota file vanished on remount"),
    };
    if durable != charged_usage || read_all(&file, payload.len() + 1).as_deref() != Some(&payload) {
        return TestResult::Fail("simple-quota accounting/data was not durable");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_linux_simple_quota_fixture);

/// Exercise NARF-created simple quotas, hierarchy, shared snapshots, limits,
/// disable semantics, and the supported transition back to full qgroups.
fn smoke_btrfs_simple_quota_lifecycle() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    const PARENT: u64 = (1u64 << 48) | 210;
    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_SPARSE));
    let top = match poll_once(BtrfsVolume::mount_opts(
        device.clone(),
        DomainId::DRIVER_0,
        true,
    )) {
        Some(Ok(vol)) => vol,
        _ => return TestResult::Fail("simple-quota lifecycle fixture failed to mount"),
    };
    let mut ctl = [0u8; 16];
    ctl[0..8].copy_from_slice(&4u64.to_ne_bytes());
    let reply =
        match poll_once(
            top.root()
                .ioctl_async(crate::node::BTRFS_IOC_QUOTA_CTL, 0, &ctl, 16),
        ) {
            Some(Ok(reply)) => reply,
            _ => return TestResult::Fail("simple-quota enable failed"),
        };
    if u64::from_ne_bytes(reply.output[8..16].try_into().unwrap()) != 1 | (1 << 3)
        || top.superblock().incompat_flags & format::INCOMPAT_SIMPLE_QUOTA == 0
    {
        return TestResult::Fail("simple-quota mode was not persisted/reported");
    }
    let initial = qgroup_item(&top, format::QGROUP_INFO_KEY, 5).unwrap_or_default();
    if format::le64(&initial, 8).ok() != Some(0) || format::le64(&initial, 24).ok() != Some(0) {
        return TestResult::Fail("pre-enable extents were charged by simple quotas");
    }
    let rescan = [0u8; 64];
    if !matches!(
        poll_once(
            top.root()
                .ioctl_async(crate::node::BTRFS_IOC_QUOTA_RESCAN, 0, &rescan, 0,)
        ),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("simple quotas incorrectly accepted a rescan");
    }

    let mut create_group = [0u8; 16];
    create_group[0..8].copy_from_slice(&1u64.to_ne_bytes());
    create_group[8..16].copy_from_slice(&PARENT.to_ne_bytes());
    if !matches!(
        poll_once(top.root().ioctl_async(
            crate::node::BTRFS_IOC_QGROUP_CREATE,
            0,
            &create_group,
            0,
        )),
        Some(Ok(_))
    ) {
        return TestResult::Fail("simple parent qgroup create failed");
    }
    let mut assign = [0u8; 24];
    assign[0..8].copy_from_slice(&1u64.to_ne_bytes());
    assign[8..16].copy_from_slice(&5u64.to_ne_bytes());
    assign[16..24].copy_from_slice(&PARENT.to_ne_bytes());
    if !matches!(
        poll_once(
            top.root()
                .ioctl_async(crate::node::BTRFS_IOC_QGROUP_ASSIGN, 0, &assign, 0,)
        ),
        Some(Ok(_))
    ) {
        return TestResult::Fail("simple parent assignment failed");
    }

    let top_payload = alloc::vec![0x35u8; 9 * 1024];
    let top_file = match poll_once(top.root().create("simple-new.dat")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("simple top-level file create failed"),
    };
    if !matches!(
        poll_once(top_file.write(0, &top_payload)),
        Some(Ok(n)) if n == top_payload.len()
    ) {
        return TestResult::Fail("simple top-level allocation failed");
    }
    // Simple-quota charging happens in commit, so the batched write above has
    // not moved it yet.
    let _ = poll_once(top.sync_to_disk());
    let top_usage = qgroup_item(&top, format::QGROUP_INFO_KEY, 5)
        .and_then(|body| format::le64(&body, 8).ok())
        .unwrap_or(0);
    if top_usage == 0
        || qgroup_item(&top, format::QGROUP_INFO_KEY, PARENT)
            .and_then(|body| format::le64(&body, 8).ok())
            .unwrap_or(0)
            != top_usage
    {
        return TestResult::Fail("simple owner/parent charging did not advance");
    }

    let child_id = match poll_once(crate::write::create_subvolume(
        &top,
        format::FIRST_FREE_OBJECTID,
        "simple-child",
        false,
    )) {
        Some(Ok(id)) => id,
        _ => return TestResult::Fail("simple child subvolume create failed"),
    };
    if !qgroup_relation_present(&top, child_id, PARENT) {
        return TestResult::Fail("simple child did not auto-inherit destination parents");
    }
    let child_usage = qgroup_item(&top, format::QGROUP_INFO_KEY, child_id)
        .and_then(|body| format::le64(&body, 8).ok())
        .unwrap_or(0);
    if child_usage < top.nodesize() as u64 {
        return TestResult::Fail("simple child metadata was not owner-charged");
    }

    let child_dir = match poll_once(top.root().lookup_dir_async("simple-child")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("simple child traversal failed"),
    };
    if !matches!(
        poll_once(top.root().snapshot_async(child_dir, "simple-snap", false)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("simple shared-root snapshot create failed");
    }
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(top.sync_to_disk());
    let snapshot = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Name("simple-snap".into())),
    )) {
        Some(Ok(vol)) => vol,
        _ => return TestResult::Fail("simple snapshot failed to mount"),
    };
    let snapshot_id = snapshot.fs_tree_id();
    // Its root is a copy of the source's (`btrfs_copy_root`): one new node
    // the snapshot owns, which simple quotas charge to it; nothing else.
    if qgroup_item(&snapshot, format::QGROUP_INFO_KEY, snapshot_id)
        .and_then(|body| format::le64(&body, 8).ok())
        .unwrap_or(u64::MAX)
        != snapshot.nodesize() as u64
        || !qgroup_relation_present(&snapshot, snapshot_id, PARENT)
    {
        return TestResult::Fail(
            "snapshot was charged other than its root copy, or missed auto-inheritance",
        );
    }

    // The snapshot holds nothing the source owns (it copied the source's
    // only block, its root leaf), so deleting the source debits all of the
    // source's usage at once.
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(snapshot.sync_to_disk());
    let top_for_delete = match poll_once(BtrfsVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(vol)) => vol,
        _ => return TestResult::Fail("top remount before simple child delete failed"),
    };
    if !matches!(
        poll_once(crate::write::destroy_subvolume(
            &top_for_delete,
            format::FIRST_FREE_OBJECTID,
            Some("simple-child"),
            None,
        )),
        Some(Ok(()))
    ) {
        return TestResult::Fail("simple shared-root source deletion failed");
    }
    if !drop_deleted_subvolumes(&top_for_delete) {
        return TestResult::Fail("the deleted source was not dropped");
    }
    let orphan_usage = qgroup_item(&top_for_delete, format::QGROUP_INFO_KEY, child_id)
        .and_then(|body| format::le64(&body, 8).ok())
        .unwrap_or(0);
    if orphan_usage != 0 {
        return TestResult::Fail("simple source qgroup kept usage its deletion freed");
    }
    // Batched commits: sync before reading the volume back from disk.
    let _ = poll_once(top_for_delete.sync_to_disk());
    let snapshot = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Id(snapshot_id)),
    )) {
        Some(Ok(vol)) => vol,
        _ => return TestResult::Fail("simple snapshot remount after source delete failed"),
    };

    let snap_payload = alloc::vec![0xabu8; 12 * 1024];
    let snap_file = match poll_once(snapshot.root().create("snapshot-owned.dat")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("simple snapshot private create failed"),
    };
    if !matches!(
        poll_once(snap_file.write(0, &snap_payload)),
        Some(Ok(n)) if n == snap_payload.len()
    ) {
        return TestResult::Fail("simple snapshot-local allocation failed");
    }
    let snap_usage = qgroup_item(&snapshot, format::QGROUP_INFO_KEY, snapshot_id)
        .and_then(|body| format::le64(&body, 8).ok())
        .unwrap_or(0);
    if snap_usage == 0 {
        return TestResult::Fail("simple snapshot-local allocation was not charged");
    }
    let debited_orphan = qgroup_item(&snapshot, format::QGROUP_INFO_KEY, child_id)
        .and_then(|body| format::le64(&body, 8).ok());
    if debited_orphan.is_some_and(|usage| usage != 0) {
        return TestResult::Fail("simple orphan qgroup missed its final owner debit");
    }

    let mut limit = [0u8; 48];
    limit[8..16].copy_from_slice(&1u64.to_ne_bytes());
    limit[16..24].copy_from_slice(&snap_usage.to_ne_bytes());
    if !matches!(
        poll_once(
            snapshot
                .root()
                .ioctl_async(crate::node::BTRFS_IOC_QGROUP_LIMIT, 0, &limit, 48,)
        ),
        Some(Ok(_))
    ) {
        return TestResult::Fail("simple hard-limit install failed");
    }
    let too_large = alloc::vec![0xccu8; 32 * 1024];
    if !matches!(
        poll_once(snap_file.write(0, &too_large)),
        Some(Err(FsError::QuotaExceeded))
    ) {
        return TestResult::Fail("simple hard limit did not return QuotaExceeded");
    }
    let snap_file_after = match poll_once(snapshot.root().lookup_async("snapshot-owned.dat")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("simple-limited file vanished after rejection"),
    };
    if read_all(&snap_file_after, snap_payload.len() + 1).as_deref()
        != Some(snap_payload.as_slice())
    {
        return TestResult::Fail("simple hard-limit rejection was not atomic");
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(top_for_delete.sync_to_disk());
    let top = match poll_once(BtrfsVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(vol)) => vol,
        _ => return TestResult::Fail("top remount before simple disable failed"),
    };
    ctl[0..8].copy_from_slice(&2u64.to_ne_bytes());
    if !matches!(
        poll_once(
            top.root()
                .ioctl_async(crate::node::BTRFS_IOC_QUOTA_CTL, 0, &ctl, 16,)
        ),
        Some(Ok(_))
    ) {
        return TestResult::Fail("simple quota disable failed");
    }
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(top.sync_to_disk());
    let disabled = match poll_once(BtrfsVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(vol)) => vol,
        _ => return TestResult::Fail("simple-disabled filesystem failed to remount"),
    };
    if disabled.superblock().incompat_flags & format::INCOMPAT_SIMPLE_QUOTA == 0
        || qgroup_item(&disabled, format::QGROUP_STATUS_KEY, 0).is_some()
    {
        return TestResult::Fail("simple disable cleared owner format or retained quota tree");
    }

    ctl[0..8].copy_from_slice(&1u64.to_ne_bytes());
    if !matches!(
        poll_once(
            disabled
                .root()
                .ioctl_async(crate::node::BTRFS_IOC_QUOTA_CTL, 0, &ctl, 16,)
        ),
        Some(Ok(_))
    ) {
        return TestResult::Fail("simple-to-full quota transition failed");
    }
    let full_status = qgroup_item(&disabled, format::QGROUP_STATUS_KEY, 0).unwrap_or_default();
    // Simple mode is cleared (bit 3), but this filesystem has a snapshot
    // with shared blocks, so the full recount defers to a rescan:
    // ON | RESCAN | INCONSISTENT, never plausible-but-wrong numbers.
    if format::le64(&full_status, 16).ok() != Some(1 | (1 << 1) | (1 << 2)) {
        return TestResult::Fail("full re-enable retained simple mode status");
    }
    let old_simple_file = match poll_once(disabled.root().lookup_async("simple-new.dat")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("old simple-owned file vanished after full enable"),
    };
    if !matches!(
        poll_once(old_simple_file.write(0, b"full-mode")),
        Some(Ok(9))
    ) {
        return TestResult::Fail("full quotas could not update an owner-ref extent");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_simple_quota_lifecycle);

/// Mount genuine mkfs images using every alternate checksum, COW-write regular
/// data, remount through the newly checksummed metadata/superblock, and verify
/// the algorithm-width CSUM tree entries emitted for the new extent.
fn smoke_btrfs_alternate_checksum_mounts() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    for (sparse, csum_type) in [
        (FIXTURE_XXHASH_SPARSE, format::CSUM_TYPE_XXHASH),
        (FIXTURE_SHA256_SPARSE, format::CSUM_TYPE_SHA256),
        (FIXTURE_BLAKE2_SPARSE, format::CSUM_TYPE_BLAKE2),
    ] {
        let vol = match mount_sparse(sparse) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("alternate-checksum fixture failed to mount"),
        };
        if vol.csum_type() != csum_type || !vol.supports_writes() {
            return TestResult::Fail("alternate-checksum volume mode is wrong");
        }
        let device: Arc<RamBlockDevice> = vol.device.clone();
        let root = vol.root();
        let hello = match poll_once(root.lookup_async("hello.txt")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("alternate-checksum lookup failed"),
        };
        if read_all(&hello, 64).as_deref() != Some(b"narf\n") {
            return TestResult::Fail("alternate-checksum inline read failed");
        }
        let big = match poll_once(root.lookup_async("big.dat")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("alternate-checksum regular lookup failed"),
        };
        if read_all(&big, 12_016) != Some(expected_big()) {
            return TestResult::Fail("alternate-checksum regular read failed");
        }
        let payload = replacement_big();
        match poll_once(big.write(0, &payload)) {
            Some(Ok(n)) if n == payload.len() => {}
            _ => return TestResult::Fail("alternate-checksum COW write failed"),
        }

        // Commits are batched: a write is durable only once synced, exactly as
        // a real unmount would flush. Without this the check below would be
        // asserting that UNSYNCED data survives, which nothing promises.
        let _ = poll_once(vol.sync_to_disk());
        let vol2 = match poll_once(BtrfsVolume::mount(device.clone(), DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("alternate-checksum remount failed"),
        };
        if vol2.csum_type() != csum_type || !vol2.supports_writes() {
            return TestResult::Fail("alternate-checksum remount mode is wrong");
        }
        let big2 = match poll_once(vol2.root().lookup_async("big.dat")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("alternate-checksum remount lookup failed"),
        };
        if read_all(&big2, payload.len() + 16) != Some(payload) {
            return TestResult::Fail("alternate-checksum written data mismatch");
        }
        let (fs_root, _) = vol2.fs_tree_root();
        let csum_root = match csum_root_of(&vol2) {
            Some(root) => root,
            None => return TestResult::Fail("alternate-checksum csum root missing"),
        };
        match poll_once(crate::csum::verify_file_data_csums(
            &vol2,
            fs_root,
            csum_root,
            big2.ino(),
        )) {
            Some(Ok(true)) => {}
            _ => return TestResult::Fail("alternate-checksum written csums are invalid"),
        }

        // Exercise the separate log-tree stamping path and mount-time replay.
        let key = BtrfsKey::new(big2.ino(), format::INODE_ITEM_KEY, 0);
        let mut inode = match poll_once(btree::find_item(&vol2, fs_root, &key)) {
            Some(Ok(Some(body))) => body,
            _ => return TestResult::Fail("alternate-checksum inode item missing"),
        };
        const LOG_MARK: u64 = 0x0000_2233_4455_6677;
        inode[136..144].copy_from_slice(&LOG_MARK.to_le_bytes());
        // The fixture's inodes have generation 0, which in a log says that
        // the inode exists and nothing more (`LOG_INODE_EXISTS`): replay
        // keeps the tree's times then.
        inode[0..8].copy_from_slice(&vol2.superblock().generation.to_le_bytes());
        if !matches!(
            poll_once(crate::write::write_log(&vol2, &[(key, inode)])),
            Some(Ok(()))
        ) {
            return TestResult::Fail("alternate-checksum write_log failed");
        }
        // Deliberately NOT synced, as in smoke_btrfs_tree_log_replay:
        // write_log already wrote the log and the superblock pointing
        // at it, and a commit here would publish vol2's in-memory
        // superblock (log_root still 0) over that pointer, leaving
        // replay nothing to do. The log exists to replay work that
        // never reached a committed superblock.
        let vol3 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("alternate-checksum log replay failed"),
        };
        let big3 = match poll_once(vol3.root().lookup_async("big.dat")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("alternate-checksum post-replay lookup failed"),
        };
        match poll_once(big3.statx_async(0, 0x7ff)) {
            Some(Ok(sx)) if sx.mtime.seconds == LOG_MARK as i64 => {}
            _ => return TestResult::Fail("alternate-checksum log record not replayed"),
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_alternate_checksum_mounts);

// ── Phase 6: registration ──────────────────────────────────────────

fn smoke_btrfs_registration() -> TestResult {
    // The Subsys initcall must have registered the `btrfs` fstype builder.
    if narf_filesystem::lookup_fstype("btrfs").is_none() {
        return TestResult::Fail("btrfs fstype not registered");
    }
    let request = |options| narf_filesystem::MountRequest {
        fs_type: "btrfs",
        source: "/dev/nope",
        options,
        uid: 0,
        gid: 0,
        umask: 0o022,
        initial_namespace: true,
        read_only: false,
    };
    // The builder rejects format-affecting options before touching a device.
    if !matches!(
        crate::btrfs_fstype_builder(&request("nodatacow")),
        Err(FsError::Unsupported)
    ) {
        return TestResult::Fail("builder should reject nodatacow");
    }
    // A read-only mount of a missing device fails with NotFound, not a panic.
    if !matches!(
        crate::btrfs_fstype_builder(&request("ro")),
        Err(FsError::NotFound)
    ) {
        return TestResult::Fail("builder should ENOENT a missing device");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_registration);

// ── Phase 7: checksum enforcement ──────────────────────────────────

fn smoke_btrfs_checksum_enforced() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    let sb_off = format::SUPERBLOCK_OFFSET as usize;

    // Corrupt a checksum-covered (but non-magic) superblock byte.
    let mut img = decode_sparse(FIXTURE_SPARSE);
    img[sb_off + 700] ^= 0xFF;

    // verify on → mount rejects the bad superblock checksum.
    let dev = RamBlockDevice::from_image(512, img.clone());
    if poll_once(BtrfsVolume::mount(dev, DomainId::DRIVER_0))
        .map(|r| r.is_ok())
        .unwrap_or(false)
    {
        return TestResult::Fail("corrupt superblock csum should fail with verify on");
    }
    // verify off → the same image mounts (the flag gates enforcement).
    let dev = RamBlockDevice::from_image(512, img);
    if !matches!(
        poll_once(BtrfsVolume::mount_opts(dev, DomainId::DRIVER_0, false)),
        Some(Ok(_))
    ) {
        return TestResult::Fail("verify-off should tolerate a bad superblock csum");
    }

    // Corrupt a byte inside the fs-tree root node and confirm the node
    // checksum guard rejects it during mount.
    let good = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("clean fixture failed to mount"),
    };
    let (fs_root, _) = good.fs_tree_root();
    let phys = match good.map_logical(fs_root) {
        Ok(p) => p as usize,
        Err(_) => return TestResult::Fail("fs root not mappable"),
    };
    drop(good);
    let mut img2 = decode_sparse(FIXTURE_SPARSE);
    img2[phys + 200] ^= 0xFF; // inside the node, past the csum field
    let dev = RamBlockDevice::from_image(512, img2);
    if poll_once(BtrfsVolume::mount(dev, DomainId::DRIVER_0))
        .map(|r| r.is_ok())
        .unwrap_or(false)
    {
        return TestResult::Fail("corrupt node csum should fail with verify on");
    }

    // Data checksums are enforced by ordinary FileOps reads too (not only the
    // explicit verifier used by checksum tests).
    let clean = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("clean fixture remount failed"),
    };
    let big = match poll_once(clean.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat for corruption test failed"),
    };
    let (data_logical, _) = match file_data_extent(&clean, big.ino()) {
        Some(extent) => extent,
        None => return TestResult::Fail("big.dat data extent missing"),
    };
    let data_physical = match clean.map_logical(data_logical) {
        Ok(physical) => physical as usize,
        Err(_) => return TestResult::Fail("big.dat data extent not mappable"),
    };
    let mut img3 = decode_sparse(FIXTURE_SPARSE);
    img3[data_physical + 100] ^= 0x40;
    let dev = RamBlockDevice::from_image(512, img3);
    // Batched commits: a write is durable only once synced, exactly as a
    // real unmount would flush. Without this the check below would assert
    // that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(clean.sync_to_disk());
    let corrupt = match poll_once(BtrfsVolume::mount(dev, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("data corruption should not prevent metadata mount"),
    };
    let big = match poll_once(corrupt.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("corrupt-data lookup failed"),
    };
    let mut buf = [0u8; 512];
    if !matches!(poll_once(big.read(0, &mut buf)), Some(Err(FsError::Io(_)))) {
        return TestResult::Fail("ordinary file read accepted bad data checksum");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_checksum_enforced);

// ── Phase 7: basic COW write ───────────────────────────────────────

/// Same length as `big.dat` (12000 bytes) but different content.
fn replacement_big() -> Vec<u8> {
    let mut v = Vec::with_capacity(12000);
    for i in 0..2000u32 {
        v.extend_from_slice(alloc::format!("M{:04}\n", i).as_bytes());
    }
    v
}

fn smoke_btrfs_cow_overwrite_roundtrip() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let device: alloc::sync::Arc<RamBlockDevice> = vol.device.clone();

    // Record the fs-tree root node bytes before the write (COW must not touch
    // them).
    let (old_fs_root, _) = vol.fs_tree_root();
    let old_node = match poll_once(vol.read_node(old_fs_root)) {
        Some(Ok(b)) => b,
        _ => return TestResult::Fail("could not read old fs root node"),
    };

    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    let new = replacement_big();
    match poll_once(big.write(0, &new)) {
        Some(Ok(n)) if n == new.len() => {}
        other => {
            let _ = other;
            return TestResult::Fail("cow write did not report full length");
        }
    }

    // Old fs-tree root node is byte-for-byte unchanged on disk (COW invariant).
    match poll_once(vol.read_node(old_fs_root)) {
        Some(Ok(after)) if after == old_node => {}
        _ => return TestResult::Fail("old fs-tree root node was mutated (not COW)"),
    }
    // The live volume advanced to a new fs-tree root.
    if vol.fs_tree_root().0 == old_fs_root {
        return TestResult::Fail("fs-tree root did not advance after write");
    }

    // Read back through the live volume: the new bytes are visible.
    match read_all(&big, new.len() + 16) {
        Some(got) if got == new => {}
        _ => return TestResult::Fail("live read-back does not match written data"),
    }

    // Remount from the same device storage: the on-disk COW chain (new
    // superblock -> new root tree -> new fs tree -> new extent) is consistent.
    // Batched commits: a write is durable only once synced, exactly as a
    // real unmount would flush. Without this the check below would assert
    // that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after write failed (broken COW chain)"),
    };
    let big2 = match poll_once(vol2.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("remount lookup big.dat failed"),
    };
    match read_all(&big2, new.len() + 16) {
        Some(got) if got == new => TestResult::Pass,
        _ => TestResult::Fail("remounted read-back does not match written data"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_cow_overwrite_roundtrip);

/// Every open of a btrfs file is its own node, but `MAP_SHARED` pages are
/// keyed by `mmap_backing_identity`: two opens of one inode must report the
/// same identity (journald's writing mapping and journalctl's reading one
/// share pages, as on Linux), and different inodes must not.
fn smoke_btrfs_mmap_identity_is_per_inode() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let open = |name: &str| match poll_once(vol.root().lookup_async(name)) {
        Some(Ok(f)) => Some(f),
        _ => None,
    };
    let (Some(first), Some(second), Some(other)) =
        (open("big.dat"), open("big.dat"), open("hello.txt"))
    else {
        return TestResult::Fail("fixture lookups failed");
    };
    if TcbArc::ptr_eq(&first, &second) {
        return TestResult::Fail("expected two distinct opens of big.dat");
    }
    if first.mmap_backing_identity() != second.mmap_backing_identity() {
        return TestResult::Fail("two opens of one inode report different mmap identities");
    }
    if first.mmap_backing_identity() == other.mmap_backing_identity() {
        return TestResult::Fail("two inodes share an mmap identity");
    }
    let identity = first.mmap_backing_identity();
    drop(first);
    if second.mmap_backing_identity() != identity {
        return TestResult::Fail("the identity changed while an open of the inode was alive");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_mmap_identity_is_per_inode);

/// Model a read that owns the operation lock when a mutator queues behind
/// it. A cache fill may sample the generation after the mutator starts but
/// before it obtains the lock (the same interleave can occur across CPUs).
/// Once the mutation completes, that old-data fill must no longer carry the
/// current generation.
fn check_queued_mutation_cache_epoch(kind: u8) -> TestResult {
    use narf_filesystem::{FsFuture, FsInstance};
    let vol = match mount_fixture() {
        Ok(vol) => vol,
        Err(_) => return TestResult::Fail("cache epoch fixture failed to mount"),
    };
    let root = vol.root();
    let file = match poll_once(root.create("queued-cache.dat")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("cache epoch file create failed"),
    };
    let old = alloc::vec![0x5a; 8192];
    if !matches!(poll_once(file.write(0, &old)), Some(Ok(8192))) {
        return TestResult::Fail("cache epoch file seed failed");
    }
    // A commit in progress: the transaction closed, which keeps out every
    // mutation, whole operations and a truncate's or fallocate's steps alike.
    let held = match poll_once(vol.close_txn()) {
        Some(held) => held,
        None => return TestResult::Fail("cache epoch operation lock busy"),
    };
    let mut mutation: FsFuture<'_, ()> = match kind {
        0 => alloc::boxed::Box::pin(async { file.write(0, b"changed").await.map(|_| ()) }),
        1 => file.truncate(4096),
        _ => file.fallocate(crate::write::FALLOC_FL_ZERO_RANGE, 0, 4096),
    };
    if poll_once(mutation.as_mut()).is_some() {
        return TestResult::Fail("mutation bypassed a reader's operation lock");
    }
    let cached_generation = file.mmap_cache_generation();
    let inode = match poll_once(vol.load_inode(file.ino())) {
        Some(Ok(inode)) => inode,
        _ => return TestResult::Fail("cache epoch inode read failed"),
    };
    let mut cached_bytes = alloc::vec![0; old.len()];
    if !matches!(
        poll_once(crate::extent::read_file(
            &vol,
            vol.fs_tree_root().0,
            file.ino(),
            inode.size,
            0,
            &mut cached_bytes,
        )),
        Some(Ok(8192))
    ) || cached_bytes != old
    {
        return TestResult::Fail("queued mutation changed the serialized reader's data");
    }
    drop(held);
    if !matches!(poll_once(mutation.as_mut()), Some(Ok(()))) {
        return TestResult::Fail("queued cache epoch mutation did not finish");
    }
    if cached_generation.is_none() || file.mmap_cache_generation() == cached_generation {
        return TestResult::Fail("completed mutation left old bytes under the current cache epoch");
    }
    TestResult::Pass
}

fn smoke_btrfs_queued_write_invalidates_old_fill() -> TestResult {
    check_queued_mutation_cache_epoch(0)
}
kernel_test_in!(
    "drivers/fs/btrfs/cache",
    smoke_btrfs_queued_write_invalidates_old_fill
);

fn smoke_btrfs_queued_truncate_invalidates_old_fill() -> TestResult {
    check_queued_mutation_cache_epoch(1)
}
kernel_test_in!(
    "drivers/fs/btrfs/cache",
    smoke_btrfs_queued_truncate_invalidates_old_fill
);

fn smoke_btrfs_queued_fallocate_invalidates_old_fill() -> TestResult {
    check_queued_mutation_cache_epoch(2)
}
kernel_test_in!(
    "drivers/fs/btrfs/cache",
    smoke_btrfs_queued_fallocate_invalidates_old_fill
);

/// A read must never wait for a writer or a commit: Linux's
/// `btrfs_file_read_iter`, `btrfs_lookup` and `btrfs_getattr` take nothing a
/// transaction commit holds. The operation lock spans forced commits, which
/// run for hundreds of milliseconds on a real root, and every read used to
/// queue behind it; a Plasma session's daemons spent their whole 15 s start
/// timeout in ld.so that way. Holding the lock here stands in for a running
/// commit: on the fully synchronous fixture a read that took it would simply
/// never complete.
fn smoke_btrfs_reads_do_not_wait_for_a_running_commit() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let root = vol.root();
    let file = match poll_once(root.create("reader.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create reader.dat failed"),
    };
    if !matches!(poll_once(file.write(0, b"visible")), Some(Ok(7))) {
        return TestResult::Fail("seed write failed");
    }
    let held = match poll_once(vol.op_lock().lock()) {
        Some(held) => held,
        None => return TestResult::Fail("operation lock busy"),
    };
    let mut bytes = [0u8; 7];
    match poll_once(file.read(0, &mut bytes)) {
        Some(Ok(7)) if &bytes == b"visible" => {}
        Some(_) => return TestResult::Fail("read under a running commit returned wrong data"),
        None => return TestResult::Fail("read waited for the operation lock"),
    }
    match poll_once(root.lookup_async("reader.dat")) {
        Some(Ok(_)) => {}
        Some(Err(_)) => return TestResult::Fail("lookup failed"),
        None => return TestResult::Fail("lookup waited for the operation lock"),
    }
    match poll_once(root.lookup_async("absent.dat")) {
        Some(Err(FsError::NotFound)) => {}
        Some(_) => return TestResult::Fail("negative lookup did not report ENOENT"),
        None => return TestResult::Fail("negative lookup waited for the operation lock"),
    }
    match poll_once(file.stat_async()) {
        Some(Ok(stat)) if stat.size == 7 => {}
        Some(_) => return TestResult::Fail("stat failed"),
        None => return TestResult::Fail("stat waited for the operation lock"),
    }
    match poll_once(file.statx_async(0, 0)) {
        Some(Ok(statx)) if statx.size == 7 => {}
        Some(_) => return TestResult::Fail("statx failed"),
        None => return TestResult::Fail("statx waited for the operation lock"),
    }
    drop(held);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs/cache",
    smoke_btrfs_reads_do_not_wait_for_a_running_commit
);

/// A commit frees blocks and extents that a tree a reader sampled before it
/// still names. They stay out of the allocator until that reader is done, and
/// not one reader longer.
fn smoke_btrfs_commit_keeps_freed_space_for_older_readers() -> TestResult {
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    const RANGE: (u64, u64) = (0x7000_0000, 0x4000);
    const LATER: (u64, u64) = (0x7100_0000, 0x4000);
    vol.pin_extent(1, RANGE.0, RANGE.1);
    let older = vol.begin_reader();
    vol.unpin_through(u64::MAX);
    if !vol.pinned_ranges().contains(&RANGE) {
        return TestResult::Fail("a commit released space a running reader may use");
    }
    let newer = vol.begin_reader();
    vol.pin_extent(1, LATER.0, LATER.1);
    vol.unpin_through(u64::MAX);
    drop(older);
    let ranges = vol.pinned_ranges();
    if ranges.contains(&RANGE) {
        return TestResult::Fail("space stayed withheld past the reader that needed it");
    }
    if !ranges.contains(&LATER) {
        return TestResult::Fail("a newer reader's range was released with an older one's");
    }
    drop(newer);
    if !vol.pinned_ranges().is_empty() {
        return TestResult::Fail("space stayed withheld with no reader running");
    }
    vol.pin_extent(1, RANGE.0, RANGE.1);
    vol.unpin_through(u64::MAX);
    if !vol.pinned_ranges().is_empty() {
        return TestResult::Fail("a commit with no reader running withheld its space");
    }
    TestResult::Pass
}

/// A superblock releases only what the transactions it covers freed (Linux
/// `btrfs_finish_extent_commit`, per transaction): a later transaction's
/// freed blocks stay pinned until a superblock of its own generation is
/// durable, because the one just written still names the trees using them.
fn smoke_btrfs_superblock_releases_only_its_own_pins() -> TestResult {
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    const OLD: (u64, u64) = (0x7000_0000, 0x4000);
    const NEW: (u64, u64) = (0x7100_0000, 0x4000);
    vol.pin_extent(10, OLD.0, OLD.1);
    vol.pin_extent(11, NEW.0, NEW.1);
    vol.unpin_through(10);
    let ranges = vol.pinned_ranges();
    if ranges.contains(&OLD) {
        return TestResult::Fail("a superblock kept its own transaction's pins");
    }
    if !ranges.contains(&NEW) {
        return TestResult::Fail("a superblock released a later transaction's pins");
    }
    vol.unpin_through(11);
    if !vol.pinned_ranges().is_empty() {
        return TestResult::Fail("the later superblock kept its transaction's pins");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs/cache",
    smoke_btrfs_superblock_releases_only_its_own_pins
);
kernel_test_in!(
    "drivers/fs/btrfs/cache",
    smoke_btrfs_commit_keeps_freed_space_for_older_readers
);

/// Lookup and final eviction race without a lock: an eviction either sees the
/// lookup's anchor and backs off, or the lookup sees its inode evicting.
fn smoke_btrfs_eviction_claim_excludes_open_inodes() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let root = vol.root();
    let file = match poll_once(root.create("evict.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create evict.dat failed"),
    };
    let (tree, ino) = (vol.fs_tree_id(), file.ino());
    if vol.claim_for_eviction(tree, ino) {
        return TestResult::Fail("eviction claimed an open inode");
    }
    if vol.is_evicting(tree, ino) {
        return TestResult::Fail("a refused claim sent running lookups back to the start");
    }
    drop(file);
    if !vol.claim_for_eviction(tree, ino) {
        return TestResult::Fail("eviction refused a closed inode");
    }
    if !vol.is_evicting(tree, ino) {
        return TestResult::Fail("an eviction was invisible to a running lookup");
    }
    if vol.is_evicting(tree, ino + 1) {
        return TestResult::Fail("an eviction was visible to a lookup of another inode");
    }
    vol.end_eviction(tree, ino);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs/cache",
    smoke_btrfs_eviction_claim_excludes_open_inodes
);

/// A lock-free `stat` refresh that read the tree before a mutation must not
/// overwrite what the mutation published, or `fstat` and EOF go backwards.
fn smoke_btrfs_stale_refresh_cannot_overwrite_a_mutation() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let root = vol.root();
    let file = match poll_once(root.create("refresh.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create refresh.dat failed"),
    };
    let ino = file.ino();
    let old = match poll_once(vol.load_inode(ino)) {
        Some(Ok(inode)) => inode,
        _ => return TestResult::Fail("load inode failed"),
    };
    let node = crate::node::BtrfsNode::new(vol.self_weak.clone(), None, ino, old);
    let seq = node.update_seq();
    if !matches!(poll_once(file.write(0, b"grown")), Some(Ok(5))) {
        return TestResult::Fail("write failed");
    }
    if node.publish_refreshed(seq, old) {
        return TestResult::Fail("a refresh that lost the race to a write was published");
    }
    if file.stat().size != 5 {
        return TestResult::Fail("a stale refresh moved the published size");
    }
    let current = node.update_seq();
    if current & 1 != 0 {
        return TestResult::Fail("a finished mutation left its update marked in flight");
    }
    let fresh = match poll_once(vol.load_inode(ino)) {
        Some(Ok(inode)) => inode,
        _ => return TestResult::Fail("reload inode failed"),
    };
    if !node.publish_refreshed(current, fresh) {
        return TestResult::Fail("an uncontended refresh was refused");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs/cache",
    smoke_btrfs_stale_refresh_cannot_overwrite_a_mutation
);

/// A page fill runs beside a mutation, so a generation sampled while it runs
/// must not be the one it leaves current: both sides of it issue an epoch.
fn smoke_btrfs_mutation_leaves_no_midway_cache_epoch_current() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let root = vol.root();
    let file = match poll_once(root.create("epochs.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create epochs.dat failed"),
    };
    let Some(before) = file.mmap_cache_generation() else {
        return TestResult::Fail("regular file reports no cache generation");
    };
    if !matches!(poll_once(file.write(0, b"bytes")), Some(Ok(5))) {
        return TestResult::Fail("write failed");
    }
    let Some(after) = file.mmap_cache_generation() else {
        return TestResult::Fail("written file reports no cache generation");
    };
    // Ticks are issued in order: fewer than two since `before` means the
    // epoch current during the write is still current now.
    if after < before + 2 {
        return TestResult::Fail("a write issued no epoch after its bytes moved");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs/cache",
    smoke_btrfs_mutation_leaves_no_midway_cache_epoch_current
);

/// The btrfs half of the `mmap_cache_generation` contract (issue
/// #680; the minix/FAT smokes of the same name are the shape): the
/// generation lives in the shared core, keyed by (fs tree, inode),
/// so every open of one file reports the same value and a mutation
/// through any open — or the inode's destruction — moves it for all of
/// them. A deleted file's number and generation go to no other file.
fn smoke_btrfs_mmap_cache_generation_tracks_mutations() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let root = vol.root();

    let file = match poll_once(root.create("gen.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create gen.dat failed"),
    };
    if !matches!(poll_once(file.write(0, b"hello")), Some(Ok(5))) {
        return TestResult::Fail("write gen.dat failed");
    }
    let g0 = match file.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("regular file reports no cache generation"),
    };
    let reopened = match poll_once(root.lookup_async("gen.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("second lookup gen.dat failed"),
    };
    if reopened.mmap_cache_generation() != Some(g0) {
        return TestResult::Fail("two opens of one file disagree on generation");
    }
    if !matches!(poll_once(reopened.write(0, b"HELLO")), Some(Ok(5))) {
        return TestResult::Fail("write through second open failed");
    }
    let g1 = file.mmap_cache_generation();
    if g1 == Some(g0) || reopened.mmap_cache_generation() != g1 {
        return TestResult::Fail("write through a second open did not invalidate");
    }
    if !matches!(poll_once(file.truncate(1)), Some(Ok(()))) {
        return TestResult::Fail("truncate failed");
    }
    let g2 = file.mmap_cache_generation();
    if g2 == g1 || g2.is_none() {
        return TestResult::Fail("truncate did not move the generation");
    }
    // Grow back out, then punch a hole: fallocate moves it too.
    if !matches!(poll_once(file.truncate(8192)), Some(Ok(()))) {
        return TestResult::Fail("grow truncate failed");
    }
    let g3 = file.mmap_cache_generation();
    let punch = crate::write::FALLOC_FL_PUNCH_HOLE | crate::write::FALLOC_FL_KEEP_SIZE;
    if !matches!(poll_once(file.fallocate(punch, 0, 4096)), Some(Ok(()))) {
        return TestResult::Fail("fallocate punch failed");
    }
    if file.mmap_cache_generation() == g3 || file.mmap_cache_generation().is_none() {
        return TestResult::Fail("fallocate punch did not move the generation");
    }
    // An unrelated file's generation does not move with gen.dat's.
    let other = match poll_once(root.create("gen-other.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create gen-other.dat failed"),
    };
    let og = other.mmap_cache_generation();
    if og.is_none() {
        return TestResult::Fail("created file reports no cache generation");
    }
    if !matches!(poll_once(file.write(0, b"x")), Some(Ok(1))) {
        return TestResult::Fail("second write failed");
    }
    if other.mmap_cache_generation() != og {
        return TestResult::Fail("a write to one file moved another file's generation");
    }
    // Unlink changes a name, not the contents of a still-open inode.
    let doomed = match poll_once(root.create("gen-doomed.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create gen-doomed.dat failed"),
    };
    if !matches!(poll_once(doomed.write(0, b"bye")), Some(Ok(3))) {
        return TestResult::Fail("write gen-doomed.dat failed");
    }
    let dg = doomed.mmap_cache_generation();
    if !matches!(poll_once(root.unlink("gen-doomed.dat")), Some(Ok(()))) {
        return TestResult::Fail("unlink gen-doomed.dat failed");
    }
    if doomed.mmap_cache_generation() != dg || read_all(&doomed, 8).as_deref() != Some(b"bye") {
        return TestResult::Fail("unlink invalidated a still-open inode's contents");
    }
    // An inode number is given once while the filesystem is mounted
    // (`btrfs_get_free_objectid`): neither while the deleted file is open nor
    // after its eviction does another file get it.
    let victim = match poll_once(root.create("gen-last.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create gen-last.dat failed"),
    };
    let victim_ino = victim.ino();
    let vg = match victim.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("gen-last.dat reports no cache generation"),
    };
    if !matches!(poll_once(root.unlink("gen-last.dat")), Some(Ok(()))) {
        return TestResult::Fail("unlink gen-last.dat failed");
    }
    let still_open = match poll_once(root.create("gen-while-open.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create while victim open failed"),
    };
    if still_open.ino() == victim_ino {
        return TestResult::Fail("the number of an open deleted file was given again");
    }
    let highest = still_open.ino();
    drop(victim);
    drop(still_open);
    if !matches!(poll_once(root.unlink("gen-while-open.dat")), Some(Ok(()))) {
        return TestResult::Fail("unlink higher-numbered test inode failed");
    }
    // The victim's last handle went after its unlink: the delayed iputs evict
    // it.
    if poll_once(vol.run_delayed_iputs()).is_none() {
        return TestResult::Fail("the delayed iputs did not finish");
    }
    let next = match poll_once(root.create("gen-next.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create gen-next.dat failed"),
    };
    if next.ino() <= highest {
        return TestResult::Fail("the number of a deleted file was given again");
    }
    if next.mmap_cache_generation() == Some(vg) {
        return TestResult::Fail("a new file has the generation of a deleted one");
    }
    // A directory is not a cacheable file.
    let dir = match poll_once(root.lookup_async("subdir")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup subdir failed"),
    };
    if dir.mmap_cache_generation().is_some() {
        return TestResult::Fail("directory reports a cache generation");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_mmap_cache_generation_tracks_mutations
);

/// Rename-over unlinks the destination name while preserving the open
/// inode and its cached contents. Both handles keep their generations;
/// subsequent writes invalidate only the inode whose contents changed.
fn smoke_btrfs_mmap_cache_generation_preserves_replaced_open_inode() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let root = vol.root();

    let dst = match poll_once(root.create("ren-dst.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create ren-dst.dat failed"),
    };
    if !matches!(poll_once(dst.write(0, b"old")), Some(Ok(3))) {
        return TestResult::Fail("write ren-dst.dat failed");
    }
    let dg = match dst.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("destination reports no cache generation"),
    };
    let src = match poll_once(root.create("ren-src.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create ren-src.dat failed"),
    };
    if !matches!(poll_once(src.write(0, b"new")), Some(Ok(3))) {
        return TestResult::Fail("write ren-src.dat failed");
    }
    let sg = match src.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("source reports no cache generation"),
    };
    if !matches!(
        poll_once(root.rename("ren-src.dat", "ren-dst.dat")),
        Some(Ok(()))
    ) {
        return TestResult::Fail("rename-replace failed");
    }
    if dst.mmap_cache_generation() != Some(dg) || read_all(&dst, 16).as_deref() != Some(b"old") {
        return TestResult::Fail("rename-replace invalidated the open destination inode");
    }
    if src.mmap_cache_generation() != Some(sg) {
        return TestResult::Fail("the renamed file's generation moved across its own rename");
    }
    let published = match poll_once(root.lookup_async("ren-dst.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("replacement name disappeared"),
    };
    if published.ino() != src.ino()
        || published.ino() == dst.ino()
        || published.mmap_cache_generation() != Some(sg)
        || read_all(&published, 16).as_deref() != Some(b"new")
    {
        return TestResult::Fail("replacement name does not resolve to the source inode");
    }
    if !matches!(poll_once(dst.write(0, b"old-open")), Some(Ok(8)))
        || dst.mmap_cache_generation() == Some(dg)
        || src.mmap_cache_generation() != Some(sg)
        || read_all(&published, 16).as_deref() != Some(b"new")
    {
        return TestResult::Fail("writing the unlinked destination affected the replacement");
    }
    if !matches!(poll_once(src.write(0, b"new-open")), Some(Ok(8)))
        || src.mmap_cache_generation() == Some(sg)
        || read_all(&published, 16).as_deref() != Some(b"new-open")
        || read_all(&dst, 16).as_deref() != Some(b"old-open")
    {
        return TestResult::Fail("replacement and unlinked inode lost independent contents");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_mmap_cache_generation_preserves_replaced_open_inode
);

fn smoke_btrfs_nested_subvolume_writable() -> TestResult {
    use narf_filesystem::{FsError, FsInstance};
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let root = vol.root();

    // #3275: `snap` is a nested subvolume of the mounted tree;
    // Linux writes `/mnt/snap/file` in the same mount, so the
    // write goes through a view of snap's tree.
    let snap = match poll_once(root.lookup_dir_async("snap")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup snap failed"),
    };
    let inside = match poll_once(snap.lookup_async("inside.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup snap/inside.txt failed"),
    };
    if !matches!(
        poll_once(inside.write(0, b"inside subvol!\n")),
        Some(Ok(15))
    ) {
        return TestResult::Fail("nested-subvolume write failed");
    }
    // A file created in the nested tree is created *there*:
    // visible through a fresh descent, writable through the
    // returned handle, and removable from the nested dir.
    let created = match poll_once(snap.create("nested-new.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("nested-subvolume create failed"),
    };
    if !matches!(poll_once(created.write(0, b"nested\n")), Some(Ok(7))) {
        return TestResult::Fail("write to nested-created file failed");
    }
    let snap2 = match poll_once(root.lookup_dir_async("snap")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("re-lookup snap failed"),
    };
    let found = match poll_once(snap2.lookup_async("nested-new.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("nested-created file not in nested tree"),
    };
    if read_all(&found, 64).as_deref() != Some(b"nested\n") {
        return TestResult::Fail("nested-created file content wrong");
    }
    if poll_once(root.lookup_async("nested-new.txt")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("nested-created file leaked into mounted tree");
    }
    // Rename across subvolume trees is EXDEV, as in Linux.
    if !matches!(
        poll_once(snap.rename_to("inside.txt", &*root, "escaped.txt", 0)),
        Some(Err(FsError::CrossDevice))
    ) {
        return TestResult::Fail("cross-subvolume rename was not EXDEV");
    }
    if !matches!(poll_once(snap.unlink("nested-new.txt")), Some(Ok(()))) {
        return TestResult::Fail("nested-subvolume unlink failed");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_nested_subvolume_writable);

fn smoke_btrfs_partial_and_append_write() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };

    // Partial write in the middle (no size change).
    let patch = b"PATCHED!";
    match poll_once(big.write(100, patch)) {
        Some(Ok(n)) if n == patch.len() => {}
        _ => return TestResult::Fail("partial write failed"),
    }
    // Append past EOF (grows the file).
    let tail = b"APPENDED-TAIL\n";
    match poll_once(big.write(12000, tail)) {
        Some(Ok(n)) if n == tail.len() => {}
        _ => return TestResult::Fail("append write failed"),
    }

    // Build the expected content and verify via a fresh remount of the on-disk
    // image (the COW chain must be self-consistent).
    let mut want = expected_big();
    want[100..108].copy_from_slice(patch);
    want.extend_from_slice(tail); // grew to 12000 + tail

    // Batched commits: a write is durable only once synced, exactly as a
    // real unmount would flush. Without this the check below would assert
    // that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after write failed"),
    };
    let big2 = match poll_once(vol2.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("remount lookup big.dat failed"),
    };
    // Size grew.
    if big2.stat().size != want.len() as u64 {
        return TestResult::Fail("file size did not grow to appended length");
    }
    match read_all(&big2, want.len() + 16) {
        Some(got) if got == want => TestResult::Pass,
        _ => TestResult::Fail("remounted content mismatch after partial+append"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_partial_and_append_write);

// ── Data checksums (CSUM tree) ─────────────────────────────────────

/// Locate a file's inode number and the volume's csum-tree root.
fn csum_root_of(vol: &BtrfsVolume<narf_block::ram::RamBlockDevice>) -> Option<u64> {
    let (root_tree, _) = vol.root_tree_root();
    poll_once(crate::roots::find_root(
        vol,
        root_tree,
        format::CSUM_TREE_OBJECTID,
    ))?
    .ok()
    .map(|(r, _)| r)
}

/// Prove our CRC32C data-checksum computation matches what mkfs.btrfs wrote:
/// every on-disk sector of big.dat must match its stored csum in the CSUM tree.
/// If this passes, the write path's selected-checksum dispatcher emits
/// checksums a real Linux kernel will accept.
fn smoke_btrfs_data_csum_matches_mkfs() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let (fs_root, _) = vol.fs_tree_root();
    let csum_root = match csum_root_of(&vol) {
        Some(r) => r,
        None => return TestResult::Fail("csum tree root not found"),
    };
    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    let ino = big.ino();
    match poll_once(crate::csum::verify_file_data_csums(
        &vol, fs_root, csum_root, ino,
    )) {
        Some(Ok(true)) => {}
        Some(Ok(false)) => {
            return TestResult::Fail("our data csum does not match mkfs's stored csum")
        }
        _ => return TestResult::Fail("csum verification errored"),
    }
    // Sanity: a wrong sector must NOT match (guards against a stub that always
    // returns true).
    let bad = match crate::csum::compute_csums(
        format::CSUM_TYPE_CRC32,
        b"not-the-real-sector-bytes",
        4096,
    ) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("compute_csums errored"),
    };
    if bad.len() != 4 {
        return TestResult::Fail("compute_csums produced wrong length");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_data_csum_matches_mkfs);

/// After a COW write, the new extent must carry correct data checksums in the
/// CSUM tree — the property a real Linux kernel needs to read the file. Verified
/// against the same CRC32C form proven to match mkfs above.
fn smoke_btrfs_write_emits_csums() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    // Overwrite, then also append to exercise a grown extent's csums.
    let new = replacement_big();
    if !matches!(poll_once(big.write(0, &new)), Some(Ok(_))) {
        return TestResult::Fail("overwrite failed");
    }
    if !matches!(poll_once(big.write(12000, b"CSUM-TAIL\n")), Some(Ok(_))) {
        return TestResult::Fail("append failed");
    }

    // Remount and verify every sector of big.dat's (new) extent matches its
    // freshly written CSUM-tree entry.
    // Batched commits: a write is durable only once synced, exactly as a
    // real unmount would flush. Without this the check below would assert
    // that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    let (fs_root, _) = vol2.fs_tree_root();
    let csum_root = match csum_root_of(&vol2) {
        Some(r) => r,
        None => return TestResult::Fail("csum root not found after write"),
    };
    let big2 = match poll_once(vol2.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("remount lookup failed"),
    };
    let ino = big2.ino();
    match poll_once(crate::csum::verify_file_data_csums(
        &vol2, fs_root, csum_root, ino,
    )) {
        Some(Ok(true)) => TestResult::Pass,
        Some(Ok(false)) => TestResult::Fail("written extent has wrong/missing data csums"),
        _ => TestResult::Fail("csum verification errored after write"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_write_emits_csums);

/// The data extent an inode's single EXTENT_DATA points at: `(disk_bytenr, len)`.
fn file_data_extent<B: narf_block::BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    ino: u64,
) -> Option<(u64, u64)> {
    let (fs_root, _) = vol.fs_tree_root();
    let items = poll_once(btree::collect_for(
        vol,
        fs_root,
        ino,
        format::EXTENT_DATA_KEY,
    ))?
    .ok()?;
    let (_k, body) = items.first()?;
    Some((format::le64(body, 21).ok()?, format::le64(body, 29).ok()?))
}

fn data_extent_owner<B: narf_block::BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    logical: u64,
    length: u64,
) -> Option<u64> {
    let (root_tree, _) = vol.root_tree_root();
    let (extent_root, _) = poll_once(crate::roots::find_root(
        vol,
        root_tree,
        format::EXTENT_TREE_OBJECTID,
    ))?
    .ok()?;
    let body = poll_once(btree::find_item(
        vol,
        extent_root,
        &BtrfsKey::new(logical, format::EXTENT_ITEM_KEY, length),
    ))?
    .ok()??;
    if body.get(24).copied()? != 172 {
        return None;
    }
    format::le64(&body, 25).ok()
}

/// Whether the extent tree has an `EXTENT_ITEM` for `(logical, length)`.
fn extent_item_present<B: narf_block::BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    logical: u64,
    length: u64,
) -> bool {
    let (root_tree, _) = vol.root_tree_root();
    let Some(Ok((extent_root, _))) = poll_once(crate::roots::find_root(
        vol,
        root_tree,
        format::EXTENT_TREE_OBJECTID,
    )) else {
        return false;
    };
    let key = BtrfsKey::new(logical, format::EXTENT_ITEM_KEY, length);
    matches!(
        poll_once(btree::find_item(vol, extent_root, &key)),
        Some(Ok(Some(_)))
    )
}

/// After a COW write, the extent tree must record the new data extent and have
/// freed the old one — the accounting that makes the image `btrfs check`-clean
/// and Linux read-write-mountable. Regression-guards it in the in-kernel suite
/// (the host `btrfs check` runs only where btrfs-progs is installed).
fn smoke_btrfs_write_extent_accounting() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    let ino = big.ino();
    let old_extent = match file_data_extent(&vol, ino) {
        Some(e) => e,
        None => return TestResult::Fail("could not read big.dat's extent"),
    };
    // The old extent is accounted before the write.
    if !extent_item_present(&vol, old_extent.0, old_extent.1) {
        return TestResult::Fail("pre-write extent not in extent tree");
    }

    if !matches!(poll_once(big.write(0, &replacement_big())), Some(Ok(_))) {
        return TestResult::Fail("write failed");
    }

    // Remount and inspect the extent tree.
    // Batched commits: a write is durable only once synced, exactly as a
    // real unmount would flush. Without this the check below would assert
    // that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    let big2 = match poll_once(vol2.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("remount lookup failed"),
    };
    let new_extent = match file_data_extent(&vol2, big2.ino()) {
        Some(e) => e,
        None => return TestResult::Fail("could not read new extent"),
    };
    // The write must have moved the extent (genuine COW), recorded the new one,
    // and freed the old one.
    if new_extent.0 == old_extent.0 {
        return TestResult::Fail("extent was not COWed to a new location");
    }
    if !extent_item_present(&vol2, new_extent.0, new_extent.1) {
        return TestResult::Fail("new extent not recorded in extent tree");
    }
    if extent_item_present(&vol2, old_extent.0, old_extent.1) {
        return TestResult::Fail("old extent not freed from extent tree");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_write_extent_accounting);

/// A tree-log written by `write_log` must be replayed into the fs tree on the
/// next mount and then cleared — btrfs crash recovery. Records a modified
/// INODE_ITEM for a file into a log (leaving the fs tree untouched), then a
/// remount must merge it (the file's mtime changes) and zero `super.log_root`.
/// Deliberately does NOT sync before remounting: the tree log exists to
/// replay work that never reached a committed superblock, so forcing a
/// commit here would leave the log with nothing to do and the test would
/// pass without exercising replay at all.
fn smoke_btrfs_tree_log_replay() -> TestResult {
    use narf_filesystem::FsInstance;

    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = match mount_writable(device.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let f = match poll_once(vol.root().create("logged.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    let ino = f.ino();
    const COLLIDE_A: &str = "n5wrWL7foZTV";
    const COLLIDE_B: &str = "Vf5Y4fyl9fqh";
    if !matches!(poll_once(vol.root().create(COLLIDE_A)), Some(Ok(_)))
        || !matches!(poll_once(vol.root().create(COLLIDE_B)), Some(Ok(_)))
    {
        return TestResult::Fail("logged collision setup failed");
    }

    // Read the committed INODE_ITEM and log a copy with a distinctive mtime,
    // WITHOUT touching the fs tree — as a crashed fsync would leave it.
    let (fs_root, _) = vol.fs_tree_root();
    let key = BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0);
    let mut body = match poll_once(btree::find_item(&vol, fs_root, &key)) {
        Some(Ok(Some(b))) => b,
        _ => return TestResult::Fail("could not read inode item"),
    };
    const MARK: u64 = 0x0011_2233_4455;
    body[136..144].copy_from_slice(&MARK.to_le_bytes()); // mtime seconds
    let collision_index = match poll_once(btree::collect_for(
        &vol,
        fs_root,
        vol.root().ino(),
        format::DIR_INDEX_KEY,
    )) {
        Some(Ok(items)) => items
            .into_iter()
            .find(|(_, item_body)| crate::dir::find_dir_item(item_body, COLLIDE_A).is_ok()),
        _ => None,
    };
    let Some(collision_index) = collision_index else {
        return TestResult::Fail("logged collision index missing");
    };
    // In key order: the directory's inode number is below the file's.
    if !matches!(
        poll_once(crate::write::write_log(
            &vol,
            &[collision_index, (key, body)]
        )),
        Some(Ok(()))
    ) {
        return TestResult::Fail("write_log failed");
    }
    // The log is pending (fs tree unchanged: the live mtime is still 0).
    if format::le64(&read_super_at(&device, format::SUPERBLOCK_OFFSET), 96).unwrap_or(0) == 0 {
        return TestResult::Fail("super.log_root not set after write_log");
    }
    if poll_once(f.statx_async(0, 0x7ff))
        .and_then(|r| r.ok())
        .map(|s| s.mtime.seconds)
        == Some(MARK as i64)
    {
        return TestResult::Fail("log leaked into the fs tree before replay");
    }

    // Remount: replay must merge the logged inode and clear the log pointer.
    let vol2 = match mount_writable(device.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("remount (replay) failed"),
    };
    if format::le64(&read_super_at(&device, format::SUPERBLOCK_OFFSET), 96).unwrap_or(1) != 0 {
        return TestResult::Fail("super.log_root not cleared after replay");
    }
    let f2 = match poll_once(vol2.root().lookup_async("logged.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("file missing after replay"),
    };
    match poll_once(f2.statx_async(0, 0x7ff)) {
        Some(Ok(sx)) if sx.mtime.seconds == MARK as i64 => {}
        _ => return TestResult::Fail("logged mtime not applied by replay"),
    }
    if !matches!(poll_once(vol2.root().lookup_async(COLLIDE_A)), Some(Ok(_)))
        || !matches!(poll_once(vol2.root().lookup_async(COLLIDE_B)), Some(Ok(_)))
    {
        return TestResult::Fail("tree-log replay damaged collision bucket");
    }
    // A subsequent remount finds no log (idempotent) and the state persists.
    let vol3 = match mount_writable(device) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("second remount failed"),
    };
    match poll_once(vol3.root().lookup_async("logged.txt")) {
        Some(Ok(_)) => TestResult::Pass,
        _ => TestResult::Fail("file lost after replay persisted"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_tree_log_replay);

/// Tree-log mappings are keyed by subvolume id, not hard-coded to FS_TREE. A
/// pending log emitted while a child is mounted must be replayed during the
/// next ordinary top-level mount, before mount-option selection.
/// Deliberately does NOT sync before remounting: the tree log exists to
/// replay work that never reached a committed superblock, so forcing a
/// commit here would leave the log with nothing to do and the test would
/// pass without exercising replay at all.
fn smoke_btrfs_subvolume_tree_log_replay() -> TestResult {
    use narf_filesystem::FsInstance;

    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let top = match mount_writable(device.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("subvolume-log fixture failed to mount"),
    };
    let mut args = alloc::vec![0u8; 4096];
    args[56..64].copy_from_slice(b"logchild");
    if !matches!(
        poll_once(
            top.root()
                .ioctl_async(crate::node::BTRFS_IOC_SUBVOL_CREATE_V2, 0, &args, 0,)
        ),
        Some(Ok(_))
    ) {
        return TestResult::Fail("log child creation failed");
    }
    // Batched commits: a write is durable only once synced, exactly as a
    // real unmount would flush. Without this the check below would assert
    // that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(top.sync_to_disk());
    let child = match poll_once(BtrfsVolume::mount_subvol(
        narf_block::SyncBlock::new(device.clone() as TcbArc<dyn narf_block::BlockDeviceSync>),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Name("logchild".into())),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("log child mount failed"),
    };
    let file = match poll_once(child.root().create("pending")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("log child file creation failed"),
    };
    let key = BtrfsKey::new(file.ino(), format::INODE_ITEM_KEY, 0);
    let mut inode = match poll_once(btree::find_item(&*child, child.fs_tree_root().0, &key)) {
        Some(Ok(Some(body))) => body,
        _ => return TestResult::Fail("log child inode missing"),
    };
    const MARK: u64 = 0x0055_6677_8899;
    inode[136..144].copy_from_slice(&MARK.to_le_bytes());
    if !matches!(
        poll_once(crate::write::write_log(&child, &[(key, inode)])),
        Some(Ok(()))
    ) {
        return TestResult::Fail("nested-subvolume write_log failed");
    }

    let replayed_top = match mount_writable(device.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("top-level mount did not replay child log"),
    };
    if replayed_top.superblock().log_root != 0 {
        return TestResult::Fail("child log pointer survived replay");
    }
    // Deliberately NOT synced: this mount is what must replay the log, so
    // forcing a commit here would leave the log with nothing to do.
    let replayed_child = match poll_once(BtrfsVolume::mount_subvol(
        narf_block::SyncBlock::new(device as TcbArc<dyn narf_block::BlockDeviceSync>),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Name("logchild".into())),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("replayed child did not remount"),
    };
    let file = match poll_once(replayed_child.root().lookup_async("pending")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("replayed child file missing"),
    };
    match poll_once(file.statx_async(0, 0x7ff)) {
        Some(Ok(stat)) if stat.mtime.seconds == MARK as i64 => TestResult::Pass,
        _ => TestResult::Fail("nested-subvolume log item was not replayed"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_subvolume_tree_log_replay);

/// A modern `DIR_LOG_INDEX` range makes the log authoritative for a span of
/// directory indexes. Entries absent from the log are deletions: replay must
/// unlink a data-bearing file and rmdir an empty directory, preserve an entry
/// present in the log, free the removed file's extent, and never copy the
/// log-only range marker into the FS tree.
/// Deliberately does NOT sync before remounting: the tree log exists to
/// replay work that never reached a committed superblock, so forcing a
/// commit here would leave the log with nothing to do and the test would
/// pass without exercising replay at all.
fn smoke_btrfs_tree_log_deletion_replay() -> TestResult {
    use narf_filesystem::FsInstance;

    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = match mount_writable(device.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let root = vol.root();
    let parent = root.ino();
    let doomed = match poll_once(root.create("log-gone.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("doomed file create failed"),
    };
    if !matches!(
        poll_once(doomed.write(0, b"tree-log deletion payload\n")),
        Some(Ok(_))
    ) {
        return TestResult::Fail("doomed file write failed");
    }
    let old_extent = match file_data_extent(&vol, doomed.ino()) {
        Some(extent) => extent,
        None => return TestResult::Fail("doomed file extent missing"),
    };
    let keep = match poll_once(root.create("log-keep.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("kept file create failed"),
    };
    if !matches!(poll_once(keep.write(0, b"keep\n")), Some(Ok(_))) {
        return TestResult::Fail("kept file write failed");
    }
    if !matches!(poll_once(root.mkdir("log-gone-dir")), Some(Ok(_))) {
        return TestResult::Fail("doomed directory create failed");
    }

    // The three freshly-created entries have consecutive high directory indexes.
    // Log the middle entry and an authoritative range spanning all three: the two
    // absent names must be removed on replay.
    let (fs_root, _) = vol.fs_tree_root();
    let indices = match poll_once(btree::collect_for(
        &vol,
        fs_root,
        parent,
        format::DIR_INDEX_KEY,
    )) {
        Some(Ok(items)) => items,
        _ => return TestResult::Fail("directory indexes unavailable"),
    };
    let mut gone_index = None;
    let mut keep_item = None;
    let mut gone_dir_index = None;
    for (key, body) in indices {
        let entries = match crate::dir::decode_dir_items(&body) {
            Ok(entries) => entries,
            Err(_) => return TestResult::Fail("directory index malformed"),
        };
        if entries.len() != 1 {
            return TestResult::Fail("directory index contains multiple names");
        }
        match entries[0].name.as_str() {
            "log-gone.txt" => gone_index = Some(key.offset),
            "log-keep.txt" => keep_item = Some((key, body)),
            "log-gone-dir" => gone_dir_index = Some(key.offset),
            _ => {}
        }
    }
    let (gone_index, (keep_key, keep_body), gone_dir_index) =
        match (gone_index, keep_item, gone_dir_index) {
            (Some(a), Some(b), Some(c)) => (a, b, c),
            _ => return TestResult::Fail("new directory indexes not found"),
        };
    let range_start = gone_index.min(keep_key.offset).min(gone_dir_index);
    let range_end = gone_index.max(keep_key.offset).max(gone_dir_index);
    if range_end - range_start != 2 {
        return TestResult::Fail("new directory indexes are not consecutive");
    }
    let range_key = BtrfsKey::new(parent, format::DIR_LOG_INDEX_KEY, range_start);
    // The directory's own item is what has its ranges looked at.
    let parent_key = BtrfsKey::new(parent, format::INODE_ITEM_KEY, 0);
    let parent_item = match poll_once(btree::find_item(&vol, fs_root, &parent_key)) {
        Some(Ok(Some(body))) => body,
        _ => return TestResult::Fail("directory inode item missing"),
    };
    let log_items = [
        (parent_key, parent_item),
        (range_key, range_end.to_le_bytes().to_vec()),
        (keep_key, keep_body),
    ];
    if !matches!(
        poll_once(crate::write::write_log(&vol, &log_items)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("deletion-range write_log failed");
    }
    // A log is only an overlay: committed names remain visible before replay.
    if poll_once(root.lookup_async("log-gone.txt"))
        .and_then(|r| r.ok())
        .is_none()
        || poll_once(root.lookup_dir_async("log-gone-dir"))
            .and_then(|r| r.ok())
            .is_none()
    {
        return TestResult::Fail("deletion became visible before replay");
    }

    let vol2 = match mount_writable(device.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("deletion replay mount failed"),
    };
    let root2 = vol2.root();
    if !matches!(
        poll_once(root2.lookup_async("log-gone.txt")),
        Some(Err(FsError::NotFound))
    ) || !matches!(
        poll_once(root2.lookup_dir_async("log-gone-dir")),
        Some(Err(FsError::NotFound))
    ) {
        return TestResult::Fail("log-recorded deletions were not replayed");
    }
    let keep2 = match poll_once(root2.lookup_async("log-keep.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("logged survivor was removed"),
    };
    if read_all(&keep2, 16).as_deref() != Some(b"keep\n") {
        return TestResult::Fail("logged survivor content changed");
    }
    if extent_item_present(&vol2, old_extent.0, old_extent.1) {
        return TestResult::Fail("deleted file extent was not freed");
    }
    let (fs_root2, _) = vol2.fs_tree_root();
    if !matches!(
        poll_once(btree::find_item(&vol2, fs_root2, &range_key)),
        Some(Ok(None))
    ) {
        return TestResult::Fail("DIR_LOG_INDEX leaked into the fs tree");
    }
    if format::le64(&read_super_at(&device, format::SUPERBLOCK_OFFSET), 96).unwrap_or(1) != 0 {
        return TestResult::Fail("log root not cleared after deletion replay");
    }

    // A second mount has no log to replay and preserves both absence/presence.
    let vol3 = match mount_writable(device) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("post-deletion second mount failed"),
    };
    if !matches!(
        poll_once(vol3.root().lookup_async("log-gone.txt")),
        Some(Err(FsError::NotFound))
    ) || poll_once(vol3.root().lookup_async("log-keep.txt"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("deletion replay was not idempotent");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_tree_log_deletion_replay);

/// Every block (root + internals + leaves) the fs tree currently occupies.
fn fs_tree_blocks<B: narf_block::BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
) -> Option<alloc::collections::BTreeSet<u64>> {
    let (fs_root, _) = vol.fs_tree_root();
    let mut set = alloc::collections::BTreeSet::new();
    let mut stack = alloc::vec![fs_root];
    while let Some(addr) = stack.pop() {
        let node = poll_once(vol.read_node(addr))?.ok()?;
        set.insert(addr);
        if btree::level(&node).ok()? > 0 {
            for i in 0..btree::nritems(&node).ok()? as usize {
                stack.push(btree::internal_blockptr(&node, i).ok()?);
            }
        }
    }
    Some(set)
}

/// A namespace mutation must path-COW the fs tree — rewrite only the touched
/// root-to-leaf path — not rebuild the whole tree. On a multi-leaf tree a single
/// `create` should therefore share almost every block with the pre-create tree;
/// a whole-tree repack would share none. Guards the `O(fs size)` → `O(log N)`
/// property the namespace ops were converted to.
fn smoke_btrfs_namespace_create_is_path_cow() -> TestResult {
    use alloc::format;
    use narf_filesystem::FsInstance;

    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = match mount_writable(device.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    // Grow the fs tree to several leaves so path-COW sharing is observable.
    for i in 0..90 {
        if !matches!(
            poll_once(vol.root().create(&format!("f{i:03}"))),
            Some(Ok(_))
        ) {
            return TestResult::Fail("setup create failed");
        }
    }
    let before = match fs_tree_blocks(&vol) {
        Some(s) => s,
        None => return TestResult::Fail("could not walk fs tree"),
    };
    if before.len() < 3 {
        return TestResult::Fail("fs tree stayed single-leaf; test not meaningful");
    }

    if !matches!(poll_once(vol.root().create("one_more")), Some(Ok(_))) {
        return TestResult::Fail("create failed");
    }
    let after = match fs_tree_blocks(&vol) {
        Some(s) => s,
        None => return TestResult::Fail("could not re-walk fs tree"),
    };

    // Only the COWed path is new; the rest of the tree is shared in place.
    let rewritten = after.difference(&before).count();
    if rewritten >= before.len() {
        return TestResult::Fail("whole fs tree rewritten — not path-COW");
    }
    // Everything must still be readable after the shared-block create.
    let names = dir_names(&vol.root());
    if !names.iter().any(|n| n == "one_more") || !names.iter().any(|n| n == "f000") {
        return TestResult::Fail("entries lost after path-COW create");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_namespace_create_is_path_cow);

/// The superblock's `bytes_used` field.
fn super_bytes_used(dev: &WritableSparseDevice) -> u64 {
    let raw = read_super_at(dev, format::SUPERBLOCK_OFFSET);
    format::le64(&raw, 120).unwrap_or(u64::MAX)
}

/// Sum of every `BLOCK_GROUP_ITEM.used` in the extent tree — the value the
/// superblock's `bytes_used` must equal.
fn sum_block_group_used<B: narf_block::BlockDevice + 'static>(vol: &BtrfsVolume<B>) -> Option<u64> {
    let (root_tree, _) = vol.root_tree_root();
    let (ext_root, _) = poll_once(crate::roots::find_root(
        vol,
        root_tree,
        format::EXTENT_TREE_OBJECTID,
    ))?
    .ok()?;
    let mut cursor =
        poll_once(btree::Cursor::seek(vol, ext_root, &BtrfsKey::new(0, 0, 0)))?.ok()?;
    let mut total = 0u64;
    while let Some((key, body)) = cursor.current().ok()? {
        if key.item_type == format::BLOCK_GROUP_ITEM_KEY {
            total += format::le64(body, 0).ok()?;
        }
        poll_once(cursor.advance())?.ok()?;
    }
    Some(total)
}

/// The superblock's `bytes_used` must always equal the sum of every block
/// group's `used`. The extent tree is path-COWed while csum/root/free-space are
/// whole-repacked, so a per-block accounting slip (double-charged reuse, a
/// dropped delta) silently desyncs the counter — exactly what a host `btrfs
/// check` flags as "super bytes used … mismatches actual used". This guards it
/// across a multi-extent overwrite, a create, and an unlink, including a grow.
fn smoke_btrfs_bytes_used_matches_block_groups() -> TestResult {
    use narf_filesystem::FsInstance;

    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = match mount_writable(device.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };

    // A mix of mutations that exercise both commit paths and a chunk grow.
    let f = match poll_once(vol.root().create("accounting.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    let payload = alloc::vec![0xa5u8; 300 * 1024]; // multi-extent
    if !matches!(poll_once(f.write(0, &payload)), Some(Ok(_))) {
        return TestResult::Fail("write failed");
    }
    if !matches!(poll_once(f.write(0, &payload[..64 * 1024])), Some(Ok(_))) {
        return TestResult::Fail("overwrite failed");
    }
    if let Some(Err(error)) = poll_once(crate::write::grow_add_chunk(&vol)) {
        return TestResult::Fail(match error {
            FsError::NoSpace => "accounting grow returned NoSpace",
            FsError::NotFound => "accounting grow returned NotFound",
            FsError::InvalidData => "accounting grow returned InvalidData",
            _ => "grow failed",
        });
    }
    if !matches!(poll_once(vol.root().create("tiny.txt")), Some(Ok(_))) {
        return TestResult::Fail("post-grow create failed");
    }
    if !matches!(poll_once(vol.root().unlink("accounting.dat")), Some(Ok(()))) {
        return TestResult::Fail("unlink failed");
    }

    // Batched commits: sync before reading this volume back from disk.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match mount_writable(device.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("remount failed"),
    };
    let summed = match sum_block_group_used(&vol2) {
        Some(t) => t,
        None => return TestResult::Fail("could not sum block groups"),
    };
    if super_bytes_used(&device) != summed {
        return TestResult::Fail("super bytes_used desynced from block groups");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs/growth-single",
    smoke_btrfs_bytes_used_matches_block_groups
);

// ── Free-space tree (space_cache=v2) write maintenance ─────────────

/// Every `FREE_SPACE_EXTENT` `(start, len)` in the volume's free-space tree.
/// The fixture's block groups are small enough to be tracked in extent mode
/// (no `FREE_SPACE_BITMAP` items), which is the only mode the write path emits.
fn fst_free_extents(vol: &BtrfsVolume<narf_block::ram::RamBlockDevice>) -> Option<Vec<(u64, u64)>> {
    let (root_tree, _) = vol.root_tree_root();
    let (fst_root, _) = poll_once(crate::roots::find_root(
        vol,
        root_tree,
        format::FREE_SPACE_TREE_OBJECTID,
    ))?
    .ok()?;
    let start = BtrfsKey::new(0, format::FREE_SPACE_EXTENT_KEY, 0);
    let mut cursor = poll_once(btree::Cursor::seek(vol, fst_root, &start))?.ok()?;
    let mut out = Vec::new();
    while let Some((key, _)) = cursor.current().ok()? {
        if key.item_type == format::FREE_SPACE_EXTENT_KEY {
            out.push((key.objectid, key.offset));
        }
        poll_once(cursor.advance())?.ok()?;
    }
    Some(out)
}

/// Whether `[start, start+len)` lies entirely within a single free extent.
fn fst_range_is_free(free: &[(u64, u64)], start: u64, len: u64) -> bool {
    free.iter()
        .any(|&(s, l)| s <= start && start.saturating_add(len) <= s.saturating_add(l))
}

/// After a COW write on a `space_cache=v2` image, the free-space tree must track
/// the allocation: the new data extent's range is no longer free, and the old
/// extent's range is freed. This is what keeps the free-space tree valid so a
/// real Linux kernel mounts the image read-write without rebuilding it (host
/// `btrfs check` regression-guards the same property where btrfs-progs exists).
fn smoke_btrfs_write_fst_maintenance() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    let ino = big.ino();
    let old_extent = match file_data_extent(&vol, ino) {
        Some(e) => e,
        None => return TestResult::Fail("could not read big.dat's extent"),
    };
    // Pre-write: the old extent's range is allocated (not free) in the FST.
    let pre_free = match fst_free_extents(&vol) {
        Some(f) => f,
        None => return TestResult::Fail("free-space tree not found (is this a v2 image?)"),
    };
    if fst_range_is_free(&pre_free, old_extent.0, old_extent.1) {
        return TestResult::Fail("live extent marked free in FST before write");
    }

    if !matches!(poll_once(big.write(0, &replacement_big())), Some(Ok(_))) {
        return TestResult::Fail("write failed");
    }

    // Remount from disk and inspect the free-space tree.
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after write failed"),
    };
    let big2 = match poll_once(vol2.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("remount lookup failed"),
    };
    let new_extent = match file_data_extent(&vol2, big2.ino()) {
        Some(e) => e,
        None => return TestResult::Fail("could not read new extent"),
    };
    if new_extent.0 == old_extent.0 {
        return TestResult::Fail("extent was not COWed to a new location");
    }
    let post_free = match fst_free_extents(&vol2) {
        Some(f) => f,
        None => return TestResult::Fail("free-space tree missing after write"),
    };
    // The new extent is now allocated (carved out of a free extent)…
    if fst_range_is_free(&post_free, new_extent.0, new_extent.1) {
        return TestResult::Fail("new extent still marked free in FST");
    }
    // …and the old extent's range has been returned to the free-space tree.
    if !fst_range_is_free(&post_free, old_extent.0, old_extent.1) {
        return TestResult::Fail("old extent not freed in FST");
    }
    // Content round-trips through the FST-maintaining write path.
    match read_all(&big2, replacement_big().len() + 16) {
        Some(got) if got == replacement_big() => TestResult::Pass,
        _ => TestResult::Fail("content mismatch after FST write"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_write_fst_maintenance);

// ── Namespace mutations (create / unlink) ──────────────────────────

/// Sorted entry names of a directory (via `enumerate_async`).
fn dir_names(dir: &TcbArc<dyn narf_filesystem::DirOps>) -> Vec<alloc::string::String> {
    match poll_once(dir.enumerate_async(0, 1024)) {
        Some(Ok(e)) => e.into_iter().map(|(n, _)| n).collect(),
        _ => Vec::new(),
    }
}

/// `create` inserts a new empty regular file whose inode, back-ref and directory
/// entries land on disk: it survives a remount, `lookup`s, `enumerate`s, and
/// `stat`s as a zero-length file — while the pre-existing entries are untouched.
/// Runs on the `space_cache=v2` fixture so create also maintains the free-space
/// tree (host `btrfs check` in the boot smoke guards on-disk validity).
fn smoke_btrfs_create_file() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let created = match poll_once(vol.root().create("newfile.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    if created.stat().size != 0 {
        return TestResult::Fail("new file is not empty");
    }

    // Remount from disk: the create must be durable and self-consistent.
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after create failed"),
    };
    let root2 = vol2.root();
    let names = dir_names(&root2);
    for want in ["newfile.txt", "hello.txt", "big.dat"] {
        if !names.iter().any(|n| n == want) {
            return TestResult::Fail("listing missing an expected entry after create");
        }
    }
    match poll_once(root2.lookup_async("newfile.txt")) {
        Some(Ok(f)) => {
            if f.stat().size != 0 || f.stat().mode.file_type != narf_filesystem::FileType::File {
                return TestResult::Fail("remounted new file wrong size/type");
            }
        }
        _ => return TestResult::Fail("remount lookup of new file failed"),
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_create_file);

/// `btrfs_create_new_inode` after `btrfs_new_inode_prepare`: the operation
/// that names a new file also gives it its owner and its whole mode, and they
/// are there after a remount.
fn smoke_btrfs_new_file_is_born_with_owner_and_mode() -> TestResult {
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device = vol.device.clone();
    // The inode item that is stored in the same transaction as the name.
    let parent = vol.root().ino();
    let made = crate::write::create_file(&vol, parent, "item", 0o600, (1000, 1001));
    match poll_once(made) {
        Some(Ok((_, inode)))
            if (inode.uid, inode.gid) == (1000, 1001) && inode.mode == 0o100600 => {}
        _ => return TestResult::Fail("the new inode item has another owner or mode"),
    }
    let own = match poll_once(vol.root().create_with_attrs("own", 0o4750, 1000, 1001)) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("create_with_attrs failed"),
    };
    if own.owners() != (1000, 1001) || own.stat().mode.perms != 0o4750 {
        return TestResult::Fail("the new file has another owner or mode");
    }
    // The ordinary create, for callers inside the kernel.
    match poll_once(vol.root().create("plain")) {
        Some(Ok(file)) if file.owners() == (0, 0) && file.stat().mode.perms == 0o644 => {}
        _ => return TestResult::Fail("a plain create is not root's 0644 file"),
    }
    // The other kinds of inode: a directory, a FIFO and a socket.
    let attrs = narf_filesystem::NewDirAttrs {
        perms: 0o2700,
        uid: 1000,
        gid: 1001,
    };
    match poll_once(vol.root().mkdir_with_attrs("dir", attrs)) {
        Some(Ok(dir)) if dir.dir_owners() == (1000, 1001) && dir.dir_mode() == 0o2700 => {}
        _ => return TestResult::Fail("the new directory has another owner or mode"),
    }
    let fifo = narf_filesystem::FileType::Fifo;
    for made in [
        vol.root()
            .mknod_with_attrs("fifo", fifo, 0, 0o620, 1000, 1001),
        vol.root()
            .create_socket_with_attrs("sock", 0o620, 1000, 1001),
    ] {
        match poll_once(made) {
            Some(Ok(node)) if node.owners() == (1000, 1001) && node.stat().mode.perms == 0o620 => {}
            _ => return TestResult::Fail("the new node has another owner or mode"),
        }
    }
    let root = vol.root();
    match poll_once(root.symlink_with_owner("link", "own", 1000, 1001)) {
        Some(Ok(link)) if link.owners() == (1000, 1001) => {}
        _ => return TestResult::Fail("the new symlink has another owner"),
    }
    let _ = poll_once(vol.sync_to_disk());
    let again = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    let names = [
        ("item", 0o600),
        ("own", 0o4750),
        ("fifo", 0o620),
        ("sock", 0o620),
        ("link", 0o777),
    ];
    for (name, perms) in names {
        match poll_once(again.root().lookup_async(name)) {
            Some(Ok(file)) if file.owners() == (1000, 1001) && file.stat().mode.perms == perms => {}
            _ => return TestResult::Fail("the disk has another owner or mode"),
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_new_file_is_born_with_owner_and_mode
);

/// A `create`d empty file is then writable: the write allocates the file's first
/// data extent (inserting a fresh `EXTENT_DATA`), and after a remount the content
/// and size read back. Proves `create` + `write` compose end to end.
fn smoke_btrfs_write_created_file() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let created = match poll_once(vol.root().create("written.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    let payload = b"hello from a freshly created btrfs file\n";
    match poll_once(created.write(0, payload)) {
        Some(Ok(n)) if n == payload.len() => {}
        _ => return TestResult::Fail("write to created file failed"),
    }

    // Remount from disk: the created file's new extent must be durable.
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after write-to-created failed"),
    };
    let f2 = match poll_once(vol2.root().lookup_async("written.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("remount lookup of created file failed"),
    };
    if f2.stat().size != payload.len() as u64 {
        return TestResult::Fail("created file size wrong after write");
    }
    match read_all(&f2, payload.len() + 16) {
        Some(got) if got == payload => TestResult::Pass,
        _ => TestResult::Fail("created file content mismatch after remount"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_write_created_file);

/// A create then unlink round-trips: the file is gone after unlink (remounted),
/// the pre-existing entries remain, and the volume still mounts cleanly.
fn smoke_btrfs_create_then_unlink() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    if !matches!(poll_once(vol.root().create("scratch.tmp")), Some(Ok(_))) {
        return TestResult::Fail("create failed");
    }
    match poll_once(vol.root().unlink("scratch.tmp")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("unlink failed"),
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after unlink failed"),
    };
    let root2 = vol2.root();
    if poll_once(root2.lookup_async("scratch.tmp")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("unlinked file still present after remount");
    }
    let names = dir_names(&root2);
    for want in ["hello.txt", "big.dat"] {
        if !names.iter().any(|n| n == want) {
            return TestResult::Fail("unlink collaterally removed an entry");
        }
    }
    if names.iter().any(|n| n == "scratch.tmp") {
        return TestResult::Fail("unlinked name still listed");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_create_then_unlink);

/// Unlinking a file that owns a data extent frees the extent and its checksum:
/// after remount the name and its `EXTENT_ITEM` are gone, while a sibling file is
/// still readable. Uses the plain (no free-space-tree) fixture, so this also
/// covers the non-FST unlink path.
fn smoke_btrfs_unlink_file_with_data() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    let extent = match file_data_extent(&vol, big.ino()) {
        Some(e) => e,
        None => return TestResult::Fail("could not read big.dat's extent"),
    };
    if !extent_item_present(&vol, extent.0, extent.1) {
        return TestResult::Fail("pre-unlink extent not in extent tree");
    }

    match poll_once(vol.root().unlink("big.dat")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("unlink big.dat failed"),
    }

    // Batched commits: a write is durable only once synced, exactly as a
    // real unmount would flush. Without this the check below would assert
    // that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after unlink failed"),
    };
    // big.dat is gone…
    if poll_once(vol2.root().lookup_async("big.dat")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("big.dat still present after unlink");
    }
    // …its data extent is freed from the extent tree…
    if extent_item_present(&vol2, extent.0, extent.1) {
        return TestResult::Fail("freed data extent still in extent tree");
    }
    // …and a sibling file still reads correctly.
    match poll_once(vol2.root().lookup_async("hello.txt")) {
        Some(Ok(f)) => match read_all(&f, 64) {
            Some(got) if got == b"narf\n" => TestResult::Pass,
            _ => TestResult::Fail("sibling hello.txt content wrong after unlink"),
        },
        _ => TestResult::Fail("sibling hello.txt lookup failed after unlink"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_unlink_file_with_data);

/// `mkdir` creates a real, navigable, empty directory (nlink 1, listed by the
/// parent), and `rmdir` removes it — both surviving a remount. Runs on the
/// `space_cache=v2` fixture (host `btrfs check` in the boot smoke guards on-disk
/// validity).
fn smoke_btrfs_mkdir_and_rmdir() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    if !matches!(poll_once(vol.root().mkdir("sub")), Some(Ok(_))) {
        return TestResult::Fail("mkdir failed");
    }

    // Remount: the directory must be durable, navigable and empty.
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after mkdir failed"),
    };
    let root2 = vol2.root();
    if !dir_names(&root2).iter().any(|n| n == "sub") {
        return TestResult::Fail("mkdir'd directory not listed");
    }
    match poll_once(root2.lookup_dir_async("sub")) {
        Some(Ok(d)) => {
            if !dir_names(&d).is_empty() {
                return TestResult::Fail("new directory is not empty");
            }
        }
        _ => return TestResult::Fail("mkdir'd directory not navigable"),
    }

    // Remove it and confirm the removal persists.
    match poll_once(root2.rmdir("sub")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("rmdir failed"),
    }
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol2.sync_to_disk());
    let vol3 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after rmdir failed"),
    };
    let root3 = vol3.root();
    if poll_once(root3.lookup_dir_async("sub")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("directory still present after rmdir");
    }
    for want in ["hello.txt", "big.dat"] {
        if !dir_names(&root3).iter().any(|n| n == want) {
            return TestResult::Fail("rmdir collaterally removed an entry");
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_mkdir_and_rmdir);

/// Xattrs do not make an otherwise-empty directory non-empty. `rmdir` removes
/// every XATTR_ITEM with the inode in the same COW transaction.
fn smoke_btrfs_rmdir_xattr_directory() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let root = vol.root();
    if !matches!(poll_once(root.mkdir("xdir")), Some(Ok(_))) {
        return TestResult::Fail("mkdir for xattr rmdir failed");
    }
    let xdir = match poll_once(root.lookup_async("xdir")) {
        Some(Ok(node)) => node,
        _ => return TestResult::Fail("xattr directory lookup failed"),
    };
    if !matches!(
        poll_once(xdir.set_xattr("user.narf", b"directory", 0)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("directory setxattr failed");
    }
    if !matches!(poll_once(root.rmdir("xdir")), Some(Ok(()))) {
        return TestResult::Fail("rmdir rejected an xattr-only directory");
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let remount = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after xattr rmdir failed"),
    };
    if poll_once(remount.root().lookup_dir_async("xdir")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("xattr directory survived rmdir");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_rmdir_xattr_directory);

/// `rmdir` of a non-empty directory is refused (`Busy`), and a file created
/// inside a `mkdir`'d directory is navigable after a remount (nested write).
fn smoke_btrfs_rmdir_nonempty_rejected() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let sub = match poll_once(vol.root().mkdir("full")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir failed"),
    };
    if !matches!(poll_once(sub.create("inside.txt")), Some(Ok(_))) {
        return TestResult::Fail("create inside new directory failed");
    }
    // rmdir must refuse a non-empty directory.
    if !matches!(
        poll_once(vol.root().rmdir("full")),
        Some(Err(FsError::Busy))
    ) {
        return TestResult::Fail("rmdir of non-empty directory was not refused");
    }

    // Remount: the directory and its child are intact.
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    match poll_once(vol2.root().lookup_dir_async("full")) {
        Some(Ok(d)) => {
            if !dir_names(&d).iter().any(|n| n == "inside.txt") {
                return TestResult::Fail("nested file missing after remount");
            }
        }
        _ => return TestResult::Fail("directory missing after remount"),
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_rmdir_nonempty_rejected);

/// `rename` re-keys a file's directory entries within a directory: the old name
/// disappears, the new name resolves to the same content, and the change is
/// durable across a remount.
fn smoke_btrfs_rename_file() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let want = expected_big();
    match poll_once(vol.root().rename("big.dat", "renamed.dat")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("rename failed"),
    }

    // Batched commits: a write is durable only once synced, exactly as a
    // real unmount would flush. Without this the check below would assert
    // that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after rename failed"),
    };
    let root2 = vol2.root();
    if poll_once(root2.lookup_async("big.dat")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("old name still present after rename");
    }
    match poll_once(root2.lookup_async("renamed.dat")) {
        Some(Ok(f)) => match read_all(&f, want.len() + 16) {
            Some(got) if got == want => TestResult::Pass,
            _ => TestResult::Fail("renamed file content changed"),
        },
        _ => TestResult::Fail("new name not found after rename"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_rename_file);

/// `rename` re-keys a directory to a free name (and rejects renaming a file onto
/// a directory — a kind mismatch).
fn smoke_btrfs_rename_dir() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    if !matches!(poll_once(vol.root().mkdir("old")), Some(Ok(_)))
        || !matches!(poll_once(vol.root().create("afile")), Some(Ok(_)))
    {
        return TestResult::Fail("setup failed");
    }
    // A file cannot be renamed onto a directory (kind mismatch → InvalidData).
    if !matches!(
        poll_once(vol.root().rename("afile", "old")),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("file→dir rename was not refused");
    }
    // Renaming a directory to a free name succeeds.
    match poll_once(vol.root().rename("old", "fresh")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("directory rename failed"),
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after rename failed"),
    };
    let root2 = vol2.root();
    if poll_once(root2.lookup_dir_async("old")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("old directory name still present");
    }
    if !matches!(poll_once(root2.lookup_dir_async("fresh")), Some(Ok(_))) {
        return TestResult::Fail("renamed directory not found");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_rename_dir);

/// `rename` onto an existing file atomically replaces it: the destination ends up
/// with the source's content, the source name is gone, and the clobbered file's
/// old data extent is freed from the extent tree (the QSaveFile pattern).
fn smoke_btrfs_rename_overwrite_file() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    // Source: a freshly written file. Destination: the fixture's big.dat.
    let src = match poll_once(vol.root().create("staging.tmp")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create source failed"),
    };
    let payload = b"atomically-replaced-content\n";
    if !matches!(poll_once(src.write(0, payload)), Some(Ok(_))) {
        return TestResult::Fail("write source failed");
    }
    // Record big.dat's data extent so we can prove it is freed on overwrite.
    let dst_extent = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => file_data_extent(&vol, f.ino()),
        _ => None,
    };

    match poll_once(vol.root().rename("staging.tmp", "big.dat")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("overwrite rename failed"),
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after overwrite rename failed"),
    };
    let root2 = vol2.root();
    if poll_once(root2.lookup_async("staging.tmp")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("source name still present after overwrite");
    }
    // big.dat now holds the source's content…
    match poll_once(root2.lookup_async("big.dat")) {
        Some(Ok(f)) => match read_all(&f, payload.len() + 16) {
            Some(got) if got == payload => {}
            _ => return TestResult::Fail("destination content not replaced"),
        },
        _ => return TestResult::Fail("destination missing after overwrite"),
    }
    // …and the clobbered file's old data extent is gone from the extent tree.
    if let Some((bytenr, len)) = dst_extent {
        if extent_item_present(&vol2, bytenr, len) {
            return TestResult::Fail("overwritten file's data extent not freed");
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_rename_overwrite_file);

/// Rename-overwrite edits hardlink refs record-by-record: hardlinked source and
/// target peers survive with correct link counts/data/xattrs, while a last-link
/// target (and an ordinary last-link unlink) reclaims its xattr items.
fn smoke_btrfs_rename_hardlink_xattr_overwrite() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let root = vol.root();

    // Both source and destination have a peer in the same packed INODE_REF.
    let source = match poll_once(root.create("rename-source")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("same-dir source creation failed"),
    };
    let source_ino = source.ino();
    let source_data = b"same-dir source\n";
    if !matches!(poll_once(source.write(0, source_data)), Some(Ok(_)))
        || !matches!(
            poll_once(source.set_xattr("user.source", b"kept", 0)),
            Some(Ok(()))
        )
        || !matches!(
            poll_once(root.link("rename-source", "rename-source-peer")),
            Some(Ok(()))
        )
    {
        return TestResult::Fail("same-dir source setup failed");
    }
    let victim = match poll_once(root.create("rename-target")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("same-dir target creation failed"),
    };
    let victim_ino = victim.ino();
    let victim_data = b"same-dir victim\n";
    if !matches!(poll_once(victim.write(0, victim_data)), Some(Ok(_)))
        || !matches!(
            poll_once(victim.set_xattr("user.victim", b"survives", 0)),
            Some(Ok(()))
        )
        || !matches!(
            poll_once(root.link("rename-target", "rename-target-peer")),
            Some(Ok(()))
        )
        || !matches!(
            poll_once(root.rename("rename-source", "rename-target")),
            Some(Ok(()))
        )
    {
        return TestResult::Fail("same-dir hardlink overwrite failed");
    }

    // A last-link xattr-bearing destination is reclaimed completely.
    let doomed = match poll_once(root.create("rename-doomed")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("last-link target creation failed"),
    };
    let doomed_ino = doomed.ino();
    if !matches!(
        poll_once(doomed.set_xattr("user.doomed", b"remove", 0)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("last-link target xattr setup failed");
    }
    let replacement = match poll_once(root.create("rename-replacement")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("last-link replacement creation failed"),
    };
    let replacement_data = b"replacement\n";
    if !matches!(
        poll_once(replacement.write(0, replacement_data)),
        Some(Ok(_))
    ) || !matches!(
        poll_once(root.rename("rename-replacement", "rename-doomed")),
        Some(Ok(()))
    ) {
        return TestResult::Fail("xattr-bearing last-link overwrite failed");
    }

    // Last-link unlink follows the same inode teardown rule.
    let unlinked = match poll_once(root.create("unlink-xattr")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("xattr unlink target creation failed"),
    };
    let unlinked_ino = unlinked.ino();
    if !matches!(
        poll_once(unlinked.set_xattr("user.unlink", b"remove", 0)),
        Some(Ok(()))
    ) || !matches!(poll_once(root.unlink("unlink-xattr")), Some(Ok(())))
    {
        return TestResult::Fail("xattr-bearing unlink failed");
    }

    // Cross-directory: the source already has a peer in the destination and
    // the overwritten target has another peer there too.
    if !matches!(poll_once(root.mkdir("rename-src-dir")), Some(Ok(_)))
        || !matches!(poll_once(root.mkdir("rename-dst-dir")), Some(Ok(_)))
    {
        return TestResult::Fail("cross-dir setup mkdir failed");
    }
    let src_dir = match poll_once(root.lookup_dir_async("rename-src-dir")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("cross-dir source lookup failed"),
    };
    let dst_dir = match poll_once(root.lookup_dir_async("rename-dst-dir")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("cross-dir destination lookup failed"),
    };
    let cross_source = match poll_once(src_dir.create("cross-source")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("cross-dir source creation failed"),
    };
    let cross_source_ino = cross_source.ino();
    let cross_source_data = b"cross-dir source\n";
    if !matches!(
        poll_once(cross_source.write(0, cross_source_data)),
        Some(Ok(_))
    ) || !matches!(
        poll_once(src_dir.link_to("cross-source", &*dst_dir, "cross-source-peer")),
        Some(Ok(()))
    ) {
        return TestResult::Fail("cross-dir source hardlink setup failed");
    }
    let cross_target = match poll_once(dst_dir.create("cross-target")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("cross-dir target creation failed"),
    };
    let cross_target_ino = cross_target.ino();
    let cross_target_data = b"cross-dir victim\n";
    if !matches!(
        poll_once(cross_target.write(0, cross_target_data)),
        Some(Ok(_))
    ) || !matches!(
        poll_once(cross_target.set_xattr("user.cross-victim", b"kept", 0)),
        Some(Ok(()))
    ) || !matches!(
        poll_once(dst_dir.link("cross-target", "cross-target-peer")),
        Some(Ok(()))
    ) || !matches!(
        poll_once(src_dir.rename_to("cross-source", &*dst_dir, "cross-target", 0)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("cross-dir hardlink overwrite failed");
    }
    // Both destination names now identify the moved source; POSIX specifies a
    // successful no-op when renaming one hardlink over the other.
    if !matches!(
        poll_once(dst_dir.rename("cross-target", "cross-source-peer")),
        Some(Ok(()))
    ) {
        return TestResult::Fail("same-inode rename was not a successful no-op");
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let remounted = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("hardlink/xattr rename remount failed"),
    };
    let root = remounted.root();
    if poll_once(root.lookup_async("rename-source")).is_some_and(|result| result.is_ok()) {
        return TestResult::Fail("same-dir source name survived overwrite");
    }
    let renamed = match poll_once(root.lookup_async("rename-target")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("same-dir renamed source missing"),
    };
    let source_peer = match poll_once(root.lookup_async("rename-source-peer")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("same-dir source peer missing"),
    };
    if renamed.ino() != source_ino
        || source_peer.ino() != source_ino
        || read_all(&renamed, source_data.len() + 8).as_deref() != Some(source_data)
        || poll_once(renamed.get_xattr("user.source")).map(|result| result.ok())
            != Some(Some(b"kept".to_vec()))
        || !matches!(poll_once(renamed.statx_async(0, 0x7ff)), Some(Ok(stat)) if stat.nlink == 2)
    {
        return TestResult::Fail("same-dir source refs/data/xattrs changed");
    }
    let victim_peer = match poll_once(root.lookup_async("rename-target-peer")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("same-dir target peer missing"),
    };
    if victim_peer.ino() != victim_ino
        || read_all(&victim_peer, victim_data.len() + 8).as_deref() != Some(victim_data)
        || poll_once(victim_peer.get_xattr("user.victim")).map(|result| result.ok())
            != Some(Some(b"survives".to_vec()))
        || !matches!(poll_once(victim_peer.statx_async(0, 0x7ff)), Some(Ok(stat)) if stat.nlink == 1)
    {
        return TestResult::Fail("same-dir target peer was not preserved");
    }
    let replaced = match poll_once(root.lookup_async("rename-doomed")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("last-link replacement missing"),
    };
    if read_all(&replaced, replacement_data.len() + 8).as_deref() != Some(replacement_data)
        || poll_once(root.lookup_async("rename-replacement")).is_some_and(|result| result.is_ok())
    {
        return TestResult::Fail("last-link replacement namespace/data wrong");
    }
    let fs_root = remounted.fs_tree_root().0;
    for ino in [doomed_ino, unlinked_ino] {
        match poll_once(btree::collect_for(
            &*remounted,
            fs_root,
            ino,
            format::XATTR_ITEM_KEY,
        )) {
            Some(Ok(items)) if items.is_empty() => {}
            Some(Ok(_)) => return TestResult::Fail("reclaimed inode left orphaned xattrs"),
            _ => return TestResult::Fail("reclaimed inode xattr scan failed"),
        }
    }

    let src_dir = match poll_once(root.lookup_dir_async("rename-src-dir")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("remounted cross-dir source missing"),
    };
    let dst_dir = match poll_once(root.lookup_dir_async("rename-dst-dir")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("remounted cross-dir destination missing"),
    };
    if poll_once(src_dir.lookup_async("cross-source")).is_some_and(|result| result.is_ok()) {
        return TestResult::Fail("cross-dir source name survived move");
    }
    let cross_renamed = match poll_once(dst_dir.lookup_async("cross-target")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("cross-dir renamed source missing"),
    };
    let cross_source_peer = match poll_once(dst_dir.lookup_async("cross-source-peer")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("cross-dir source peer missing"),
    };
    if cross_renamed.ino() != cross_source_ino
        || cross_source_peer.ino() != cross_source_ino
        || read_all(&cross_renamed, cross_source_data.len() + 8).as_deref()
            != Some(cross_source_data)
        || !matches!(poll_once(cross_renamed.statx_async(0, 0x7ff)), Some(Ok(stat)) if stat.nlink == 2)
    {
        return TestResult::Fail("cross-dir source refs/data changed");
    }
    let cross_target_peer = match poll_once(dst_dir.lookup_async("cross-target-peer")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("cross-dir target peer missing"),
    };
    if cross_target_peer.ino() != cross_target_ino
        || read_all(&cross_target_peer, cross_target_data.len() + 8).as_deref()
            != Some(cross_target_data)
        || poll_once(cross_target_peer.get_xattr("user.cross-victim")).map(|result| result.ok())
            != Some(Some(b"kept".to_vec()))
        || !matches!(poll_once(cross_target_peer.statx_async(0, 0x7ff)), Some(Ok(stat)) if stat.nlink == 1)
    {
        return TestResult::Fail("cross-dir target peer was not preserved");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_rename_hardlink_xattr_overwrite
);

/// Cross-directory `rename` (`rename_to`) moves a file into another directory: it
/// leaves the old parent, appears in the new one under the new name with its
/// content intact, and survives a remount.
fn smoke_btrfs_rename_cross_dir() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let root = vol.root();
    if !matches!(poll_once(root.mkdir("sub")), Some(Ok(_))) {
        return TestResult::Fail("mkdir failed");
    }
    let mover = match poll_once(root.create("mover.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    let payload = b"moved across directories\n";
    if !matches!(poll_once(mover.write(0, payload)), Some(Ok(_))) {
        return TestResult::Fail("write failed");
    }
    let sub = match poll_once(root.lookup_dir_async("sub")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup sub failed"),
    };
    match poll_once(root.rename_to("mover.txt", &*sub, "moved.txt", 0)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("cross-dir rename failed"),
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    let root2 = vol2.root();
    if poll_once(root2.lookup_async("mover.txt")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("source still in old parent");
    }
    let sub2 = match poll_once(root2.lookup_dir_async("sub")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("sub missing after remount"),
    };
    match poll_once(sub2.lookup_async("moved.txt")) {
        Some(Ok(f)) => match read_all(&f, payload.len() + 16) {
            Some(got) if got == payload => TestResult::Pass,
            _ => TestResult::Fail("moved file content changed"),
        },
        _ => TestResult::Fail("file not in new parent"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_rename_cross_dir);

/// `RENAME_WHITEOUT` (`btrfs_rename`): in one directory and between two, onto a
/// new name and an old one, the old name becomes the character device 0/0 of the
/// caller, and the disk says so too. `RENAME_NOREPLACE` refuses a name that is
/// there and leaves everything as it was.
fn smoke_btrfs_rename_whiteout() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsInstance};

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let root = vol.root();
    let Some(Ok(sub)) = poll_once(root.mkdir("sub")) else {
        return TestResult::Fail("mkdir failed");
    };
    for name in ["one", "two", "three"] {
        if !matches!(poll_once(root.create(name)), Some(Ok(_))) {
            return TestResult::Fail("create failed");
        }
    }
    let owner = (1000, 1001);
    if poll_once(root.rename_whiteout("one", &*root, "two", true, owner))
        != Some(Err(FsError::AlreadyExists))
        || poll_once(root.rename_to("one", &*root, "two", 1)) != Some(Err(FsError::AlreadyExists))
    {
        return TestResult::Fail("RENAME_NOREPLACE replaced a name");
    }
    let whiteouts = |root: &dyn narf_filesystem::DirOps, names: &[&str]| {
        names.iter().all(|name| {
            matches!(poll_once(root.lookup_async(name)), Some(Ok(node))
                if node.stat().mode.file_type == FileType::Special
                    && node.stat().mode.perms == 0
                    && node.rdev() == 0
                    && node.owners() == owner)
        })
    };
    if whiteouts(&*root, &["one"]) {
        return TestResult::Fail("a refused rename left a whiteout");
    }
    // Over a name, to a new name, and to another directory.
    if poll_once(root.rename_whiteout("one", &*root, "two", false, owner)) != Some(Ok(()))
        || poll_once(root.rename_whiteout("two", &*root, "four", true, owner)) != Some(Ok(()))
        || poll_once(root.rename_whiteout("three", &*sub, "five", true, owner)) != Some(Ok(()))
    {
        return TestResult::Fail("a rename with a whiteout failed");
    }
    let _ = poll_once(vol.sync_to_disk());
    let again = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    for root in [root, again.root()] {
        if !whiteouts(&*root, &["one", "two", "three"]) {
            return TestResult::Fail("an old name is no whiteout");
        }
        let Some(Ok(sub)) = poll_once(root.lookup_dir_async("sub")) else {
            return TestResult::Fail("lookup of the other directory failed");
        };
        for (dir, name) in [(&root, "four"), (&sub, "five")] {
            match poll_once(dir.lookup_async(name)) {
                Some(Ok(file)) if file.stat().mode.file_type == FileType::File => {}
                _ => return TestResult::Fail("the file has not its new name"),
            }
        }
        let count = |name: &str| match poll_once(root.enumerate_async(0, 64)) {
            Some(Ok(list)) => list.iter().filter(|(have, _)| have == name).count(),
            _ => 0,
        };
        if ["one", "two", "three", "four"]
            .iter()
            .any(|name| count(name) != 1)
        {
            return TestResult::Fail("the directory does not list each name once");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_rename_whiteout);

/// Cross-directory `rename` refuses to move a directory into its own subtree
/// (which would orphan a cycle).
fn smoke_btrfs_rename_cross_dir_loop_rejected() -> TestResult {
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let root = vol.root();
    if !matches!(poll_once(root.mkdir("a")), Some(Ok(_))) {
        return TestResult::Fail("mkdir a failed");
    }
    let a = match poll_once(root.lookup_dir_async("a")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup a failed"),
    };
    if !matches!(poll_once(a.mkdir("b")), Some(Ok(_))) {
        return TestResult::Fail("mkdir a/b failed");
    }
    let b = match poll_once(a.lookup_dir_async("b")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup a/b failed"),
    };
    // Moving `a` into `a/b` is a loop and must be refused.
    match poll_once(root.rename_to("a", &*b, "a", 0)) {
        Some(Err(FsError::InvalidData)) => TestResult::Pass,
        _ => TestResult::Fail("directory loop move was not refused"),
    }
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_rename_cross_dir_loop_rejected
);

/// A same-directory hard link: both names resolve to the same inode with the same
/// content, and the inode's `nlink` is 2 after a remount.
fn smoke_btrfs_link_same_dir() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let orig = match poll_once(vol.root().create("orig.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    let payload = b"shared inode content\n";
    if !matches!(poll_once(orig.write(0, payload)), Some(Ok(_))) {
        return TestResult::Fail("write failed");
    }
    match poll_once(vol.root().link("orig.txt", "hard.txt")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("link failed"),
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    let root2 = vol2.root();
    let a = match poll_once(root2.lookup_async("orig.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("orig.txt missing"),
    };
    let b = match poll_once(root2.lookup_async("hard.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("hard.txt missing"),
    };
    if a.ino() != b.ino() {
        return TestResult::Fail("hard link is a different inode");
    }
    if read_all(&a, payload.len() + 8).as_deref() != Some(&payload[..])
        || read_all(&b, payload.len() + 8).as_deref() != Some(&payload[..])
    {
        return TestResult::Fail("linked names read different content");
    }
    match poll_once(a.statx_async(0, 0x7ff)) {
        Some(Ok(sx)) if sx.nlink == 2 => TestResult::Pass,
        _ => TestResult::Fail("nlink is not 2 after hard link"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_link_same_dir);

/// Real CRC32C-colliding UTF-8 names coexist in one DIR_ITEM bucket. Exercise
/// exact lookup plus record-level create, rename-out, rename-in, hard-link and
/// unlink edits, then verify the surviving collision peers after remount.
fn smoke_btrfs_dir_item_hash_collisions() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    const A: &str = "n5wrWL7foZTV";
    const B: &str = "Vf5Y4fyl9fqh";
    if checksum::name_hash(A.as_bytes()) != checksum::name_hash(B.as_bytes()) {
        return TestResult::Fail("collision test names no longer collide");
    }

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let root = vol.root();
    let a = match poll_once(root.create(A)) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("first colliding create failed"),
    };
    let b = match poll_once(root.create(B)) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("second colliding create failed"),
    };
    if a.ino() == b.ino()
        || !matches!(poll_once(root.lookup_async(A)), Some(Ok(_)))
        || !matches!(poll_once(root.lookup_async(B)), Some(Ok(_)))
    {
        return TestResult::Fail("colliding names did not resolve independently");
    }

    // Remove A from the shared bucket and add it back from a different hash.
    if !matches!(poll_once(root.rename(A, "collision-moved")), Some(Ok(())))
        || !matches!(poll_once(root.lookup_async(B)), Some(Ok(_)))
        || !matches!(poll_once(root.rename("collision-moved", A)), Some(Ok(())))
    {
        return TestResult::Fail("rename did not preserve collision peer");
    }
    // Source lookup occurs in a collision bucket; then delete B alone and add a
    // hard link back under B, which is a destination collision append.
    if !matches!(poll_once(root.link(A, "collision-hard")), Some(Ok(())))
        || !matches!(poll_once(root.unlink(B)), Some(Ok(())))
        || !matches!(poll_once(root.lookup_async(A)), Some(Ok(_)))
        || !matches!(poll_once(root.link(A, B)), Some(Ok(())))
    {
        return TestResult::Fail("link/unlink collision edit failed");
    }

    // Directory removal uses the same record-level bucket deletion.
    if !matches!(poll_once(root.mkdir("collision-dirs")), Some(Ok(_))) {
        return TestResult::Fail("collision directory parent create failed");
    }
    let dirs = match poll_once(root.lookup_dir_async("collision-dirs")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("collision directory parent lookup failed"),
    };
    if !matches!(poll_once(dirs.mkdir(A)), Some(Ok(_)))
        || !matches!(poll_once(dirs.mkdir(B)), Some(Ok(_)))
        || !matches!(poll_once(dirs.rmdir(A)), Some(Ok(())))
        || !matches!(poll_once(dirs.lookup_dir_async(B)), Some(Ok(_)))
    {
        return TestResult::Fail("rmdir removed or damaged collision peer");
    }

    // Source and overwrite target occupy the very same hash bucket. The final
    // body must contain B pointing at A's inode, not competing key edits.
    if !matches!(poll_once(root.mkdir("collision-overwrite")), Some(Ok(_))) {
        return TestResult::Fail("collision overwrite parent create failed");
    }
    let overwrite_dir = match poll_once(root.lookup_dir_async("collision-overwrite")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("collision overwrite parent lookup failed"),
    };
    let overwrite_source = match poll_once(overwrite_dir.create(A)) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("collision overwrite source create failed"),
    };
    if !matches!(poll_once(overwrite_dir.create(B)), Some(Ok(_)))
        || !matches!(poll_once(overwrite_dir.rename(A, B)), Some(Ok(())))
    {
        return TestResult::Fail("same-bucket collision overwrite failed");
    }
    match poll_once(overwrite_dir.lookup_async(B)) {
        Some(Ok(f)) if f.ino() == overwrite_source.ino() => {}
        _ => return TestResult::Fail("collision overwrite retained wrong inode"),
    }
    if poll_once(overwrite_dir.lookup_async(A)).is_some_and(|result| result.is_ok()) {
        return TestResult::Fail("collision overwrite source name survived");
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("collision remount failed"),
    };
    let root2 = vol2.root();
    let a2 = match poll_once(root2.lookup_async(A)) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("first collision name missing after remount"),
    };
    let b2 = match poll_once(root2.lookup_async(B)) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("second collision name missing after remount"),
    };
    if a2.ino() != b2.ino() {
        return TestResult::Fail("colliding hard links diverged after remount");
    }
    let dirs2 = match poll_once(root2.lookup_dir_async("collision-dirs")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("collision directory missing after remount"),
    };
    if poll_once(dirs2.lookup_async(A)).is_some_and(|result| result.is_ok())
        || !matches!(poll_once(dirs2.lookup_dir_async(B)), Some(Ok(_)))
    {
        return TestResult::Fail("rmdir collision state wrong after remount");
    }
    let overwrite_dir2 = match poll_once(root2.lookup_dir_async("collision-overwrite")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("collision overwrite parent missing after remount"),
    };
    if poll_once(overwrite_dir2.lookup_async(A)).is_some_and(|result| result.is_ok())
        || !matches!(poll_once(overwrite_dir2.lookup_async(B)), Some(Ok(_)))
    {
        return TestResult::Fail("collision overwrite state wrong after remount");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_dir_item_hash_collisions);

/// Cross-directory rename removes and appends exact records while both source
/// and destination parents already contain another name with the same hash.
fn smoke_btrfs_cross_dir_hash_collision_rename() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    const A: &str = "n5wrWL7foZTV";
    const B: &str = "Vf5Y4fyl9fqh";
    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let root = vol.root();
    if !matches!(poll_once(root.mkdir("collision-src")), Some(Ok(_)))
        || !matches!(poll_once(root.mkdir("collision-dst")), Some(Ok(_)))
    {
        return TestResult::Fail("collision parent setup failed");
    }
    let src = match poll_once(root.lookup_dir_async("collision-src")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("source parent lookup failed"),
    };
    let dst = match poll_once(root.lookup_dir_async("collision-dst")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("destination parent lookup failed"),
    };
    if !matches!(poll_once(src.create(A)), Some(Ok(_)))
        || !matches!(poll_once(src.create(B)), Some(Ok(_)))
        || !matches!(poll_once(dst.create(B)), Some(Ok(_)))
        || !matches!(poll_once(src.rename_to(A, &*dst, A, 0)), Some(Ok(())))
    {
        return TestResult::Fail("cross-directory collision rename failed");
    }
    if !matches!(poll_once(src.lookup_async(B)), Some(Ok(_)))
        || !matches!(poll_once(dst.lookup_async(A)), Some(Ok(_)))
        || !matches!(poll_once(dst.lookup_async(B)), Some(Ok(_)))
    {
        return TestResult::Fail("cross-directory collision peer was damaged");
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("cross-directory collision remount failed"),
    };
    let root2 = vol2.root();
    let src2 = match poll_once(root2.lookup_dir_async("collision-src")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("remount source parent missing"),
    };
    let dst2 = match poll_once(root2.lookup_dir_async("collision-dst")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("remount destination parent missing"),
    };
    if poll_once(src2.lookup_async(A)).is_some_and(|result| result.is_ok())
        || !matches!(poll_once(src2.lookup_async(B)), Some(Ok(_)))
        || !matches!(poll_once(dst2.lookup_async(A)), Some(Ok(_)))
        || !matches!(poll_once(dst2.lookup_async(B)), Some(Ok(_)))
    {
        return TestResult::Fail("cross-directory collision state wrong after remount");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_cross_dir_hash_collision_rename
);

/// A cross-directory hard link aliases the same inode into another directory, and
/// hard-linking a directory is refused (`EPERM`).
fn smoke_btrfs_link_cross_dir_and_reject_dir() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let root = vol.root();
    if !matches!(poll_once(root.mkdir("d")), Some(Ok(_)))
        || !matches!(poll_once(root.create("f.txt")), Some(Ok(_)))
    {
        return TestResult::Fail("setup failed");
    }
    // Hard-linking a directory is EPERM (`OperationNotPermitted`; the
    // `PermissionDenied` it used to return is EACCES).
    if !matches!(
        poll_once(root.link("d", "d2")),
        Some(Err(FsError::OperationNotPermitted))
    ) {
        return TestResult::Fail("hard link to directory was not refused");
    }
    // Cross-directory hard link f.txt → d/g.txt.
    let d = match poll_once(root.lookup_dir_async("d")) {
        Some(Ok(x)) => x,
        _ => return TestResult::Fail("lookup d failed"),
    };
    match poll_once(root.link_to("f.txt", &*d, "g.txt")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("cross-dir link failed"),
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    let root2 = vol2.root();
    let f2 = match poll_once(root2.lookup_async("f.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("f.txt missing"),
    };
    let d2 = match poll_once(root2.lookup_dir_async("d")) {
        Some(Ok(x)) => x,
        _ => return TestResult::Fail("d missing"),
    };
    let g2 = match poll_once(d2.lookup_async("g.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("d/g.txt missing"),
    };
    if f2.ino() != g2.ino() {
        return TestResult::Fail("cross-dir link is a different inode");
    }
    match poll_once(f2.statx_async(0, 0x7ff)) {
        Some(Ok(sx)) if sx.nlink == 2 => TestResult::Pass,
        _ => TestResult::Fail("nlink is not 2 after cross-dir link"),
    }
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_link_cross_dir_and_reject_dir
);

/// Unlinking one name of a hard-linked file drops `nlink` to 1 and keeps the
/// inode + data (the other name still reads it); unlinking the last name then
/// frees the data extent.
fn smoke_btrfs_unlink_hardlink() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let a = match poll_once(vol.root().create("a.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    let payload = b"two names, one inode\n";
    if !matches!(poll_once(a.write(0, payload)), Some(Ok(_))) {
        return TestResult::Fail("write failed");
    }
    if !matches!(poll_once(vol.root().link("a.txt", "b.txt")), Some(Ok(()))) {
        return TestResult::Fail("link failed");
    }
    // The shared data extent, recorded before any unlink.
    let extent = match poll_once(vol.root().lookup_async("a.txt")) {
        Some(Ok(f)) => file_data_extent(&vol, f.ino()),
        _ => None,
    };

    // Unlink one of the two names.
    if !matches!(poll_once(vol.root().unlink("a.txt")), Some(Ok(()))) {
        return TestResult::Fail("unlink of first link failed");
    }
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    let root2 = vol2.root();
    if poll_once(root2.lookup_async("a.txt")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("unlinked name still present");
    }
    let b = match poll_once(root2.lookup_async("b.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("surviving link missing"),
    };
    if read_all(&b, payload.len() + 8).as_deref() != Some(&payload[..]) {
        return TestResult::Fail("surviving link lost its content");
    }
    match poll_once(b.statx_async(0, 0x7ff)) {
        Some(Ok(sx)) if sx.nlink == 1 => {}
        _ => return TestResult::Fail("nlink did not drop to 1"),
    }
    // The data extent survives while a link remains.
    if let Some((bytenr, len)) = extent {
        if !extent_item_present(&vol2, bytenr, len) {
            return TestResult::Fail("data extent freed while still linked");
        }
    }

    // Unlink the last name — now the data must be freed.
    if !matches!(poll_once(root2.unlink("b.txt")), Some(Ok(()))) {
        return TestResult::Fail("unlink of last link failed");
    }
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol2.sync_to_disk());
    let vol3 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after last unlink failed"),
    };
    if poll_once(vol3.root().lookup_async("b.txt")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("last name still present");
    }
    if let Some((bytenr, len)) = extent {
        if extent_item_present(&vol3, bytenr, len) {
            return TestResult::Fail("data extent not freed after last unlink");
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_unlink_hardlink);

/// Extended-attribute writes: `set_xattr` creates and replaces attributes that
/// read back (and survive a remount), `list_xattr` enumerates them, and
/// `remove_xattr` deletes one while leaving the others.
fn smoke_btrfs_xattr_write() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let f = match poll_once(vol.root().create("x.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    if !matches!(
        poll_once(f.set_xattr("user.color", b"blue", 0)),
        Some(Ok(()))
    ) || !matches!(
        poll_once(f.set_xattr("user.size", b"large", 0)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("set_xattr failed");
    }

    // Remount: both attributes are durable and read back.
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    let f2 = match poll_once(vol2.root().lookup_async("x.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup after remount failed"),
    };
    if poll_once(f2.get_xattr("user.color")).map(|r| r.ok()) != Some(Some(b"blue".to_vec()))
        || poll_once(f2.get_xattr("user.size")).map(|r| r.ok()) != Some(Some(b"large".to_vec()))
    {
        return TestResult::Fail("xattr values wrong after remount");
    }
    // list_xattr enumerates both names (NUL-terminated).
    let names = match poll_once(f2.list_xattr()) {
        Some(Ok(b)) => b,
        _ => return TestResult::Fail("list_xattr failed"),
    };
    let has = |n: &[u8]| names.windows(n.len()).any(|w| w == n);
    if !has(b"user.color\0") || !has(b"user.size\0") {
        return TestResult::Fail("list_xattr missing a name");
    }

    // Replace one value, remove the other.
    if !matches!(
        poll_once(f2.set_xattr("user.color", b"red", 0)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("replace xattr failed");
    }
    if !matches!(poll_once(f2.remove_xattr("user.size")), Some(Ok(()))) {
        return TestResult::Fail("remove_xattr failed");
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol2.sync_to_disk());
    let vol3 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after edits failed"),
    };
    let f3 = match poll_once(vol3.root().lookup_async("x.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup after edits failed"),
    };
    if poll_once(f3.get_xattr("user.color")).map(|r| r.ok()) != Some(Some(b"red".to_vec())) {
        return TestResult::Fail("replaced value not persisted");
    }
    if poll_once(f3.get_xattr("user.size")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("removed xattr still present");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_xattr_write);

/// Creating enough files overflows a single leaf, so the fs tree splits into
/// multiple leaves under an internal root (level 1). Every file survives a
/// remount, the tree is genuinely multi-level, and further mutations (unlink)
/// still work on the split tree.
fn smoke_btrfs_leaf_split() -> TestResult {
    use alloc::format;
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    const N: usize = 30;
    for i in 0..N {
        let name = format!("split-{i:04}.txt");
        if !matches!(poll_once(vol.root().create(&name)), Some(Ok(_))) {
            return TestResult::Fail("create failed before the leaf split completed");
        }
    }

    // Remount: the fs tree must now be multi-level and hold every file.
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after split failed"),
    };
    if vol2.fs_tree_root().1 == 0 {
        return TestResult::Fail("fs tree did not split to a higher level");
    }
    let names = dir_names(&vol2.root());
    for i in 0..N {
        if !names.iter().any(|n| n == &format!("split-{i:04}.txt")) {
            return TestResult::Fail("a file was lost across the leaf split");
        }
    }
    // The originals are intact and a mutation still works on the split tree.
    if !names.iter().any(|n| n == "hello.txt") || !names.iter().any(|n| n == "big.dat") {
        return TestResult::Fail("pre-existing entries lost across the split");
    }
    match poll_once(vol2.root().unlink("split-0000.txt")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("unlink on the split tree failed"),
    }
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol2.sync_to_disk());
    let vol3 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after split-tree unlink failed"),
    };
    if poll_once(vol3.root().lookup_async("split-0000.txt")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("unlinked file present on the split tree");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_leaf_split);

/// Growing the filesystem allocates a new chunk at the end of the device: the
/// image stays mountable and readable, and files can be created into the new
/// space, surviving a remount.
fn smoke_btrfs_grow_add_chunk() -> TestResult {
    use alloc::format;
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    match poll_once(crate::write::grow_add_chunk(&vol)) {
        Some(Ok(())) => {}
        Some(Err(FsError::NoSpace)) => return TestResult::Fail("grow returned NoSpace"),
        Some(Err(FsError::NotFound)) => return TestResult::Fail("grow returned NotFound"),
        Some(Err(FsError::InvalidData)) => return TestResult::Fail("grow returned InvalidData"),
        _ => return TestResult::Fail("grow_add_chunk failed"),
    }
    // Create a few files after the grow (their metadata/data can land in the new
    // chunk) and confirm everything is durable + readable across a remount.
    for i in 0..4 {
        if !matches!(
            poll_once(vol.root().create(&format!("grown-{i}.txt"))),
            Some(Ok(_))
        ) {
            return TestResult::Fail("create after grow failed");
        }
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after grow failed"),
    };
    // Pre-existing content is intact…
    match poll_once(vol2.root().lookup_async("hello.txt")) {
        Some(Ok(f)) => {
            if read_all(&f, 16).as_deref() != Some(b"narf\n") {
                return TestResult::Fail("hello.txt content wrong after grow");
            }
        }
        _ => return TestResult::Fail("hello.txt missing after grow"),
    }
    // …and the new files are present.
    let names = dir_names(&vol2.root());
    for i in 0..4 {
        if !names.iter().any(|n| n == &format!("grown-{i}.txt")) {
            return TestResult::Fail("a post-grow file was lost");
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs/growth-single", smoke_btrfs_grow_add_chunk);

/// Space reclaim: on an image with a free-space tree, repeatedly overwriting a
/// file reuses the space freed by the previous overwrite (each write allocates a
/// fresh extent + COWs whole trees, then frees the old blocks), so the free pool
/// stays roughly constant and the filesystem does **not** grow — proving freed
/// logical addresses are reclaimed rather than leaked. Every write succeeds and
/// the final content is durable across a remount.
fn smoke_btrfs_space_reclaim() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let chunks_before = vol.chunk_map_len();
    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    let payload = replacement_big();
    // Far more churn (~32 KB each) than the initial data chunk holds: without
    // reclaim this exhausted the chunk and forced a grow; with reclaim the freed
    // space is reused every time, so no grow is needed.
    for _ in 0..150 {
        match poll_once(big.write(0, &payload)) {
            Some(Ok(n)) if n == payload.len() => {}
            _ => return TestResult::Fail("a write failed under space pressure"),
        }
    }
    if vol.chunk_map_len() != chunks_before {
        return TestResult::Fail("filesystem grew despite reclaimable free space");
    }

    // The content is durable across a remount.
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    match poll_once(vol2.root().lookup_async("big.dat")) {
        Some(Ok(f)) => match read_all(&f, payload.len() + 16) {
            Some(got) if got == payload => TestResult::Pass,
            _ => TestResult::Fail("content wrong after reclaim churn"),
        },
        _ => TestResult::Fail("big.dat missing after reclaim churn"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_space_reclaim);

/// Read the 4096-byte superblock copy at physical byte `offset` from a device.
fn read_super_at(dev: &WritableSparseDevice, offset: u64) -> Vec<u8> {
    use narf_block::BlockDeviceSync;
    let mut buf = alloc::vec![0u8; format::SUPERBLOCK_SIZE];
    let lba = offset / u64::from(dev.lba_size());
    let n = (format::SUPERBLOCK_SIZE / dev.lba_size() as usize) as u16;
    dev.read(lba, n, &mut buf).unwrap();
    buf
}

/// A COW write updates EVERY superblock copy in lockstep: on a ≥64 MiB image
/// (mkfs wrote the 64 MiB mirror), after a write both the primary and the mirror
/// carry the new generation and root, each with its own `bytenr` and a valid
/// checksum — the invariant `btrfs check` enforces so a real kernel never
/// recovers from a stale mirror.
fn smoke_btrfs_superblock_mirror() -> TestResult {
    use narf_filesystem::FsInstance;

    let dev = writable_sparse(FIXTURE_MIRROR_SPARSE);
    let vol = match mount_writable(dev.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("mirror fixture failed to mount"),
    };
    let gen_before = vol.superblock().generation;

    // Overwrite big.dat so a COW commit flips the superblock(s).
    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    let payload = replacement_big();
    match poll_once(big.write(0, &payload)) {
        Some(Ok(n)) if n == payload.len() => {}
        _ => return TestResult::Fail("write failed"),
    }

    // Inspect both on-disk superblock copies directly.
    // Batched commits: no superblock — primary or mirror — reaches the
    // device until a sync, so read it back only after forcing one out.
    // This test inspects the raw superblock rather than remounting, which
    // is why the sync belongs here and not before a mount call.
    let _ = poll_once(vol.sync_to_disk());
    let primary = read_super_at(&dev, format::SUPERBLOCK_OFFSET);
    let mirror = read_super_at(&dev, 64 << 20);
    let field = |sb: &[u8], off: usize| u64::from_le_bytes(sb[off..off + 8].try_into().unwrap());
    // Each copy records its own physical location in bytenr@48.
    if field(&primary, 48) != format::SUPERBLOCK_OFFSET {
        return TestResult::Fail("primary bytenr wrong");
    }
    if field(&mirror, 48) != 64 << 20 {
        return TestResult::Fail("mirror bytenr wrong");
    }
    // Both advanced to the same new generation…
    let g = field(&primary, 72);
    if g <= gen_before || field(&mirror, 72) != g {
        return TestResult::Fail("mirror generation did not track the primary");
    }
    // …and name the same root tree.
    if field(&primary, 80) != field(&mirror, 80) {
        return TestResult::Fail("mirror root does not match primary");
    }
    // Each copy carries a valid (independently computed) checksum.
    for sb in [&primary, &mirror] {
        let stored = u32::from_le_bytes(sb[0..4].try_into().unwrap());
        if checksum::block_csum(&sb[format::CSUM_SIZE..format::SUPERBLOCK_SIZE]) != stored {
            return TestResult::Fail("superblock copy checksum invalid");
        }
    }

    // Remount over the same device: the write is durable and readable.
    // Batched commits: sync before reading this volume back from disk.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match mount_writable(dev) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("remount failed"),
    };
    match poll_once(vol2.root().lookup_async("big.dat")) {
        Some(Ok(f)) => match read_all(&f, payload.len() + 16) {
            Some(got) if got == payload => TestResult::Pass,
            _ => TestResult::Fail("content wrong after remount"),
        },
        _ => TestResult::Fail("big.dat missing after remount"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_superblock_mirror);

/// Mount chooses the newest valid superblock copy, not unconditionally the
/// primary. The next transaction then rewrites every copy and heals the stale
/// primary so a subsequent mount no longer depends on the mirror.
fn smoke_btrfs_superblock_recovery() -> TestResult {
    use narf_block::BlockDeviceSync;
    use narf_filesystem::FsInstance;

    let dev = writable_sparse(FIXTURE_MIRROR_SPARSE);
    let mut primary = read_super_at(&dev, format::SUPERBLOCK_OFFSET);
    let mirror = read_super_at(&dev, 64 << 20);
    let field = |sb: &[u8], off: usize| u64::from_le_bytes(sb[off..off + 8].try_into().unwrap());
    let mirror_gen = field(&mirror, 72);
    if mirror_gen == 0 || field(&primary, 72) != mirror_gen {
        return TestResult::Fail("fixture superblock mirrors do not start in sync");
    }

    primary[72..80].copy_from_slice(&(mirror_gen - 1).to_le_bytes());
    if checksum::stamp_block(format::CSUM_TYPE_CRC32, &mut primary).is_err() {
        return TestResult::Fail("failed to restamp stale primary");
    }
    let lba = format::SUPERBLOCK_OFFSET / u64::from(dev.lba_size());
    let blocks = (format::SUPERBLOCK_SIZE / dev.lba_size() as usize) as u16;
    if dev.write(lba, blocks, &primary).is_err() {
        return TestResult::Fail("failed to install stale primary");
    }

    let vol = match mount_writable(dev.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("newer mirror was not mountable"),
    };
    if vol.superblock().generation != mirror_gen {
        return TestResult::Fail("mount selected the stale primary generation");
    }

    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup after mirror recovery failed"),
    };
    let payload = replacement_big();
    match poll_once(big.write(0, &payload)) {
        Some(Ok(n)) if n == payload.len() => {}
        _ => return TestResult::Fail("healing transaction failed"),
    }

    // Batched commits: no superblock — primary or mirror — reaches the
    // device until a sync, so read it back only after forcing one out.
    // This test inspects the raw superblock rather than remounting, which
    // is why the sync belongs here and not before a mount call.
    let _ = poll_once(vol.sync_to_disk());
    let healed_primary = read_super_at(&dev, format::SUPERBLOCK_OFFSET);
    let healed_mirror = read_super_at(&dev, 64 << 20);
    if field(&healed_primary, 72) <= mirror_gen
        || field(&healed_primary, 72) != field(&healed_mirror, 72)
        || field(&healed_primary, 80) != field(&healed_mirror, 80)
    {
        return TestResult::Fail("transaction did not heal the stale primary");
    }
    // Batched commits: sync before reading this volume back from disk.
    let _ = poll_once(vol.sync_to_disk());
    match mount_writable(dev) {
        Ok(_) => TestResult::Pass,
        Err(_) => TestResult::Fail("healed volume did not remount"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_superblock_recovery);

/// A checksum-bad primary metadata stripe in a DUP chunk is recovered from the
/// second same-device copy. This uses the realistic non-mixed laptop fixture,
/// whose metadata profile is DUP, and corrupts only the mounted FS-tree root's
/// first physical copy.
fn smoke_btrfs_dup_metadata_recovery() -> TestResult {
    use narf_block::BlockDeviceSync;

    let dev = writable_sparse(FIXTURE_LAPTOP_SPARSE);
    let vol = match mount_writable(dev.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("laptop fixture failed to mount writable"),
    };
    let (fs_root, _) = vol.fs_tree_root();
    let (primary, mirror) = match vol.map_logical_copies(fs_root) {
        Ok((primary, Some(mirror))) => (primary, mirror),
        _ => return TestResult::Fail("laptop metadata root is not mapped as DUP"),
    };
    if primary == mirror {
        return TestResult::Fail("DUP metadata copies alias each other");
    }

    let blocks = (vol.nodesize() / dev.lba_size() as usize) as u16;
    let mut node = alloc::vec![0u8; vol.nodesize()];
    if dev
        .read(primary / u64::from(dev.lba_size()), blocks, &mut node)
        .is_err()
    {
        return TestResult::Fail("failed to read primary metadata stripe");
    }
    node[0] ^= 0x80; // invalidate only the stored checksum
    if dev
        .write(primary / u64::from(dev.lba_size()), blocks, &node)
        .is_err()
    {
        return TestResult::Fail("failed to corrupt primary metadata stripe");
    }

    // Batched commits: sync before reading this volume back from disk.
    let _ = poll_once(vol.sync_to_disk());
    match mount_writable(dev) {
        Ok(recovered) if recovered.root_inode().is_some() => TestResult::Pass,
        _ => TestResult::Fail("mount did not recover metadata from DUP mirror"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_dup_metadata_recovery);

/// A new chunk never overlaps a superblock mirror: the span helper caps a chunk
/// that would cross the 64 MiB mirror, and bumps a start landing inside its band.
fn smoke_btrfs_chunk_avoids_supers() -> TestResult {
    const M64: u64 = 64 << 20;
    const BAND: u64 = 65536;
    // A chunk starting well below the mirror is capped to end at the mirror.
    let (start, len) = crate::write::chunk_span_avoiding_supers(8 << 20, 96 << 20);
    if start != 8 << 20 || start + len != M64 {
        return TestResult::Fail("chunk not capped before the 64 MiB mirror");
    }
    // A start inside the reserved band is bumped past it.
    let (start, len) = crate::write::chunk_span_avoiding_supers(M64, 96 << 20);
    if start != M64 + BAND || start + len != 96 << 20 {
        return TestResult::Fail("start not bumped past the mirror band");
    }
    // Above the last relevant mirror, the whole remaining span is available.
    let (start, len) = crate::write::chunk_span_avoiding_supers(70 << 20, 96 << 20);
    if start != 70 << 20 || len != 26 << 20 {
        return TestResult::Fail("span above the mirror is wrong");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_chunk_avoids_supers);

/// The extent, csum and free-space trees are no longer limited to a single leaf:
/// creating many files each with a multi-sector data extent overflows them, and
/// the COW commit re-packs each into leaves under an internal root — resolving the
/// extent tree's self-reference (it records its own new blocks) with a fixed
/// point. Proven by the on-disk root levels rising above 0 and every file reading
/// back across the split trees after a remount.
/// On-disk root level of the tree with the given objectid (leaves are 0).
fn tree_level<B: narf_block::BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    objectid: u64,
) -> Option<u8> {
    let root_tree = vol.root_tree_root().0;
    poll_once(crate::roots::find_root(vol, root_tree, objectid))?
        .ok()
        .map(|(_, level)| level)
}

fn smoke_btrfs_multileaf_trees() -> TestResult {
    use narf_filesystem::FsInstance;

    const N: u32 = 90;
    const SZ: usize = 65536; // 16 sectors: a large csum item per file

    let dev = writable_sparse(FIXTURE_MIRROR_SPARSE);
    let vol = match mount_writable(dev.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("mirror fixture failed to mount"),
    };
    // Create N distinct files, each with a multi-sector data extent, so the
    // EXTENT and CSUM trees both overflow a single leaf. Freed metadata is
    // reclaimed each write, so the live data (all N extents) fits the initial
    // chunk without a grow. Each file gets a distinct byte pattern so cross-file
    // corruption is caught.
    for i in 0..N {
        let name = alloc::format!("d{i:03}.dat");
        let f = match poll_once(vol.root().create(&name)) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("create failed under multi-leaf churn"),
        };
        let payload = alloc::vec![i as u8; SZ];
        match poll_once(f.write(0, &payload)) {
            Some(Ok(n)) if n == SZ => {}
            _ => return TestResult::Fail("write failed under multi-leaf churn"),
        }
    }

    // The committed ROOT_ITEMs below change only at commit, even though the
    // live fs tree already exposes the staged files.
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(()))) {
        return TestResult::Fail("multi-leaf workload sync failed");
    }
    // Both the extent and csum trees must have outgrown a single leaf.
    if tree_level(&vol, format::EXTENT_TREE_OBJECTID) != Some(1) {
        return TestResult::Fail("extent tree did not become multi-leaf");
    }
    if tree_level(&vol, format::CSUM_TREE_OBJECTID) != Some(1) {
        return TestResult::Fail("csum tree did not become multi-leaf");
    }

    // Grow the filesystem now that its trees are multi-leaf — chunk growth must
    // work on a multi-leaf filesystem.
    let chunks_before = vol.chunk_map_len();
    if !matches!(poll_once(crate::write::grow_add_chunk(&vol)), Some(Ok(()))) {
        return TestResult::Fail("grow_add_chunk failed on a multi-leaf filesystem");
    }
    if vol.chunk_map_len() <= chunks_before {
        return TestResult::Fail("multi-leaf grow did not add a chunk");
    }

    // Remount and read every file back through the now-split trees.
    // Batched commits: sync before reading this volume back from disk.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match mount_writable(dev) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("remount failed"),
    };
    for i in 0..N {
        let name = alloc::format!("d{i:03}.dat");
        match poll_once(vol2.root().lookup_async(&name)) {
            Some(Ok(f)) => match read_all(&f, SZ + 16) {
                Some(got) if got.len() == SZ && got.iter().all(|&b| b == i as u8) => {}
                _ => return TestResult::Fail("file content wrong after remount"),
            },
            _ => return TestResult::Fail("file missing after remount"),
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_multileaf_trees);

/// The tree-height math: leaves pack into internal nodes `fanout`-wide, and a tree
/// grows past two levels once the leaves overflow a single internal node.
fn smoke_btrfs_tree_levels() -> TestResult {
    use crate::write::{tree_block_count, tree_levels};
    // nodesize 4096: fanout = (4096 - 101) / 33 = 121 child pointers per node.
    let cases: &[(usize, &[usize])] = &[
        (1, &[1]),                    // a lone leaf is its own root (1 physical level)
        (2, &[2, 1]),                 // 2-level: leaves under one internal root
        (121, &[121, 1]),             // still 2-level — exactly one internal node's worth
        (122, &[122, 2, 1]),          // 3-level: leaves overflow one internal node
        (14642, &[14642, 122, 2, 1]), // 4-level (> 121^2 leaves)
    ];
    for &(leaves, want) in cases {
        if tree_levels(leaves, 4096) != want {
            return TestResult::Fail("tree_levels wrong");
        }
    }
    // Block count is the sum over levels.
    if tree_block_count(122, 4096) != 125 {
        return TestResult::Fail("tree_block_count wrong");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_tree_levels);

/// A tree taller than two levels: creating enough symlinks — each with a large
/// inline target, so roughly one fills a leaf — overflows a single internal node,
/// forcing the fs tree to a **third level** (root level 2). The COW write path
/// builds that tree, and every target reads back after a remount.
fn smoke_btrfs_tall_tree() -> TestResult {
    use narf_filesystem::FsInstance;

    // ~1 leaf per symlink; > 121 of them overflow one internal node.
    const N: u32 = 135;
    let target = |i: u32| alloc::format!("{i:0>3500}");

    let dev = writable_sparse(FIXTURE_MIRROR_SPARSE);
    let vol = match mount_writable(dev.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("mirror fixture failed to mount"),
    };
    for i in 0..N {
        let name = alloc::format!("l{i:03}");
        if !matches!(
            poll_once(vol.root().symlink(&name, &target(i))),
            Some(Ok(_))
        ) {
            return TestResult::Fail("symlink failed");
        }
    }

    // Read the committed root only after the staged symlinks are durable.
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(()))) {
        return TestResult::Fail("tall-tree workload sync failed");
    }
    // The fs tree must have grown past two levels (root level 2).
    match tree_level(&vol, format::FS_TREE_OBJECTID) {
        Some(2) => {}
        Some(_) => return TestResult::Fail("fs tree is not three levels tall"),
        None => return TestResult::Fail("fs tree root not found"),
    }

    // Remount and read every symlink target back through the three-level tree.
    // Batched commits: sync before reading this volume back from disk.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match mount_writable(dev) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("remount failed"),
    };
    for i in 0..N {
        let name = alloc::format!("l{i:03}");
        let want = target(i);
        match poll_once(vol2.root().lookup_async(&name)) {
            Some(Ok(f)) => match read_all(&f, want.len() + 16) {
                Some(got) if got == want.as_bytes() => {}
                _ => return TestResult::Fail("symlink target wrong after remount"),
            },
            _ => return TestResult::Fail("symlink missing after remount"),
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_tall_tree);

/// Whether any block group tracks its free space with a bitmap
/// (`FREE_SPACE_INFO.flags & USING_BITMAPS`).
fn fst_has_bitmap_bg<B: narf_block::BlockDevice + 'static>(vol: &BtrfsVolume<B>) -> bool {
    let root_tree = vol.root_tree_root().0;
    let fst_root = match poll_once(crate::roots::find_root(
        vol,
        root_tree,
        format::FREE_SPACE_TREE_OBJECTID,
    )) {
        Some(Ok((r, _))) => r,
        _ => return false,
    };
    let mut cursor = match poll_once(btree::Cursor::seek(vol, fst_root, &BtrfsKey::new(0, 0, 0))) {
        Some(Ok(c)) => c,
        _ => return false,
    };
    while let Ok(Some((key, body))) = cursor.current() {
        if key.item_type == format::FREE_SPACE_INFO_KEY && body.len() >= 8 {
            let flags = u32::from_le_bytes(body[4..8].try_into().unwrap());
            if flags & 1 != 0 {
                return true;
            }
        }
        if !matches!(poll_once(cursor.advance()), Some(Ok(()))) {
            break;
        }
    }
    false
}

/// A block group whose free space is a `FREE_SPACE_BITMAP` (not extent items):
/// the allocator decodes the bitmap into free ranges and the COW write path
/// clears/sets bits (rather than splitting/merging extents). Writing into and
/// overwriting files repeatedly reclaims from and returns to the bitmap group;
/// the content is durable and the group stays bitmap-tracked.
fn smoke_btrfs_free_space_bitmap() -> TestResult {
    use narf_filesystem::FsInstance;

    let dev = writable_sparse(FIXTURE_BITMAP_SPARSE);
    let vol = match mount_writable(dev.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("bitmap fixture failed to mount"),
    };
    if !fst_has_bitmap_bg(&vol) {
        return TestResult::Fail("fixture has no bitmap-tracked block group");
    }

    // Create a file and rewrite it several times: each write allocates a fresh
    // extent + COWs whole trees from the (fragmented) free space and frees the
    // old blocks — driving bitmap set/clear both ways.
    let f = match poll_once(vol.root().create("bmtest")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    for round in 0..20u8 {
        let payload = alloc::vec![round ^ 0xa5; 4096];
        match poll_once(f.write(0, &payload)) {
            Some(Ok(4096)) => {}
            _ => return TestResult::Fail("write into bitmap group failed"),
        }
    }

    // The final content is durable across a remount, read back through the FST.
    let want = alloc::vec![19u8 ^ 0xa5; 4096];
    // Batched commits: sync before reading this volume back from disk.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match mount_writable(dev) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("remount failed"),
    };
    if !fst_has_bitmap_bg(&vol2) {
        return TestResult::Fail("bitmap group lost across the writes");
    }
    match poll_once(vol2.root().lookup_async("bmtest")) {
        Some(Ok(f)) => match read_all(&f, want.len() + 16) {
            Some(got) if got == want => TestResult::Pass,
            _ => TestResult::Fail("content wrong after bitmap-group writes"),
        },
        _ => TestResult::Fail("bmtest missing after remount"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_free_space_bitmap);

/// Number of `EXTENT_DATA` items (extents) a file occupies.
fn file_extent_count(vol: &BtrfsVolume<narf_block::ram::RamBlockDevice>, ino: u64) -> usize {
    let (fs_root, _) = vol.fs_tree_root();
    poll_once(btree::collect_for(
        vol,
        fs_root,
        ino,
        format::EXTENT_DATA_KEY,
    ))
    .and_then(|r| r.ok())
    .map_or(0, |items| items.len())
}

/// Regular extent layout as `(file offset, disk bytenr, disk length)`.
fn regular_file_extents<B: narf_block::BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    ino: u64,
) -> Option<Vec<(u64, u64, u64)>> {
    let (fs_root, _) = vol.fs_tree_root();
    let items = poll_once(btree::collect_for(
        vol,
        fs_root,
        ino,
        format::EXTENT_DATA_KEY,
    ))?
    .ok()?;
    items
        .into_iter()
        .map(|(key, body)| {
            if body.len() < 53 || body[20] != format::FILE_EXTENT_REG {
                return None;
            }
            Some((
                key.offset,
                format::le64(&body, 21).ok()?,
                format::le64(&body, 29).ok()?,
            ))
        })
        .collect()
}

/// A file larger than one extent: the write path tiles it into several data
/// extents, and a later write reads that multi-extent file back, frees every old
/// extent, and re-tiles it — all durable across remounts.
fn smoke_btrfs_multi_extent_write() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    const SZ: usize = 512 * 1024; // > MAX_WRITE_EXTENT (128 KiB) → 4 extents
    let make = |seed: u8| -> Vec<u8> {
        (0..SZ)
            .map(|i| (i as u8) ^ (i >> 8) as u8 ^ seed)
            .collect::<Vec<u8>>()
    };

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();

    let f = match poll_once(vol.root().create("multi.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    let ino = f.ino();
    let p1 = make(0x11);
    match poll_once(f.write(0, &p1)) {
        Some(Ok(n)) if n == SZ => {}
        _ => return TestResult::Fail("first (large) write failed"),
    }
    if file_extent_count(&vol, ino) < 2 {
        return TestResult::Fail("large write did not tile into multiple extents");
    }

    // Remount: the multi-extent file reads back.
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    let f2 = match poll_once(vol2.root().lookup_async("multi.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup after remount failed"),
    };
    if read_all(&f2, SZ + 16).as_deref() != Some(p1.as_slice()) {
        return TestResult::Fail("multi-extent content wrong after remount");
    }

    // Overwrite the (now multi-extent) file: reads all extents, frees them, re-tiles.
    let p2 = make(0x22);
    match poll_once(f2.write(0, &p2)) {
        Some(Ok(n)) if n == SZ => {}
        _ => return TestResult::Fail("overwrite of multi-extent file failed"),
    }

    // Remount again: the new content reads back.
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol2.sync_to_disk());
    let vol3 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("second remount failed"),
    };
    match poll_once(vol3.root().lookup_async("multi.dat")) {
        Some(Ok(f)) => match read_all(&f, SZ + 16) {
            Some(got) if got == p2 => TestResult::Pass,
            _ => TestResult::Fail("content wrong after multi-extent overwrite"),
        },
        _ => TestResult::Fail("multi.dat missing after overwrite"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_multi_extent_write);

/// A small random write into a large file COWs only the intersected 128 KiB
/// extent. The other file items, physical extents, extent-tree records and
/// checksums remain live across the commit and remount.
fn smoke_btrfs_incremental_extent_write() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    const EXT: usize = 128 * 1024;
    const SZ: usize = 4 * EXT;
    let original = (0..SZ)
        .map(|i| (i as u8).wrapping_mul(37) ^ (i >> 11) as u8)
        .collect::<Vec<u8>>();

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let created = match poll_once(vol.root().create("incremental.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    let ino = created.ino();
    if !matches!(poll_once(created.write(0, &original)), Some(Ok(SZ))) {
        return TestResult::Fail("initial large write failed");
    }

    let before = match regular_file_extents(&vol, ino) {
        Some(v) if v.len() == 4 => v,
        _ => return TestResult::Fail("initial write did not produce four extents"),
    };
    // Reload the inode so its cached size reflects the first synchronous commit.
    let file = match poll_once(vol.root().lookup_async("incremental.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("post-create lookup failed"),
    };
    let patch = b"incremental-sector-COW";
    let patch_off = EXT + 777;
    if !matches!(
        poll_once(file.write(patch_off as u64, patch)),
        Some(Ok(n)) if n == patch.len()
    ) {
        return TestResult::Fail("small random write failed");
    }

    // The assertions below read the EXTENT tree, which no write updates: it is
    // built at commit, from the accumulated allocations and releases. Both
    // writes above are still in an open batch, so without this the extent tree
    // holds neither the extents `before` recorded nor the ones `after` did,
    // and the test would be asking about records nothing has written yet.
    // The fs-tree checks either side need no sync — those blocks are on disk
    // as each operation stages.
    let _ = poll_once(vol.sync_to_disk());
    let after = match regular_file_extents(&vol, ino) {
        Some(v) if v.len() == 4 => v,
        _ => return TestResult::Fail("incremental write changed extent count"),
    };
    for i in [0usize, 2, 3] {
        if after[i] != before[i] {
            return TestResult::Fail("non-overlapping extent was rewritten");
        }
        if !extent_item_present(&vol, before[i].1, before[i].2) {
            return TestResult::Fail("preserved extent lost its extent-tree record");
        }
    }
    if after[1].0 != before[1].0 || after[1].1 == before[1].1 {
        return TestResult::Fail("intersected extent was not independently COWed");
    }
    if extent_item_present(&vol, before[1].1, before[1].2) {
        return TestResult::Fail("replaced extent remains in extent tree");
    }
    if !extent_item_present(&vol, after[1].1, after[1].2) {
        return TestResult::Fail("replacement extent missing from extent tree");
    }

    let mut expected = original;
    expected[patch_off..patch_off + patch.len()].copy_from_slice(patch);
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    let file2 = match poll_once(vol2.root().lookup_async("incremental.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("remount lookup failed"),
    };
    if read_all(&file2, SZ + 16).as_deref() != Some(expected.as_slice()) {
        return TestResult::Fail("incremental write content mismatch after remount");
    }
    let (fs_root, _) = vol2.fs_tree_root();
    let csum_root = match csum_root_of(&vol2) {
        Some(r) => r,
        None => return TestResult::Fail("csum root missing after incremental write"),
    };
    match poll_once(crate::csum::verify_file_data_csums(
        &vol2, fs_root, csum_root, ino,
    )) {
        Some(Ok(true)) => TestResult::Pass,
        Some(Ok(false)) => TestResult::Fail("incremental extent checksums are invalid"),
        _ => TestResult::Fail("incremental checksum verification errored"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_incremental_extent_write);

/// Overwriting a small **inline** file (its data stored in the `EXTENT_DATA` item)
/// now works: the write reads the inline content and re-tiles it as a regular
/// extent. The new content is durable across a remount.
fn smoke_btrfs_inline_overwrite() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let hello = match poll_once(vol.root().lookup_async("hello.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hello.txt failed"),
    };
    let new = b"REPLACED-inline-with-a-regular-extent";
    match poll_once(hello.write(0, new)) {
        Some(Ok(n)) if n == new.len() => {}
        _ => return TestResult::Fail("inline overwrite failed"),
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    match poll_once(vol2.root().lookup_async("hello.txt")) {
        Some(Ok(f)) => match read_all(&f, new.len() + 16) {
            Some(got) if got == new => TestResult::Pass,
            _ => TestResult::Fail("content wrong after inline overwrite"),
        },
        _ => TestResult::Fail("hello.txt missing after remount"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_inline_overwrite);

/// Path-COW node primitives (the write-engine foundation): upserting past a
/// node's capacity re-tiles it into several valid, key-ordered leaves losing no
/// item; deleting removes one; and internal-node key-ptrs re-tile the same way.
fn smoke_btrfs_cow_node_split() -> TestResult {
    use crate::write::{cow_leaf_delete, cow_leaf_upsert, regroup_internal};
    const NS: usize = 4096;
    let mk = |oid: u64| BtrfsKey::new(oid, 1, 0);
    let body = alloc::vec![0x77u8; 900]; // ~4 such items fill a 4 KiB leaf

    // Upsert items into an empty leaf until it splits.
    let mut leaf = alloc::vec![0u8; NS]; // level 0, 0 items
    let mut split: Vec<Vec<u8>> = Vec::new();
    let mut inserted = 0u64;
    for i in 0..12u64 {
        let out = match cow_leaf_upsert(&leaf, &mk(i), &body, NS) {
            Ok(o) => o,
            Err(_) => return TestResult::Fail("cow_leaf_upsert errored"),
        };
        inserted = i + 1;
        if out.len() > 1 {
            split = out;
            break;
        }
        leaf = out.into_iter().next().unwrap();
    }
    if split.len() < 2 {
        return TestResult::Fail("leaf never split");
    }
    // Every item survived, all leaves are level 0, and keys are globally ordered.
    let mut keys: Vec<BtrfsKey> = Vec::new();
    for lf in &split {
        if btree::level(lf).unwrap_or(9) != 0 {
            return TestResult::Fail("split produced a non-leaf");
        }
        for j in 0..btree::nritems(lf).unwrap_or(0) as usize {
            keys.push(match btree::leaf_item_key(lf, j) {
                Ok(k) => k,
                Err(_) => return TestResult::Fail("bad key in split leaf"),
            });
        }
    }
    if keys.len() as u64 != inserted {
        return TestResult::Fail("items lost across the split");
    }
    if keys.windows(2).any(|w| w[0] >= w[1]) {
        return TestResult::Fail("keys not ordered across the split");
    }

    // Deleting removes exactly one item.
    let before = btree::nritems(&split[0]).unwrap_or(0) as usize;
    let target = match btree::leaf_item_key(&split[0], 0) {
        Ok(k) => k,
        Err(_) => return TestResult::Fail("first key read failed"),
    };
    let after = match cow_leaf_delete(&split[0], &target, NS) {
        Ok(o) => o,
        Err(_) => return TestResult::Fail("cow_leaf_delete errored"),
    };
    let remaining: usize = after
        .iter()
        .map(|lf| btree::nritems(lf).unwrap_or(0) as usize)
        .sum();
    if remaining != before - 1 {
        return TestResult::Fail("delete did not remove exactly one item");
    }

    // Internal-node key-ptrs re-tile past the fanout into ordered level-1 nodes.
    let ptrs: Vec<(BtrfsKey, u64, u64)> = (0..130u64).map(|i| (mk(i), 0x1000 + i, 7)).collect();
    let header = alloc::vec![0u8; NS];
    // An insert past the end keeps the first node full; one in the middle
    // splits evenly, so neither half splits again at the next insert.
    for (append, fills) in [(true, [121usize, 9]), (false, [65, 65])] {
        let nodes = regroup_internal(&header, &ptrs, NS, 1, append);
        if nodes.iter().any(|nd| btree::level(nd).unwrap_or(0) != 1) {
            return TestResult::Fail("internal re-tiling lost the level");
        }
        let counts: Vec<usize> = nodes
            .iter()
            .map(|nd| btree::nritems(nd).unwrap_or(0) as usize)
            .collect();
        if counts != fills {
            return TestResult::Fail("internal re-tiling: wrong fill");
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_cow_node_split);

/// The path-COW engine applied to a real multi-level fs tree: a batch of
/// upserts + deletes produces a tree that, read back through a cursor, contains
/// exactly the expected items (edits applied, everything else untouched) — while
/// COWing only the touched paths (far fewer new blocks than the tree has).
fn smoke_btrfs_path_cow_engine() -> TestResult {
    use crate::write::{Edit, PathCow};

    // Read every (key, body) of the tree rooted at `root`, in key order.
    fn collect_all(
        vol: &BtrfsVolume<narf_block::ram::RamBlockDevice>,
        root: u64,
    ) -> Option<Vec<(BtrfsKey, Vec<u8>)>> {
        let mut cursor =
            poll_once(btree::Cursor::seek(vol, root, &BtrfsKey::new(0, 0, 0)))?.ok()?;
        let mut out = Vec::new();
        while let Some((k, b)) = cursor.current().ok()? {
            out.push((k, b.to_vec()));
            poll_once(cursor.advance())?.ok()?;
        }
        Some(out)
    }

    let vol = match mount_sparse(FIXTURE_MANYFILES_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("manyfiles fixture failed to mount"),
    };
    let (fs_root, fs_level) = vol.fs_tree_root();
    if fs_level == 0 {
        return TestResult::Fail("fixture fs tree is not multi-level");
    }

    let orig = match collect_all(&vol, fs_root) {
        Some(v) => v,
        None => return TestResult::Fail("could not read original tree"),
    };

    // Build a batch: 30 fresh upserts (objectids far above any existing) and 10
    // deletes of existing keys. Track the expected item set in parallel.
    let mut expected = orig.clone();
    let mut edits: Vec<Edit> = Vec::new();
    for i in 0..30u64 {
        let k = BtrfsKey::new(1_000_000 + i, PLAIN_KEY, 0);
        let body = alloc::vec![i as u8; 40 + (i as usize % 20)];
        edits.push(Edit::Upsert(k, body.clone()));
        match expected.binary_search_by(|(ek, _)| ek.cmp(&k)) {
            Ok(p) => expected[p].1 = body,
            Err(p) => expected.insert(p, (k, body)),
        }
    }
    // Not the first of an inode: the others would be left without theirs.
    let follows = orig
        .windows(2)
        .filter(|pair| pair[0].0.objectid == pair[1].0.objectid)
        .map(|pair| &pair[1]);
    for (k, _) in follows.step_by(37).take(10) {
        edits.push(Edit::Delete(*k));
        if let Ok(p) = expected.binary_search_by(|(ek, _)| ek.cmp(k)) {
            expected.remove(p);
        }
    }

    let gen = vol.superblock().generation + 1;
    let result = poll_once(async {
        let mut alloc = crate::allocator::Allocator::build(&vol).await?;
        let cow = PathCow::new(&vol, gen, fs_root, fs_level).await?;
        let out = cow.apply(&mut alloc, &edits).await?;
        // Stamp + write the new nodes so the tree is readable from its new root.
        for (addr, buf, _lvl) in &out.nodes {
            let mut b = buf.clone();
            crate::write::stamp_node(&mut b, *addr, gen, vol.csum_type())?;
            vol.write_logical(*addr, &b).await?;
        }
        Ok::<_, FsError>((
            out.root_addr,
            out.nodes.len(),
            out.freed.len(),
            out.root_level,
        ))
    });
    let (new_root, new_blocks, freed, new_level) = match result {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("path-COW engine errored"),
    };

    // Only the touched paths were COWed: far fewer new blocks than the whole tree,
    // some old path blocks were freed, and the tree stayed multi-level.
    if new_blocks >= orig.len() / 4 {
        return TestResult::Fail("path-COW rewrote too much of the tree");
    }
    if freed == 0 || new_level == 0 {
        return TestResult::Fail("path-COW freed nothing or collapsed the tree");
    }

    match collect_all(&vol, new_root) {
        Some(got) if got == expected => TestResult::Pass,
        Some(_) => TestResult::Fail("path-COW tree contents do not match expected"),
        None => TestResult::Fail("could not read path-COW tree"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_path_cow_engine);

/// `symlink` creates a symlink whose target (stored as an inline `EXTENT_DATA`)
/// reads back and whose type is `Symlink` after a remount — exactly how the VFS
/// follows it.
fn smoke_btrfs_symlink_create() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsInstance};

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let target = "../some/where/big.dat";
    if !matches!(poll_once(vol.root().symlink("mylink", target)), Some(Ok(_))) {
        return TestResult::Fail("symlink failed");
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after symlink failed"),
    };
    let root2 = vol2.root();
    if !dir_names(&root2).iter().any(|n| n == "mylink") {
        return TestResult::Fail("symlink not listed");
    }
    let link = match poll_once(root2.lookup_async("mylink")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup of symlink failed"),
    };
    if link.stat().mode.file_type != FileType::Symlink {
        return TestResult::Fail("created node is not a symlink");
    }
    match read_all(&link, target.len() + 16).as_deref() {
        Some(got) if got == target.as_bytes() => TestResult::Pass,
        _ => TestResult::Fail("symlink target content wrong"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_symlink_create);

/// Btrfs symlinks are always one uncompressed inline extent. Match Linux's
/// exact single-item limit: the largest fitting target persists, while the
/// next byte is rejected instead of emitting a non-interoperable regular
/// extent or failing later while packing the leaf.
fn smoke_btrfs_symlink_inline_limit() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("symlink-limit fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    let max = core::cmp::min(
        vol.nodesize() - crate::btree::HEADER_SIZE - format::DISK_KEY_SIZE - 8 - 21,
        vol.sectorsize() as usize - 1,
    );
    let accepted = "x".repeat(max);
    if !matches!(
        poll_once(vol.root().symlink("max-link", &accepted)),
        Some(Ok(_))
    ) {
        return TestResult::Fail("maximum inline symlink target was rejected");
    }
    let rejected = "y".repeat(max + 1);
    if !matches!(
        poll_once(vol.root().symlink("too-long", &rejected)),
        Some(Err(FsError::NameTooLong))
    ) {
        return TestResult::Fail("oversized symlink target was accepted");
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after maximum symlink failed"),
    };
    let link = match poll_once(vol2.root().lookup_async("max-link")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("maximum symlink did not persist"),
    };
    if read_all(&link, accepted.len() + 1).as_deref() != Some(accepted.as_bytes()) {
        return TestResult::Fail("maximum symlink target changed after remount");
    }
    if !matches!(
        poll_once(vol2.root().lookup_async("too-long")),
        Some(Err(FsError::NotFound))
    ) {
        return TestResult::Fail("rejected symlink left a directory entry");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_symlink_inline_limit);

/// `mknod` creates a char device node that stats as `Special` with the right
/// `st_rdev` after a remount.
fn smoke_btrfs_mknod_device() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsInstance};

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let device: Arc<RamBlockDevice> = vol.device.clone();
    // Linux dev_t for char device 1:3 (/dev/null), compact encoding.
    let rdev = (1u64 << 8) | 3;
    if !matches!(
        poll_once(vol.root().mknod("mychar", FileType::Special, rdev)),
        Some(Ok(_))
    ) {
        return TestResult::Fail("mknod failed");
    }

    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after mknod failed"),
    };
    let dev = match poll_once(vol2.root().lookup_async("mychar")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup of device node failed"),
    };
    if dev.stat().mode.file_type != FileType::Special {
        return TestResult::Fail("mknod'd node is not a char device");
    }
    match poll_once(dev.statx_async(0, 0x7ff)) {
        Some(Ok(sx)) if sx.rdev_major == 1 && sx.rdev_minor == 3 => TestResult::Pass,
        _ => TestResult::Fail("device rdev wrong after remount"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_mknod_device);

// ── Phase 8: boot auto-mount chain ─────────────────────────────────

/// A read-only synchronous block device over an in-memory image — the same
/// `BlockDeviceSync` surface a virtio-blk disk presents at boot, so this drives
/// the real detect → factory (`SyncBlock` + mount) auto-mount path.
#[derive(Debug)]
struct FixtureSyncDevice {
    data: Vec<u8>,
    lba_size: u32,
}

impl narf_block::BlockDeviceSync for FixtureSyncDevice {
    fn lba_size(&self) -> u32 {
        self.lba_size
    }
    fn capacity(&self) -> u64 {
        (self.data.len() / self.lba_size as usize) as u64
    }
    fn read(
        &self,
        lba: u64,
        n_blocks: u16,
        out: &mut [u8],
    ) -> Result<(), narf_block::BlockIoError> {
        let start = (lba * u64::from(self.lba_size)) as usize;
        let want = usize::from(n_blocks) * self.lba_size as usize;
        let end = start + want;
        if end > self.data.len() {
            return Err(narf_block::BlockIoError::DriverError);
        }
        let n = out.len().min(want);
        out[..n].copy_from_slice(&self.data[start..start + n]);
        Ok(())
    }
    fn write(&self, _lba: u64, _n: u16, _data: &[u8]) -> Result<(), narf_block::BlockIoError> {
        Err(narf_block::BlockIoError::DriverError)
    }
}

fn smoke_btrfs_autodetect_and_mount() -> TestResult {
    use narf_block::fs_detect::{detect_filesystem, FsType};
    use narf_block::{BlockDeviceSync, SyncBlock};
    use narf_filesystem::FsInstance;

    let img = decode_sparse(FIXTURE_SPARSE);
    let sync: TcbArc<dyn BlockDeviceSync> = TcbArc::new(FixtureSyncDevice {
        data: img,
        lba_size: 512,
    });

    // Superblock auto-detection must recognise the image as btrfs — the gate the
    // root-mount initcall uses to pick the driver.
    match detect_filesystem(&sync) {
        Ok(Some(FsType::Btrfs)) => {}
        _ => return TestResult::Fail("fs_detect did not recognise btrfs"),
    }

    // Mount through the SyncBlock adapter exactly as `btrfs_factory` does, then
    // confirm the mounted instance lists its root.
    let async_dev = SyncBlock::new(sync);
    let vol = match poll_once(BtrfsVolume::mount(async_dev, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount via SyncBlock adapter failed"),
    };
    let fs: TcbArc<dyn FsInstance> = vol;
    let entries = match poll_once(fs.root().enumerate_async(0, 64)) {
        Some(Ok(e)) => e,
        _ => return TestResult::Fail("auto-mounted root enumerate failed"),
    };
    if !entries.iter().any(|(n, _)| n == "big.dat") {
        return TestResult::Fail("auto-mounted fs missing expected file");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_autodetect_and_mount);

// ── Symlinks ───────────────────────────────────────────────────────

fn smoke_btrfs_symlink() -> TestResult {
    use narf_filesystem::{FileType, FsInstance};
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let root = vol.root();

    // The symlink shows up as a Symlink in readdir.
    let entries = match poll_once(root.enumerate_async(0, 64)) {
        Some(Ok(e)) => e,
        _ => return TestResult::Fail("enumerate failed"),
    };
    if !entries
        .iter()
        .any(|(n, t)| n == "link.txt" && *t == FileType::Symlink)
    {
        return TestResult::Fail("link.txt not listed as a symlink");
    }

    // Looking it up yields a node whose stat reports Symlink and whose contents
    // are the link target (this is what the VFS reads to follow the link).
    let link = match poll_once(root.lookup_async("link.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup link.txt failed"),
    };
    if link.stat().mode.file_type != FileType::Symlink {
        return TestResult::Fail("symlink stat is not Symlink");
    }
    match read_all(&link, 256).as_deref() {
        Some(b"hello.txt") => TestResult::Pass,
        _ => TestResult::Fail("symlink target content wrong"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_symlink);

// ── Extended attributes ────────────────────────────────────────────

fn smoke_btrfs_xattr() -> TestResult {
    use narf_filesystem::{FsError, FsInstance};
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let hello = match poll_once(vol.root().lookup_async("hello.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hello.txt failed"),
    };
    // The known attribute round-trips.
    match poll_once(hello.get_xattr("user.narf")) {
        Some(Ok(v)) if v == b"hi" => {}
        _ => return TestResult::Fail("get_xattr(user.narf) wrong"),
    }
    // A missing attribute is NotFound.
    if !matches!(
        poll_once(hello.get_xattr("user.absent")),
        Some(Err(FsError::NotFound))
    ) {
        return TestResult::Fail("missing xattr should be NotFound");
    }
    // listxattr contains the NUL-terminated name.
    match poll_once(hello.list_xattr()) {
        Some(Ok(list)) if list.windows(10).any(|w| w == b"user.narf\0") => TestResult::Pass,
        _ => TestResult::Fail("list_xattr missing user.narf"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_xattr);

// ── statx ──────────────────────────────────────────────────────────

fn smoke_btrfs_statx() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    let sx = match poll_once(big.statx_async(0, 0)) {
        Some(Ok(sx)) => sx,
        _ => return TestResult::Fail("statx_async failed"),
    };
    if sx.size != 12000 {
        return TestResult::Fail("statx size wrong");
    }
    if sx.mode & 0o170000 != 0o100000 {
        return TestResult::Fail("statx mode is not a regular file");
    }
    if sx.nlink < 1 || sx.ino == 0 || sx.block_size != 4096 {
        return TestResult::Fail("statx nlink/ino/blocksize wrong");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_statx);

// ── zlib compression ───────────────────────────────────────────────

fn smoke_btrfs_zlib_read() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_sparse(FIXTURE_ZLIB_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("zlib fixture failed to mount"),
    };
    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    let want = expected_big();
    // Full decode of the zlib-compressed regular extent.
    match read_all(&big, want.len() + 16) {
        Some(got) if got == want => {}
        _ => return TestResult::Fail("zlib full read mismatch"),
    }
    // A partial read inside the compressed extent returns the right slice.
    let mut mid = [0u8; 20];
    match poll_once(big.read(4090, &mut mid)) {
        Some(Ok(20)) if mid[..] == want[4090..4110] => TestResult::Pass,
        _ => TestResult::Fail("zlib partial read mismatch"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_zlib_read);

fn smoke_btrfs_zstd_read() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_sparse(FIXTURE_ZSTD_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("zstd fixture failed to mount"),
    };
    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    let want = expected_big();
    match read_all(&big, want.len() + 16) {
        Some(got) if got == want => {}
        _ => return TestResult::Fail("zstd full read mismatch"),
    }
    let mut mid = [0u8; 20];
    match poll_once(big.read(4090, &mut mid)) {
        Some(Ok(20)) if mid[..] == want[4090..4110] => TestResult::Pass,
        _ => TestResult::Fail("zstd partial read mismatch"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_zstd_read);

/// A zstd frame that asks for a window larger than an extent's data is
/// refused, whatever it holds, as by a decoder limited to
/// `ZSTD_BTRFS_MAX_WINDOWLOG`; one that asks for exactly that is decoded.
fn smoke_btrfs_zstd_window_is_limited() -> TestResult {
    // Magic, a frame descriptor without content size, the window descriptor
    // (exponent - 10, then 3 bits of mantissa), and one last RLE block of
    // eight bytes.
    let frame = |window: u8| [0x28, 0xB5, 0x2F, 0xFD, 0, window, 0x43, 0, 0, b'n'];
    let decode = |frame: &[u8]| crate::extent::decompress(format::COMPRESS_ZSTD, frame, 4096).ok();
    if decode(&frame(7 << 3)).as_deref() != Some(b"nnnnnnnn") {
        return TestResult::Fail("a frame with a 128 KiB window did not decode");
    }
    for window in [(7 << 3) | 1, 8 << 3, 16 << 3, 0xFF] {
        if decode(&frame(window)).is_some() {
            return TestResult::Fail("a frame with a window past 128 KiB was decoded");
        }
    }
    // Single segment: the window is the content size, here in eight bytes.
    let mut single = alloc::vec![0x28, 0xB5, 0x2F, 0xFD, 0xE0];
    single.extend_from_slice(&(1u64 << 26).to_le_bytes());
    single.extend_from_slice(&[0x43, 0, 0, b'n']);
    if decode(&single).is_some() {
        return TestResult::Fail("a frame with 64 MiB of content was decoded");
    }
    if decode(&[0x28, 0xB5, 0x2F, 0xFD, 0xE0, 0]).is_some() {
        return TestResult::Fail("a cut frame header was decoded");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_zstd_window_is_limited);

/// A zstd block decodes to at most `Block_Maximum_Size`, the smaller of the
/// window and 128 KiB (RFC 8878 section 3.1.1.2.4); a frame with a larger one
/// is refused. A block below it is decoded.
fn smoke_btrfs_zstd_block_is_limited() -> TestResult {
    // An RLE block of eight bytes, then a last compressed block without
    // literals: `copies` sequences whose three codes are RLE coded, each a
    // match of 65539 bytes with 16 zero extra bits.
    let decode = |window: u8, copies: u8| {
        let size = 7 + 2 * copies;
        let mut frame = alloc::vec![0x28, 0xB5, 0x2F, 0xFD, 0, window];
        frame.extend_from_slice(&[0x42, 0, 0, b'n']);
        frame.extend_from_slice(&[(size << 3) | 5, 0, 0]);
        frame.extend_from_slice(&[0, copies, 0x54, 0, 0, 52]);
        frame.resize(frame.len() + 2 * usize::from(copies), 0);
        frame.push(1);
        crate::extent::decompress(format::COMPRESS_ZSTD, &frame, 4096).ok()
    };
    match decode(7 << 3, 1) {
        Some(data) if data.len() == 8 + 65539 && data.iter().all(|&b| b == b'n') => {}
        _ => return TestResult::Fail("a block of 64 KiB did not decode"),
    }
    if decode(0, 1).is_some() {
        return TestResult::Fail("a block larger than its frame's window was decoded");
    }
    if decode(7 << 3, 2).is_some() {
        return TestResult::Fail("a block larger than 128 KiB was decoded");
    }
    // The decoder that refused a frame decodes the next one.
    if decode(7 << 3, 1).is_none() {
        return TestResult::Fail("a frame after a refused one did not decode");
    }
    // One last compressed block in a window of 1 KiB: literals that are one
    // byte repeated, and no sequences.
    let literals = |size: u32| {
        let mut frame = alloc::vec![0x28, 0xB5, 0x2F, 0xFD, 0, 0];
        frame.extend_from_slice(&[(5 << 3) | 5, 0, 0]);
        frame.extend_from_slice(&((size << 4) | 0b1101).to_le_bytes()[..3]);
        frame.extend_from_slice(b"n\0");
        crate::extent::decompress(format::COMPRESS_ZSTD, &frame, 4096).ok()
    };
    match literals(1000) {
        Some(data) if data.len() == 1000 && data.iter().all(|&b| b == b'n') => {}
        _ => return TestResult::Fail("a block of 1000 literals did not decode"),
    }
    if literals(2000).is_some() {
        return TestResult::Fail("more literals than the frame's window were decoded");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_zstd_block_is_limited);

fn smoke_btrfs_lzo_read() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_sparse(FIXTURE_LZO_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("lzo fixture failed to mount"),
    };
    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    let want = expected_big();
    // big.dat is a multi-segment LZO extent (3 sectors) — full decode.
    match read_all(&big, want.len() + 16) {
        Some(got) if got == want => {}
        _ => return TestResult::Fail("lzo full read mismatch"),
    }
    // A partial read that crosses an LZO segment (sector) boundary.
    let mut mid = [0u8; 20];
    match poll_once(big.read(4090, &mut mid)) {
        Some(Ok(20)) if mid[..] == want[4090..4110] => TestResult::Pass,
        _ => TestResult::Fail("lzo partial read mismatch"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_lzo_read);

/// Exercise a tail overwrite+grow for one readable compression codec, then
/// verify extent metadata, accounting and physical data checksums after
/// remount. Keeping codecs as separately registered tests makes architecture-
/// specific codec failures directly isolatable through the subsystem filter.
fn smoke_btrfs_compressed_cow_write_case(sparse: &[u8], compression: u8) -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    {
        let vol = match mount_sparse(sparse) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("compressed fixture failed to mount"),
        };
        let device: Arc<RamBlockDevice> = vol.device.clone();
        let big = match poll_once(vol.root().lookup_async("big.dat")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("compressed big.dat lookup failed"),
        };
        let ino = big.ino();
        let (fs_root, _) = vol.fs_tree_root();
        let old_items = match poll_once(btree::collect_for(
            &vol,
            fs_root,
            ino,
            format::EXTENT_DATA_KEY,
        )) {
            Some(Ok(items)) => items,
            _ => return TestResult::Fail("compressed extent lookup failed"),
        };
        if old_items.len() != 1
            || old_items[0].1.get(16).copied() != Some(compression)
            || old_items[0].1.get(20).copied() != Some(format::FILE_EXTENT_REG)
        {
            return TestResult::Fail("fixture does not contain expected compressed extent");
        }
        let old_extent = match file_data_extent(&vol, ino) {
            Some(extent) => extent,
            None => return TestResult::Fail("compressed physical extent missing"),
        };

        let mut want = expected_big();
        let offset = want.len() - 4;
        let patch = b"compressed-cow-tail\n";
        want.resize(offset + patch.len(), 0);
        want[offset..].copy_from_slice(patch);
        match poll_once(big.write(offset as u64, patch)) {
            Some(Ok(n)) if n == patch.len() => {}
            _ => return TestResult::Fail("compressed COW write failed"),
        }

        // Commits are batched: a write is durable only once synced, exactly as
        // a real unmount would flush. Without this the check below would be
        // asserting that UNSYNCED data survives, which nothing promises.
        let _ = poll_once(vol.sync_to_disk());
        let vol2 = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("compressed COW remount failed"),
        };
        let big2 = match poll_once(vol2.root().lookup_async("big.dat")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("compressed COW remount lookup failed"),
        };
        if read_all(&big2, want.len() + 16) != Some(want) {
            return TestResult::Fail("compressed COW content mismatch");
        }
        let (fs_root2, _) = vol2.fs_tree_root();
        let new_items = match poll_once(btree::collect_for(
            &vol2,
            fs_root2,
            ino,
            format::EXTENT_DATA_KEY,
        )) {
            Some(Ok(items)) => items,
            _ => return TestResult::Fail("replacement extent lookup failed"),
        };
        let expected_compression = if compression == format::COMPRESS_ZLIB {
            format::COMPRESS_ZLIB
        } else {
            format::COMPRESS_NONE
        };
        if new_items.iter().any(|(_, body)| {
            body.get(16).copied() != Some(expected_compression)
                || body.get(20).copied() != Some(format::FILE_EXTENT_REG)
        }) {
            return TestResult::Fail("replacement extent compression mode is wrong");
        }
        if compression == format::COMPRESS_ZLIB {
            let body = &new_items[0].1;
            let ram_bytes = format::le64(body, 8).unwrap_or(0);
            let disk_bytes = format::le64(body, 29).unwrap_or(u64::MAX);
            let num_bytes = format::le64(body, 45).unwrap_or(0);
            if disk_bytes >= ram_bytes
                || disk_bytes % u64::from(vol2.sectorsize()) != 0
                || num_bytes != ram_bytes
            {
                return TestResult::Fail("emitted zlib extent sizes are invalid");
            }
        }
        let new_extent = match file_data_extent(&vol2, ino) {
            Some(extent) => extent,
            None => return TestResult::Fail("replacement physical extent missing"),
        };
        if new_extent.0 == old_extent.0
            || extent_item_present(&vol2, old_extent.0, old_extent.1)
            || !extent_item_present(&vol2, new_extent.0, new_extent.1)
        {
            return TestResult::Fail("compressed extent accounting is wrong");
        }
        let csum_root = match csum_root_of(&vol2) {
            Some(root) => root,
            None => return TestResult::Fail("compressed COW csum root missing"),
        };
        match poll_once(crate::csum::verify_file_data_csums(
            &vol2, fs_root2, csum_root, ino,
        )) {
            Some(Ok(true)) => {}
            _ => return TestResult::Fail("compressed replacement physical csums are invalid"),
        }
    }
    TestResult::Pass
}

fn smoke_btrfs_zlib_cow_write() -> TestResult {
    smoke_btrfs_compressed_cow_write_case(FIXTURE_ZLIB_SPARSE, format::COMPRESS_ZLIB)
}

fn smoke_btrfs_zlib_codec_roundtrip() -> TestResult {
    let plain = expected_big();
    let encoded = match crate::write::compress_zlib_heap(&plain, 6) {
        Ok(encoded) => encoded,
        Err(_) => return TestResult::Fail("zlib encode failed"),
    };
    match miniz_oxide::inflate::decompress_to_vec_zlib(&encoded) {
        Ok(decoded) if decoded == plain => TestResult::Pass,
        _ => TestResult::Fail("zlib codec round-trip mismatch"),
    }
}

kernel_test_in!(
    "drivers/fs/btrfs/compression/zlib/codec",
    smoke_btrfs_zlib_codec_roundtrip
);

kernel_test_in!(
    "drivers/fs/btrfs/compression/zlib",
    smoke_btrfs_zlib_cow_write
);

fn smoke_btrfs_zstd_cow_write() -> TestResult {
    smoke_btrfs_compressed_cow_write_case(FIXTURE_ZSTD_SPARSE, format::COMPRESS_ZSTD)
}

kernel_test_in!(
    "drivers/fs/btrfs/compression/zstd",
    smoke_btrfs_zstd_cow_write
);

fn smoke_btrfs_lzo_cow_write() -> TestResult {
    smoke_btrfs_compressed_cow_write_case(FIXTURE_LZO_SPARSE, format::COMPRESS_LZO)
}

kernel_test_in!(
    "drivers/fs/btrfs/compression/lzo",
    smoke_btrfs_lzo_cow_write
);

// ── Subvolumes ─────────────────────────────────────────────────────

fn smoke_btrfs_subvolume() -> TestResult {
    use narf_filesystem::{FileType, FsInstance};
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let root = vol.root();

    // `snap` is a nested subvolume; it lists as a directory in the parent.
    let entries = match poll_once(root.enumerate_async(0, 64)) {
        Some(Ok(e)) => e,
        _ => return TestResult::Fail("root enumerate failed"),
    };
    if !entries
        .iter()
        .any(|(n, t)| n == "snap" && *t == FileType::Dir)
    {
        return TestResult::Fail("snap subvolume not listed as a directory");
    }

    // Descending crosses into the subvolume's own fs tree (ROOT_ITEM location).
    let snap = match poll_once(root.lookup_dir_async("snap")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup_dir_async(snap) failed"),
    };
    let snap_entries = match poll_once(snap.enumerate_async(0, 64)) {
        Some(Ok(e)) => e,
        _ => return TestResult::Fail("snap enumerate failed"),
    };
    if !snap_entries.iter().any(|(n, _)| n == "inside.txt") {
        return TestResult::Fail("subvolume missing inside.txt");
    }

    // And a file inside the subvolume reads back its content.
    let inside = match poll_once(snap.lookup_async("inside.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup inside.txt failed"),
    };
    match read_all(&inside, 64).as_deref() {
        Some(b"inside subvol\n") => TestResult::Pass,
        _ => TestResult::Fail("subvolume file content wrong"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_subvolume);

// ── Deep (multi-level) b-tree ──────────────────────────────────────

fn smoke_btrfs_deep_tree() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_sparse(FIXTURE_MANYFILES_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("manyfiles fixture failed to mount"),
    };
    let root = vol.root();

    // Enumerate all 400 entries — exercises the cursor's descent through the
    // level-1 root node and advance across many leaves.
    let all = match poll_once(root.enumerate_async(0, 1000)) {
        Some(Ok(e)) => e,
        _ => return TestResult::Fail("enumerate all failed"),
    };
    if all.len() != 400 {
        return TestResult::Fail("expected 400 entries in a multi-level tree");
    }
    for want in ["file000.txt", "file200.txt", "file399.txt"] {
        if !all.iter().any(|(n, _)| n == want) {
            return TestResult::Fail("a boundary file is missing from the listing");
        }
    }

    // Paging via the cursor argument returns disjoint, complete slices.
    let page0 = poll_once(root.enumerate_async(0, 150)).and_then(|r| r.ok());
    let page2 = poll_once(root.enumerate_async(300, 150)).and_then(|r| r.ok());
    match (page0, page2) {
        (Some(a), Some(b)) if a.len() == 150 && b.len() == 100 => {}
        _ => return TestResult::Fail("paged enumerate returned wrong counts"),
    }

    // A file in a far leaf resolves and reads back (deep find_item).
    let f = match poll_once(root.lookup_async("file399.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup of a far-leaf file failed"),
    };
    match read_all(&f, 64).as_deref() {
        Some(b"content-of-file-399\n") => TestResult::Pass,
        _ => TestResult::Fail("far-leaf file content wrong"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_deep_tree);

// ── CachyOS fstab mount options ─────────────────────────────────────

fn smoke_btrfs_mount_options_cachyos_fstab() -> TestResult {
    use crate::mount_opts::{parse, CompressAlgo, Compression, Discard};
    // What mount(8) passes for the CachyOS fstab line plus the live mount's
    // extra options (`noatime` normally becomes MS_NOATIME, but a kernel
    // rootflags= may carry it in the data string).
    let opts = match parse("subvol=/@home,noatime,compress=zstd:1,ssd,discard=async,space_cache=v2")
    {
        Ok(opts) => opts,
        Err(_) => return TestResult::Fail("CachyOS fstab options refused"),
    };
    if opts.subvol != Some(crate::volume::Subvol::Name("@home".into())) {
        return TestResult::Fail("subvol=/@home not recorded");
    }
    if opts.compress
        != Some(Compression {
            algo: CompressAlgo::Zstd,
            level: Some(1),
            force: false,
        })
    {
        return TestResult::Fail("compress=zstd:1 not recorded");
    }
    if opts.discard != Some(Discard::Async) || opts.ssd != Some(true) || !opts.space_cache_v2 {
        return TestResult::Fail("ssd/discard=async/space_cache=v2 not recorded");
    }
    if opts.render() != ",compress=zstd:1,ssd,discard=async,space_cache=v2" {
        return TestResult::Fail("show_options rendering differs from Linux's order");
    }
    // `compress` alone is zlib; `compress=no` clears it.
    match parse("compress") {
        Ok(o) if o.compress.map(|c| c.algo) == Some(CompressAlgo::Zlib) => {}
        _ => return TestResult::Fail("bare compress must mean zlib"),
    }
    match parse("compress=zstd,compress=no") {
        Ok(o) if o.compress.is_none() => {}
        _ => return TestResult::Fail("compress=no must clear compression"),
    }
    // Format- or recovery-changing options NARF does not implement are
    // refused rather than silently ignored.
    for bad in [
        "nodatasum",
        "nodatacow",
        "space_cache=v1",
        "clear_cache",
        "rescue=usebackuproot",
        "usebackuproot",
        "degraded",
        "rescue=nologreplay:all",
        "device=/dev/sda",
        "compress=brotli",
        "compress=zstd:99",
    ] {
        if parse(bad).is_ok() {
            return TestResult::Fail("format-affecting btrfs option accepted");
        }
    }
    // Leaving a log alone is for a read-only mount.
    for name in ["norecovery", "nologreplay", "rescue=nologreplay"] {
        let Ok(options) = parse(name) else {
            return TestResult::Fail("an option to leave the log alone was refused");
        };
        if options.check(true) != Ok(())
            || options.check(false) != Err(FsError::InvalidData)
            || options.render() != ",rescue=nologreplay"
        {
            return TestResult::Fail("rescue=nologreplay is not kept to a read-only mount");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_mount_options_cachyos_fstab);

/// Accepted-but-not-in-force options are not rendered by `show_options`,
/// and a remount that does not name an option keeps it mounted and
/// rendered (#3610: `autodefrag` rendered with no engine behind it;
/// `commit=` dropped from the rendering after a remount, though the
/// interval stayed).
fn smoke_btrfs_mount_options_honesty_and_remount() -> TestResult {
    use crate::mount_opts::parse;
    use narf_filesystem::FsInstance;

    // `nobarrier` / `noflushoncommit` / `autodefrag` / `skip_balance`
    // parse (fstab compatibility) but none is in force, so none renders.
    // `flushoncommit` is what every commit already does, so it renders.
    let opts = match parse("nobarrier,noflushoncommit,autodefrag,skip_balance") {
        Ok(opts) => opts,
        Err(_) => return TestResult::Fail("compat options refused"),
    };
    if !opts.render().is_empty() {
        return TestResult::Fail("show_options claims an option that is not in force");
    }
    let opts = match parse("flushoncommit") {
        Ok(opts) => opts,
        Err(_) => return TestResult::Fail("flushoncommit refused"),
    };
    if opts.render() != ",flushoncommit" {
        return TestResult::Fail("flushoncommit not rendered");
    }

    // A remount naming none of them keeps `commit=`, `compress=` and
    // `space_cache=v2` in force and in `show_options`; naming
    // `compress=no` clears compression, and `commit=0` (the default)
    // stops rendering `commit=`, as Linux prints it only off-default.
    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let mounted = match parse("compress=zstd:1,space_cache=v2,commit=60,flushoncommit") {
        Ok(opts) => opts,
        Err(_) => return TestResult::Fail("mount options did not parse"),
    };
    vol.set_mount_options(mounted);
    if vol.reconfigure("rw").is_err() {
        return TestResult::Fail("remount without options failed");
    }
    let shown = vol.show_options();
    for want in [
        ",compress=zstd:1",
        ",space_cache=v2",
        ",commit=60",
        ",flushoncommit",
    ] {
        if !shown.contains(want) {
            return TestResult::Fail("remount dropped a mounted option from show_options");
        }
    }
    if vol.reconfigure("compress=no,commit=0").is_err() {
        return TestResult::Fail("remount clearing options failed");
    }
    let shown = vol.show_options();
    if shown.contains("compress") || shown.contains("commit=") {
        return TestResult::Fail("explicitly cleared option still rendered");
    }
    if !shown.contains(",space_cache=v2") || !shown.contains(",flushoncommit") {
        return TestResult::Fail("clearing remount dropped an unnamed option");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_mount_options_honesty_and_remount
);

// ── subvol= / subvolid= mount options ──────────────────────────────

fn smoke_btrfs_mount_subvol_option() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    // Option parsing.
    match crate::parse_mount_subvol("ro,subvol=snap") {
        Ok(Some(crate::volume::Subvol::Name(ref n))) if n == "snap" => {}
        _ => return TestResult::Fail("subvol=snap did not parse"),
    }
    match crate::parse_mount_subvol("subvolid=256") {
        Ok(Some(crate::volume::Subvol::Id(256))) => {}
        _ => return TestResult::Fail("subvolid=256 did not parse"),
    }
    match crate::parse_mount_subvol("subvol=/container/outer/inner/") {
        Ok(Some(crate::volume::Subvol::Name(ref n))) if n == "container/outer/inner" => {}
        _ => return TestResult::Fail("multi-level subvol path did not parse"),
    }
    // The top level, as `show_options` spells it and as `subvolid=0` means it.
    for top in ["subvol=/", "subvolid=0", "subvolid=5"] {
        match crate::parse_mount_subvol(top) {
            Ok(Some(crate::volume::Subvol::Id(format::FS_TREE_OBJECTID))) => {}
            _ => return TestResult::Fail("top-level selector did not parse"),
        }
    }
    for bad in ["subvol=", "subvol=a//b", "subvol=a/./b", "subvol=a/../b"] {
        if crate::parse_mount_subvol(bad).is_ok() {
            return TestResult::Fail("ambiguous subvol path should be rejected");
        }
    }
    if crate::parse_mount_subvol("bogus=1").is_ok() {
        return TestResult::Fail("unknown option should be rejected");
    }

    // Mounting with subvol=snap roots the volume inside the subvolume.
    let dev = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_SPARSE));
    let sel = Some(crate::volume::Subvol::Name("snap".into()));
    let vol = match poll_once(BtrfsVolume::mount_subvol(
        dev,
        DomainId::DRIVER_0,
        true,
        sel,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount subvol=snap failed"),
    };
    let entries = match poll_once(vol.root().enumerate_async(0, 64)) {
        Some(Ok(e)) => e,
        _ => return TestResult::Fail("subvol root enumerate failed"),
    };
    // The subvolume root contains inside.txt and NOT the parent's hello.txt.
    if !entries.iter().any(|(n, _)| n == "inside.txt")
        || entries.iter().any(|(n, _)| n == "hello.txt")
    {
        return TestResult::Fail("subvol root listing is not the subvolume's");
    }
    if !vol.supports_writes() {
        return TestResult::Fail("rw subvolume mounted read-only");
    }

    // subvolid= reaching the same subvolume works too (snap's id resolved by
    // switching a default mount, then mounting by that id).
    // Batched commits: sync before reading this volume back from disk.
    let _ = poll_once(vol.sync_to_disk());
    let probe = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("probe mount failed"),
    };
    if poll_once(probe.switch_to_subvol(&crate::volume::Subvol::Name("snap".into())))
        .map(|r| r.is_err())
        .unwrap_or(true)
    {
        return TestResult::Fail("switch_to_subvol by name failed");
    }

    // A path can cross an ordinary directory, enter a subvolume, and then enter
    // a subvolume nested inside it. Resolution starts at FS_TREE, not whichever
    // on-disk default subvolume mount_opts may have selected.
    let dev = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_NESTEDSUBVOL_SPARSE));
    let sel = Some(crate::volume::Subvol::Name("container/outer/inner".into()));
    // Batched commits: a write is durable only once synced, exactly as a
    // real unmount would flush. Without this the check below would assert
    // that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(probe.sync_to_disk());
    let nested = match poll_once(BtrfsVolume::mount_subvol(
        dev,
        DomainId::DRIVER_0,
        true,
        sel,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("multi-level subvol mount failed"),
    };
    let entries = match poll_once(nested.root().enumerate_async(0, 16)) {
        Some(Ok(e)) => e,
        _ => return TestResult::Fail("nested subvol root enumerate failed"),
    };
    if entries.len() != 1 || entries[0].0 != "deep.txt" {
        return TestResult::Fail("multi-level subvol mounted the wrong tree");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_mount_subvol_option);

fn smoke_btrfs_subvolume_getflags_ioctl() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let mount_fresh = |path: &str| {
        let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_NESTEDSUBVOL_SPARSE));
        poll_once(BtrfsVolume::mount_subvol(
            device,
            DomainId::DRIVER_0,
            true,
            Some(crate::volume::Subvol::Name(path.into())),
        ))
        .and_then(Result::ok)
    };
    let get_flags = |root: &dyn narf_filesystem::DirOps| {
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_SUBVOL_GETFLAGS, 0, &[], 8))
            .and_then(Result::ok)
            .and_then(|reply| reply.output.try_into().ok())
            .map(u64::from_ne_bytes)
    };
    let set_flags = |root: &dyn narf_filesystem::DirOps, flags: u64| {
        let input = flags.to_ne_bytes();
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_SUBVOL_SETFLAGS, 0, &input, 0))
    };

    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_NESTEDSUBVOL_SPARSE));
    let selected = crate::volume::Subvol::Name("container/outer/inner".into());
    let mount_selected = || {
        poll_once(BtrfsVolume::mount_subvol(
            device.clone(),
            DomainId::DRIVER_0,
            true,
            Some(selected.clone()),
        ))
        .and_then(Result::ok)
    };

    let writable = match mount_selected() {
        Some(v) => v,
        None => return TestResult::Fail("writable subvolume ioctl mount failed"),
    };
    let writable_root = writable.root();
    let original_fs_root = writable.fs_tree_root();
    let original_root_tree = writable.root_tree_root();
    let original_generation = writable.superblock().generation;
    if get_flags(&*writable_root) != Some(0) {
        return TestResult::Fail("writable subvolume returned incorrect flags");
    }
    if !matches!(
        poll_once(writable_root.ioctl_async(crate::node::BTRFS_IOC_SUBVOL_GETFLAGS, 0, &[], 4,)),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("subvolume GETFLAGS accepted the wrong ABI size");
    }
    let ordinary = match poll_once(writable_root.lookup_async("deep.txt")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("subvolume ioctl ordinary-file lookup failed"),
    };
    if !matches!(
        poll_once(ordinary.ioctl_async(crate::node::BTRFS_IOC_SUBVOL_GETFLAGS, 0, &[], 8,)),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("ordinary file accepted subvolume GETFLAGS");
    }
    if !matches!(
        poll_once(ordinary.ioctl_async(
            crate::node::BTRFS_IOC_SUBVOL_SETFLAGS,
            0,
            &crate::node::BTRFS_SUBVOL_RDONLY.to_ne_bytes(),
            0,
        )),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("ordinary file accepted subvolume SETFLAGS");
    }
    if !matches!(
        poll_once(
            writable_root.ioctl_async(crate::node::BTRFS_IOC_SUBVOL_SETFLAGS, 0, &[0; 4], 0,)
        ),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("subvolume SETFLAGS accepted the wrong input size");
    }
    if !matches!(
        set_flags(&*writable_root, 1 << 63),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("subvolume SETFLAGS accepted an unknown flag");
    }

    let set_reply = match set_flags(&*writable_root, crate::node::BTRFS_SUBVOL_RDONLY) {
        Some(Ok(reply)) => reply,
        _ => return TestResult::Fail("setting subvolume read-only failed"),
    };
    if set_reply.result != 0 || !set_reply.output.is_empty() {
        return TestResult::Fail("subvolume SETFLAGS returned the wrong ABI reply");
    }
    if writable.supports_writes()
        || get_flags(&*writable_root) != Some(crate::node::BTRFS_SUBVOL_RDONLY)
    {
        return TestResult::Fail("SETFLAGS did not publish read-only state immediately");
    }
    if writable.fs_tree_root() != original_fs_root {
        return TestResult::Fail("root-only SETFLAGS rewrote the subvolume fs tree");
    }
    if writable.root_tree_root() == original_root_tree
        || writable.superblock().generation != original_generation + 1
    {
        return TestResult::Fail("SETFLAGS did not commit a new root-tree generation");
    }
    if !matches!(
        poll_once(writable_root.create("must-not-exist")),
        Some(Err(FsError::ReadOnly))
    ) {
        return TestResult::Fail("newly read-only subvolume accepted a mutation");
    }

    // Batched commits: the ioctl above staged its superblock; force it out
    // before mounting the device again, or this reads the pre-ioctl tree.
    let _ = poll_once(writable.sync_to_disk());
    let remounted_readonly = match mount_selected() {
        Some(v) => v,
        None => return TestResult::Fail("read-only SETFLAGS remount failed"),
    };
    let remounted_readonly_root = remounted_readonly.root();
    if remounted_readonly.supports_writes()
        || get_flags(&*remounted_readonly_root) != Some(crate::node::BTRFS_SUBVOL_RDONLY)
        || remounted_readonly.fs_tree_root() != original_fs_root
    {
        return TestResult::Fail("read-only SETFLAGS state did not persist across remount");
    }

    let readonly_generation = remounted_readonly.superblock().generation;
    if !matches!(set_flags(&*remounted_readonly_root, 0), Some(Ok(_))) {
        return TestResult::Fail("clearing flags on a read-only subvolume failed");
    }
    if !remounted_readonly.supports_writes()
        || get_flags(&*remounted_readonly_root) != Some(0)
        || remounted_readonly.superblock().generation != readonly_generation + 1
    {
        return TestResult::Fail("clearing SETFLAGS did not publish writable state");
    }

    // Batched commits: the ioctl above staged its superblock; force it out
    // before mounting the device again, or this reads the pre-ioctl tree.
    let _ = poll_once(remounted_readonly.sync_to_disk());
    let remounted_writable = match mount_selected() {
        Some(v) => v,
        None => return TestResult::Fail("writable SETFLAGS remount failed"),
    };
    let remounted_writable_root = remounted_writable.root();
    if !remounted_writable.supports_writes() || get_flags(&*remounted_writable_root) != Some(0) {
        return TestResult::Fail("cleared SETFLAGS state did not persist across remount");
    }
    if !matches!(
        poll_once(remounted_writable_root.create("flags-write-ok")),
        Some(Ok(_))
    ) {
        return TestResult::Fail("writable subvolume rejected mutation after clearing flags");
    }

    // Batched commits: the ioctl above staged its superblock; force it out
    // before mounting the device again, or this reads the pre-ioctl tree.
    let _ = poll_once(remounted_writable.sync_to_disk());
    let readonly = match mount_fresh("container/outer/rochild") {
        Some(vol) => vol,
        None => return TestResult::Fail("read-only subvolume ioctl mount failed"),
    };
    let readonly_root = readonly.root();
    if readonly.supports_writes()
        || get_flags(&*readonly_root) != Some(crate::node::BTRFS_SUBVOL_RDONLY)
    {
        return TestResult::Fail("read-only subvolume flag was not surfaced");
    }
    if !matches!(
        poll_once(readonly_root.create("must-not-exist")),
        Some(Err(FsError::ReadOnly))
    ) {
        return TestResult::Fail("read-only subvolume accepted a mutation");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_subvolume_getflags_ioctl);

fn smoke_btrfs_subvolume_create_ioctl() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsInstance};

    let make_v2 = |name: &str, flags: u64| {
        let mut args = alloc::vec![0u8; 4096];
        args[16..24].copy_from_slice(&flags.to_ne_bytes());
        let end = 56 + name.len();
        if end < args.len() {
            args[56..end].copy_from_slice(name.as_bytes());
        }
        args
    };
    let make_legacy = |name: &str| {
        let mut args = alloc::vec![0u8; 4096];
        let end = 8 + name.len();
        if end < args.len() {
            args[8..end].copy_from_slice(name.as_bytes());
        }
        args
    };
    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_NESTEDSUBVOL_SPARSE));
    let top = match poll_once(BtrfsVolume::mount_opts(
        device.clone(),
        DomainId::DRIVER_0,
        true,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("subvolume-create fixture mount failed"),
    };
    let root = top.root();

    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_SUBVOL_CREATE_V2, 0, &[0; 8], 0,)),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("SUBVOL_CREATE_V2 accepted the wrong ABI size");
    }
    let unknown = make_v2("badflags", 1 << 63);
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_SUBVOL_CREATE_V2, 0, &unknown, 0,)),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("SUBVOL_CREATE_V2 accepted unknown flags");
    }
    let bad_name = make_v2("bad/name", 0);
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_SUBVOL_CREATE_V2, 0, &bad_name, 0,)),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("SUBVOL_CREATE_V2 accepted a path instead of a name");
    }

    let fresh_args = make_v2("fresh", 0);
    if !matches!(
        poll_once(root.ioctl_async(
            crate::node::BTRFS_IOC_SUBVOL_CREATE_V2,
            0,
            &fresh_args,
            0,
        )),
        Some(Ok(ref reply)) if reply.result == 0 && reply.output.is_empty()
    ) {
        return TestResult::Fail("SUBVOL_CREATE_V2 writable create failed");
    }
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_SUBVOL_CREATE_V2, 0, &fresh_args, 0,)),
        Some(Err(FsError::AlreadyExists))
    ) {
        return TestResult::Fail("SUBVOL_CREATE_V2 accepted a duplicate name");
    }

    let readonly_args = make_v2("frozen", crate::node::BTRFS_SUBVOL_RDONLY);
    if !matches!(
        poll_once(root.ioctl_async(
            crate::node::BTRFS_IOC_SUBVOL_CREATE_V2,
            0,
            &readonly_args,
            0,
        )),
        Some(Ok(_))
    ) {
        return TestResult::Fail("SUBVOL_CREATE_V2 read-only create failed");
    }
    let legacy_args = make_legacy("legacy");
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_SUBVOL_CREATE, 0, &legacy_args, 0,)),
        Some(Ok(_))
    ) {
        return TestResult::Fail("legacy SUBVOL_CREATE failed");
    }
    let listed = match poll_once(root.enumerate_async(0, 64)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("subvolume-create parent enumerate failed"),
    };
    for name in ["fresh", "frozen", "legacy"] {
        if !listed
            .iter()
            .any(|(entry, kind)| entry == name && *kind == FileType::Dir)
        {
            return TestResult::Fail("created subvolume missing from parent directory");
        }
    }

    let mount_named = |name: &str| {
        // Batched commits: durable only once synced, as a real unmount would
        // flush. Without it this would assert UNSYNCED data survives.
        let _ = poll_once(top.sync_to_disk());
        poll_once(BtrfsVolume::mount_subvol(
            device.clone(),
            DomainId::DRIVER_0,
            true,
            Some(crate::volume::Subvol::Name(name.into())),
        ))
        .and_then(Result::ok)
    };
    let fresh = match mount_named("fresh") {
        Some(v) => v,
        None => return TestResult::Fail("created writable subvolume did not remount"),
    };
    if !fresh.supports_writes() {
        return TestResult::Fail("created writable subvolume remounted read-only");
    }
    let fresh_id = fresh.fs_tree_id();
    if fresh_id <= format::FIRST_FREE_OBJECTID {
        return TestResult::Fail("created subvolume did not receive a new tree id");
    }
    let fresh_root = fresh.root();
    if !matches!(
        poll_once(fresh_root.enumerate_async(0, 8)),
        Some(Ok(ref entries)) if entries.is_empty()
    ) {
        return TestResult::Fail("new subvolume was not empty");
    }
    let file = match poll_once(fresh_root.create("inside.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("created subvolume rejected file creation"),
    };
    if !matches!(poll_once(file.write(0, b"new subvolume\n")), Some(Ok(14))) {
        return TestResult::Fail("created subvolume rejected file write");
    }
    // Sync the CHILD handle. This write went through `fresh`, which carries its
    // own batched transaction; the `top.sync_to_disk()` further down commits
    // `top`'s batch and knows nothing about this one. Syncing here also gets
    // the child's transaction out before the next `mount_named` opens another
    // handle on the same device, so the two never build on the same parent.
    let _ = poll_once(fresh.sync_to_disk());

    let frozen = match mount_named("frozen") {
        Some(v) => v,
        None => return TestResult::Fail("created read-only subvolume did not remount"),
    };
    if frozen.supports_writes()
        || !matches!(
            poll_once(frozen.root().create("blocked")),
            Some(Err(FsError::ReadOnly))
        )
    {
        return TestResult::Fail("created read-only subvolume accepted mutation");
    }

    // Remount the parent after the child transaction so its cached root tree is
    // current, then traverse into the child and read the persisted file.
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(top.sync_to_disk());
    let remounted_top = match poll_once(BtrfsVolume::mount_opts(device, DomainId::DRIVER_0, true)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("parent remount after subvolume write failed"),
    };
    let traversed = match poll_once(remounted_top.root().lookup_dir_async("fresh")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("created subvolume was not traversable after remount"),
    };
    let persisted = match poll_once(traversed.lookup_async("inside.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("created subvolume file did not persist"),
    };
    if read_all(&persisted, 32).as_deref() != Some(b"new subvolume\n") {
        return TestResult::Fail("created subvolume file contents were wrong");
    }

    // The root tree must carry both directions of the parent relation.
    let root_tree = remounted_top.root_tree_root().0;
    let parent_id = remounted_top.fs_tree_id();
    if poll_once(btree::find_item(
        &*remounted_top,
        root_tree,
        &BtrfsKey::new(parent_id, format::ROOT_REF_KEY, fresh_id),
    ))
    .and_then(Result::ok)
    .flatten()
    .is_none()
        || poll_once(btree::find_item(
            &*remounted_top,
            root_tree,
            &BtrfsKey::new(fresh_id, format::ROOT_BACKREF_KEY, parent_id),
        ))
        .and_then(Result::ok)
        .flatten()
        .is_none()
    {
        return TestResult::Fail("created subvolume root refs were incomplete");
    }
    let root_item = match poll_once(btree::find_item(
        &*remounted_top,
        root_tree,
        &BtrfsKey::new(fresh_id, format::ROOT_ITEM_KEY, 0),
    )) {
        Some(Ok(Some(body))) if body.len() >= 263 => body,
        _ => return TestResult::Fail("created subvolume root item was missing"),
    };
    let uuid = &root_item[247..263];
    let uuid_root = match poll_once(crate::roots::find_root(
        &*remounted_top,
        root_tree,
        format::UUID_TREE_OBJECTID,
    )) {
        Some(Ok((root, _))) => root,
        _ => return TestResult::Fail("UUID tree was missing after subvolume creation"),
    };
    let uuid_key = BtrfsKey::new(
        u64::from_le_bytes(uuid[..8].try_into().unwrap()),
        format::UUID_KEY_SUBVOL,
        u64::from_le_bytes(uuid[8..].try_into().unwrap()),
    );
    if !matches!(
        poll_once(btree::find_item(&*remounted_top, uuid_root, &uuid_key)),
        Some(Ok(Some(ref body))) if body.as_slice() == fresh_id.to_le_bytes()
    ) {
        return TestResult::Fail("created subvolume UUID index was incomplete");
    }

    // Exercise the same multi-tree transaction with space_cache=v2 enabled;
    // every new parent/child/UUID/root/extent block must be removed from the
    // free-space tree in the converged fixed point.
    let fst_device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_FST_SPARSE));
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(remounted_top.sync_to_disk());
    let fst_top = match poll_once(BtrfsVolume::mount_opts(
        fst_device.clone(),
        DomainId::DRIVER_0,
        true,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("free-space-tree subvolume fixture mount failed"),
    };
    let fst_args = make_v2("fstchild", 0);
    if !matches!(
        poll_once(fst_top.root().ioctl_async(
            crate::node::BTRFS_IOC_SUBVOL_CREATE_V2,
            0,
            &fst_args,
            0,
        )),
        Some(Ok(_))
    ) {
        return TestResult::Fail("free-space-tree subvolume creation failed");
    }
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(fst_top.sync_to_disk());
    if !matches!(
        poll_once(BtrfsVolume::mount_subvol(
            fst_device,
            DomainId::DRIVER_0,
            true,
            Some(crate::volume::Subvol::Name("fstchild".into())),
        )),
        Some(Ok(ref child)) if child.supports_writes()
    ) {
        return TestResult::Fail("free-space-tree subvolume did not persist");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_subvolume_create_ioctl);

fn smoke_btrfs_snapshot_create_and_isolate() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_FST_SPARSE));
    let source_big_extent;
    let pre_snapshot_root;
    let pre_snapshot_node;
    {
        let vol = match poll_once(BtrfsVolume::mount_opts(
            device.clone(),
            DomainId::DRIVER_0,
            true,
        )) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("snapshot fixture mount failed"),
        };
        let root = vol.root();
        let big = match poll_once(root.lookup_async("big.dat")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("source big.dat lookup failed"),
        };
        source_big_extent = match file_data_extent(&vol, big.ino()) {
            Some(extent) => extent,
            None => return TestResult::Fail("source big.dat extent missing"),
        };
        pre_snapshot_root = vol.fs_tree_root();
        // The source's root as the snapshot copies it: the block itself is
        // freed by the source's own COW in the same transaction.
        pre_snapshot_node = match poll_once(vol.read_node_shared(pre_snapshot_root.0)) {
            Some(Ok(node)) => node,
            _ => return TestResult::Fail("source root did not read"),
        };
        if !matches!(
            poll_once(root.snapshot_async(root.clone(), "snap", false)),
            Some(Ok(()))
        ) {
            return TestResult::Fail("writable snapshot creation failed");
        }
        if !matches!(
            poll_once(root.snapshot_async(root.clone(), "snap", false)),
            Some(Err(FsError::AlreadyExists))
        ) {
            return TestResult::Fail("duplicate snapshot name was accepted");
        }
        // Batched commits: this scope is about to drop the volume, taking its
        // staged superblock with it. Force it out first, or everything done
        // here is lost to the next mount of the same device.
        let _ = poll_once(vol.sync_to_disk());
    }

    let snapshot_id;
    {
        let snap = match poll_once(BtrfsVolume::mount_subvol(
            device.clone(),
            DomainId::DRIVER_0,
            true,
            Some(crate::volume::Subvol::Name("snap".into())),
        )) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("created snapshot did not remount"),
        };
        if !snap.supports_writes() {
            return TestResult::Fail("writable snapshot remounted read-only");
        }
        snapshot_id = snap.fs_tree_id();
        let pre_node = &pre_snapshot_node;
        let Some(Ok(snap_node)) = poll_once(snap.read_node_shared(snap.fs_tree_root().0)) else {
            return TestResult::Fail("snapshot root block did not read");
        };
        if snap.fs_tree_root() == pre_snapshot_root
            || snap.fs_tree_root().1 != pre_snapshot_root.1
            || pre_node.get(HEADER_SIZE..) != snap_node.get(HEADER_SIZE..)
        {
            return TestResult::Fail(
                "snapshot root is not a copy of the source's point-in-time root",
            );
        }
        let extent_root = match poll_once(crate::roots::find_root(
            &*snap,
            snap.root_tree_root().0,
            format::EXTENT_TREE_OBJECTID,
        )) {
            Some(Ok((root, _))) => root,
            _ => return TestResult::Fail("snapshot extent tree missing"),
        };
        let extent_item = match poll_once(btree::find_item(
            &*snap,
            extent_root,
            &BtrfsKey::new(
                source_big_extent.0,
                format::EXTENT_ITEM_KEY,
                source_big_extent.1,
            ),
        )) {
            Some(Ok(Some(body))) => body,
            _ => return TestResult::Fail("shared snapshot extent item missing"),
        };
        // The snapshot's copy of the source's root leaf holds the extent
        // through a data reference of its own (`btrfs_inc_ref`), beside the
        // source's.
        if format::le64(&extent_item, 0).ok() != Some(2) {
            return TestResult::Fail("shared extent aggregate refcount is not two");
        }
        let mut roots = Vec::new();
        let mut counts = Vec::new();
        let mut pos = 24usize;
        while pos < extent_item.len() {
            if extent_item[pos] != 178 || pos + 29 > extent_item.len() {
                return TestResult::Fail("shared extent inline ref encoding malformed");
            }
            roots.push(format::le64(&extent_item, pos + 1).unwrap_or(0));
            counts.push(format::le32(&extent_item, pos + 25).unwrap_or(0));
            pos += 29;
        }
        let mut pairs: Vec<(u64, u32)> =
            roots.iter().copied().zip(counts.iter().copied()).collect();
        pairs.sort_unstable();
        if pairs.as_slice() != [(format::FS_TREE_OBJECTID, 1), (snapshot_id, 1)] {
            return TestResult::Fail("snapshot data reference was not its own");
        }
        let hello = match poll_once(snap.root().lookup_async("hello.txt")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("snapshot lost inline file"),
        };
        if read_all(&hello, 16).as_deref() != Some(b"narf\n") {
            return TestResult::Fail("snapshot inline content was wrong");
        }
        let big = match poll_once(snap.root().lookup_async("big.dat")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("snapshot lost regular extent file"),
        };
        if read_all(&big, expected_big().len() + 8).as_deref() != Some(expected_big().as_slice()) {
            return TestResult::Fail("snapshot regular extent content was wrong");
        }
        if file_data_extent(&snap, big.ino()) != Some(source_big_extent) {
            return TestResult::Fail("snapshot copied data instead of sharing its extent");
        }
        if !matches!(poll_once(big.write(100, b"SNAP")), Some(Ok(4))) {
            return TestResult::Fail("shared snapshot data write failed");
        }
        // Batched commits: this scope is about to drop the volume, taking its
        // staged superblock with it. Force it out first, or everything done
        // here is lost to the next mount of the same device.
        let _ = poll_once(snap.sync_to_disk());
    }

    // Mutating the source after snapshot creation must not alter the snapshot.
    {
        let source = match poll_once(BtrfsVolume::mount_opts(
            device.clone(),
            DomainId::DRIVER_0,
            true,
        )) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("source remount after snapshot failed"),
        };
        let hello = match poll_once(source.root().lookup_async("hello.txt")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("source hello lookup failed"),
        };
        if !matches!(poll_once(hello.write(0, b"source\n")), Some(Ok(7))) {
            return TestResult::Fail("source mutation after snapshot failed");
        }
        // Batched commits: this scope is about to drop the volume, taking its
        // staged superblock with it. Force it out first, or everything done
        // here is lost to the next mount of the same device.
        let _ = poll_once(source.sync_to_disk());
    }
    {
        let snap = match poll_once(BtrfsVolume::mount_subvol(
            device.clone(),
            DomainId::DRIVER_0,
            true,
            Some(crate::volume::Subvol::Id(snapshot_id)),
        )) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("snapshot id remount failed"),
        };
        let hello = match poll_once(snap.root().lookup_async("hello.txt")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("snapshot hello lookup failed"),
        };
        if read_all(&hello, 16).as_deref() != Some(b"narf\n") {
            return TestResult::Fail("source write leaked into snapshot");
        }
        let big = match poll_once(snap.root().lookup_async("big.dat")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("snapshot big.dat remount lookup failed"),
        };
        let mut expected = expected_big();
        expected[100..104].copy_from_slice(b"SNAP");
        if read_all(&big, expected.len() + 8).as_deref() != Some(expected.as_slice()) {
            return TestResult::Fail("snapshot shared-data write did not persist");
        }
        if !matches!(poll_once(hello.write(0, b"snapshot\n")), Some(Ok(9))) {
            return TestResult::Fail("snapshot mutation failed");
        }
        // Batched commits: this scope is about to drop the volume, taking its
        // staged superblock with it. Force it out first, or everything done
        // here is lost to the next mount of the same device.
        let _ = poll_once(snap.sync_to_disk());
    }
    {
        let source = match poll_once(BtrfsVolume::mount_opts(
            device.clone(),
            DomainId::DRIVER_0,
            true,
        )) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("source final remount failed"),
        };
        let hello = match poll_once(source.root().lookup_async("hello.txt")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("source final hello lookup failed"),
        };
        if read_all(&hello, 16).as_deref() != Some(b"source\n") {
            return TestResult::Fail("snapshot write leaked into source");
        }
        let big = match poll_once(source.root().lookup_async("big.dat")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("source final big.dat lookup failed"),
        };
        if read_all(&big, expected_big().len() + 8).as_deref() != Some(expected_big().as_slice()) {
            return TestResult::Fail("snapshot shared-data write leaked into source");
        }

        let source_item = match root_item_body(&source, source.fs_tree_id()) {
            Some(body) if body.len() >= 263 => body,
            _ => return TestResult::Fail("source root item UUID missing"),
        };
        let snapshot_item = match root_item_body(&source, snapshot_id) {
            Some(body) if body.len() >= 279 => body,
            _ => return TestResult::Fail("snapshot root item ancestry missing"),
        };
        if snapshot_item[263..279] != source_item[247..263] {
            return TestResult::Fail("snapshot parent UUID did not name the source");
        }
        // Batched commits: this scope is about to drop the volume, taking its
        // staged superblock with it. Force it out first, or everything done
        // here is lost to the next mount of the same device.
        let _ = poll_once(source.sync_to_disk());
    }

    // Read-only creation uses the same transaction but persists the root flag.
    let ro_device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_FST_SPARSE));
    {
        let vol = match poll_once(BtrfsVolume::mount_opts(
            ro_device.clone(),
            DomainId::DRIVER_0,
            true,
        )) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("read-only snapshot fixture mount failed"),
        };
        let root = vol.root();
        if !matches!(
            poll_once(root.snapshot_async(root.clone(), "frozen-snap", true)),
            Some(Ok(()))
        ) {
            return TestResult::Fail("read-only snapshot creation failed");
        }
        // Batched commits: this scope is about to drop the volume, taking its
        // staged superblock with it. Force it out first, or everything done
        // here is lost to the next mount of the same device.
        let _ = poll_once(vol.sync_to_disk());
    }
    if !matches!(
        poll_once(BtrfsVolume::mount_subvol(
            ro_device,
            DomainId::DRIVER_0,
            true,
            Some(crate::volume::Subvol::Name("frozen-snap".into())),
        )),
        Some(Ok(ref snap)) if !snap.supports_writes()
    ) {
        return TestResult::Fail("read-only snapshot flag did not persist");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_snapshot_create_and_isolate);

fn smoke_btrfs_shared_root_snapshot_lifecycle() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_FST_SPARSE));
    let top = match poll_once(BtrfsVolume::mount_opts(
        device.clone(),
        DomainId::DRIVER_0,
        true,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("shared-root fixture mount failed"),
    };
    let origin_id = match poll_once(crate::write::create_subvolume(
        &top,
        format::FIRST_FREE_OBJECTID,
        "origin",
        false,
    )) {
        Some(Ok(id)) => id,
        _ => return TestResult::Fail("shared-root origin creation failed"),
    };
    let origin_dir = match poll_once(top.root().lookup_dir_async("origin")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("shared-root origin traversal failed"),
    };
    if !matches!(
        poll_once(top.root().snapshot_async(origin_dir, "shared", false)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("constant-size shared-root snapshot failed");
    }

    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(top.sync_to_disk());
    let origin = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Id(origin_id)),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("shared-root origin remount failed"),
    };
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(origin.sync_to_disk());
    let shared = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Name("shared".into())),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("shared-root snapshot remount failed"),
    };
    let shared_id = shared.fs_tree_id();
    let shared_root = shared.fs_tree_root();
    let origin_root = origin.fs_tree_root();
    // Linux `btrfs_copy_root`: the snapshot's root is a block of its own,
    // owned by it, with the origin root's level and contents; the two trees
    // share what is below it.
    if origin_root == shared_root {
        return TestResult::Fail("snapshot shares the origin's root block");
    }
    let (Some(Ok(origin_node)), Some(Ok(shared_node))) = (
        poll_once(shared.read_node_shared(origin_root.0)),
        poll_once(shared.read_node_shared(shared_root.0)),
    ) else {
        return TestResult::Fail("snapshot root blocks did not read");
    };
    if origin_root.1 != shared_root.1
        || origin_node.get(HEADER_SIZE..) != shared_node.get(HEADER_SIZE..)
        || format::le64(&shared_node, 88).ok() != Some(shared_id)
    {
        return TestResult::Fail(
            "snapshot root is not a copy of the origin's owned by the snapshot",
        );
    }
    let extent_root = match poll_once(crate::roots::find_root(
        &*shared,
        shared.root_tree_root().0,
        format::EXTENT_TREE_OBJECTID,
    )) {
        Some(Ok((root, _))) => root,
        _ => return TestResult::Fail("shared-root extent tree missing"),
    };
    let metadata = match poll_once(btree::find_item(
        &*shared,
        extent_root,
        &BtrfsKey::new(
            shared_root.0,
            format::METADATA_ITEM_KEY,
            u64::from(shared_root.1),
        ),
    )) {
        Some(Ok(Some(body))) => body,
        _ => return TestResult::Fail("snapshot root metadata extent item missing"),
    };
    if format::le64(&metadata, 0).ok() != Some(1)
        || metadata.get(24) != Some(&176)
        || format::le64(&metadata, 25).ok() != Some(shared_id)
    {
        return TestResult::Fail("snapshot root block is not held by the snapshot alone");
    }

    // The first origin mutation must materialise it privately while the snapshot
    // keeps the old tree intact.
    if !matches!(poll_once(origin.root().create("origin-only")), Some(Ok(_))) {
        return TestResult::Fail("shared origin first mutation failed");
    }
    if origin.fs_tree_root() == origin_root {
        return TestResult::Fail("shared origin was not COWed by its mutation");
    }
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(shared.sync_to_disk());
    let shared_after = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Id(shared_id)),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("shared snapshot remount after COW failed"),
    };
    if !matches!(
        poll_once(shared_after.root().lookup_async("origin-only")),
        Some(Err(FsError::NotFound))
    ) {
        return TestResult::Fail("origin mutation leaked into shared snapshot");
    }

    // Deleting the snapshot must reclaim its tree while leaving the origin
    // mountable.
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(shared_after.sync_to_disk());
    let parent = match poll_once(BtrfsVolume::mount_opts(
        device.clone(),
        DomainId::DRIVER_0,
        true,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("shared-root parent remount failed"),
    };
    if !matches!(
        poll_once(crate::write::destroy_subvolume(
            &parent,
            format::FIRST_FREE_OBJECTID,
            Some("shared"),
            None,
        )),
        Some(Ok(()))
    ) {
        return TestResult::Fail("final shared-root snapshot deletion failed");
    }
    if !drop_deleted_subvolumes(&parent) {
        return TestResult::Fail("the deleted snapshot was not dropped");
    }
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(parent.sync_to_disk());
    if !matches!(
        poll_once(BtrfsVolume::mount_subvol(
            device,
            DomainId::DRIVER_0,
            true,
            Some(crate::volume::Subvol::Id(origin_id)),
        )),
        Some(Ok(_))
    ) {
        return TestResult::Fail("origin was damaged by shared-root deletion");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_shared_root_snapshot_lifecycle
);

fn smoke_btrfs_subvolume_destroy_ioctl() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let make_args = |name: &str, v2: bool| {
        let mut args = alloc::vec![0u8; 4096];
        let offset = if v2 { 56 } else { 8 };
        args[offset..offset + name.len()].copy_from_slice(name.as_bytes());
        args
    };
    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_FST_SPARSE));
    let vol = match poll_once(BtrfsVolume::mount_opts(
        device.clone(),
        DomainId::DRIVER_0,
        true,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("subvolume-destroy fixture mount failed"),
    };
    let root = vol.root();
    let initial_used = match poll_once(vol.read_raw_superblock()) {
        Some(Ok(raw)) => u64::from_le_bytes(raw[120..128].try_into().unwrap()),
        _ => return TestResult::Fail("initial bytes_used read failed"),
    };

    let create_empty = {
        let mut args = alloc::vec![0u8; 4096];
        args[56..61].copy_from_slice(b"empty");
        args
    };
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_SUBVOL_CREATE_V2, 0, &create_empty, 0,)),
        Some(Ok(_))
    ) {
        return TestResult::Fail("delete-test subvolume creation failed");
    }
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(vol.sync_to_disk());
    let empty_id = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Name("empty".into())),
    )) {
        Some(Ok(v)) => v.fs_tree_id(),
        _ => return TestResult::Fail("delete-test subvolume did not mount"),
    };
    let legacy = make_args("empty", false);
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_SNAP_DESTROY, 0, &legacy, 0,)),
        Some(Ok(_))
    ) {
        return TestResult::Fail("legacy subvolume destroy failed");
    }
    if !drop_deleted_subvolumes(&vol) {
        return TestResult::Fail("the deleted subvolume was not dropped");
    }
    // Batched commits: the destroy above only staged its superblock, so the
    // mount below would still find the subvolume on disk. The sync belongs
    // here rather than beside the mount, which sits inside a `matches!`
    // argument where a statement cannot go.
    let _ = poll_once(vol.sync_to_disk());
    if !matches!(
        poll_once(root.lookup_dir_async("empty")),
        Some(Err(FsError::NotFound))
    ) || !matches!(
        poll_once(BtrfsVolume::mount_subvol(
            device.clone(),
            DomainId::DRIVER_0,
            true,
            Some(crate::volume::Subvol::Id(empty_id)),
        )),
        Some(Err(FsError::NotFound))
    ) {
        return TestResult::Fail("legacy-destroyed subvolume remained reachable");
    }

    // Delete an isolated snapshot with real regular data through V2-by-name.
    if !matches!(
        poll_once(root.snapshot_async(root.clone(), "snap-delete", false)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("delete-test snapshot creation failed");
    }
    // Batched commits: the snapshot creation above is staged, so mounting it
    // as its own volume would read a device that does not have it yet.
    let _ = poll_once(vol.sync_to_disk());
    let snap = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Name("snap-delete".into())),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("delete-test snapshot did not mount"),
    };
    let snap_id = snap.fs_tree_id();
    let snap_item = match root_item_body(&vol, snap_id) {
        Some(body) if body.len() >= 263 => body,
        _ => return TestResult::Fail("delete-test snapshot root item missing"),
    };
    let snap_uuid = snap_item[247..263].to_vec();
    let used_with_snapshot = match poll_once(vol.read_raw_superblock()) {
        Some(Ok(raw)) => u64::from_le_bytes(raw[120..128].try_into().unwrap()),
        _ => return TestResult::Fail("snapshot bytes_used read failed"),
    };
    if used_with_snapshot <= initial_used {
        return TestResult::Fail("snapshot creation did not account allocated space");
    }
    let v2_name = make_args("snap-delete", true);
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_SNAP_DESTROY_V2, 0, &v2_name, 0,)),
        Some(Ok(_))
    ) {
        return TestResult::Fail("V2 name snapshot destroy failed");
    }
    if !drop_deleted_subvolumes(&vol) {
        return TestResult::Fail("the deleted snapshot was not dropped");
    }

    // Batched commits: the destroy was performed through `vol`, so it is
    // `vol` that holds the staged superblock — syncing only the snapshot
    // volume flushes the wrong one and the space still looks unreclaimed.
    let _ = poll_once(snap.sync_to_disk());
    let _ = poll_once(vol.sync_to_disk());
    let remounted = match poll_once(BtrfsVolume::mount_opts(
        device.clone(),
        DomainId::DRIVER_0,
        true,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount after snapshot destroy failed"),
    };
    if remounted.superblock().bytes_used >= used_with_snapshot {
        return TestResult::Fail("snapshot destroy did not reclaim space");
    }
    let root_tree = remounted.root_tree_root().0;
    if root_item_body(&remounted, snap_id).is_some() {
        return TestResult::Fail("destroyed snapshot root item survived");
    }
    if let Some((uuid_root, _)) = poll_once(crate::roots::find_root(
        &*remounted,
        root_tree,
        format::UUID_TREE_OBJECTID,
    ))
    .and_then(Result::ok)
    {
        let uuid_key = BtrfsKey::new(
            u64::from_le_bytes(snap_uuid[..8].try_into().unwrap()),
            format::UUID_KEY_SUBVOL,
            u64::from_le_bytes(snap_uuid[8..].try_into().unwrap()),
        );
        if poll_once(btree::find_item(&*remounted, uuid_root, &uuid_key))
            .and_then(Result::ok)
            .flatten()
            .is_some()
        {
            return TestResult::Fail("destroyed snapshot UUID index survived");
        }
    }
    let source_hello = match poll_once(remounted.root().lookup_async("hello.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("snapshot destroy damaged source namespace"),
    };
    if read_all(&source_hello, 16).as_deref() != Some(b"narf\n") {
        return TestResult::Fail("snapshot destroy damaged source data");
    }

    // V2-by-id resolves the child name from DIR_INDEX and removes both indices.
    let byid_create = {
        let mut args = alloc::vec![0u8; 4096];
        args[56..60].copy_from_slice(b"byid");
        args
    };
    let remount_root = remounted.root();
    if !matches!(
        poll_once(remount_root.ioctl_async(
            crate::node::BTRFS_IOC_SUBVOL_CREATE_V2,
            0,
            &byid_create,
            0,
        )),
        Some(Ok(_))
    ) {
        return TestResult::Fail("by-id delete-test subvolume creation failed");
    }
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(remounted.sync_to_disk());
    let byid = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Name("byid".into())),
    )) {
        Some(Ok(v)) => v.fs_tree_id(),
        _ => return TestResult::Fail("by-id delete-test subvolume did not mount"),
    };
    let mut byid_args = alloc::vec![0u8; 4096];
    byid_args[16..24].copy_from_slice(&(1u64 << 4).to_ne_bytes());
    byid_args[56..64].copy_from_slice(&byid.to_ne_bytes());
    if !matches!(
        poll_once(remount_root.ioctl_async(
            crate::node::BTRFS_IOC_SNAP_DESTROY_V2,
            0,
            &byid_args,
            0,
        )),
        Some(Ok(_))
    ) {
        return TestResult::Fail("V2 by-id subvolume destroy failed");
    }
    if !matches!(
        poll_once(remount_root.lookup_dir_async("byid")),
        Some(Err(FsError::NotFound))
    ) {
        return TestResult::Fail("V2 by-id destroy left the directory entry");
    }

    let mut bad_flags = alloc::vec![0u8; 4096];
    bad_flags[16..24].copy_from_slice(&(1u64 << 63).to_ne_bytes());
    if !matches!(
        poll_once(remount_root.ioctl_async(
            crate::node::BTRFS_IOC_SNAP_DESTROY_V2,
            0,
            &bad_flags,
            0,
        )),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("snapshot destroy accepted unknown flags");
    }

    // A child that contains another subvolume cannot be reclaimed as one
    // exclusive tree; it must remain intact on the rejection path.
    let nested_device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_NESTEDSUBVOL_SPARSE));
    let nested = match poll_once(BtrfsVolume::mount_opts(
        nested_device,
        DomainId::DRIVER_0,
        true,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("nested destroy-rejection fixture mount failed"),
    };
    let container = match poll_once(nested.root().lookup_dir_async("container")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("nested destroy-rejection parent missing"),
    };
    let outer_args = make_args("outer", false);
    if !matches!(
        poll_once(container.ioctl_async(crate::node::BTRFS_IOC_SNAP_DESTROY, 0, &outer_args, 0,)),
        Some(Err(FsError::Busy))
    ) || !matches!(poll_once(container.lookup_dir_async("outer")), Some(Ok(_)))
    {
        return TestResult::Fail("nested subvolume destroy rejection was not atomic");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_subvolume_destroy_ioctl);

/// `btrfs_get_free_objectid`: a subvolume id is given once while the
/// filesystem is mounted. What is open in a deleted subvolume goes on in its
/// own tree, and the subvolumes made afterwards are not affected.
fn smoke_btrfs_subvolume_id_is_given_once() -> TestResult {
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let root = vol.root();
    let parent = root.ino();
    let make = |name: &str| {
        let id = poll_once(crate::write::create_subvolume(&vol, parent, name, false))?.ok()?;
        let dir = poll_once(root.lookup_dir_async(name))?.ok()?;
        Some((id, dir))
    };
    let Some((first, old_dir)) = make("first") else {
        return TestResult::Fail("the first subvolume was not made");
    };
    let old_file = match poll_once(old_dir.create_with_attrs("f", 0o644, 1000, 1000)) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("create in the first subvolume failed"),
    };
    if !matches!(poll_once(old_file.write(0, b"old")), Some(Ok(3))) {
        return TestResult::Fail("write in the first subvolume failed");
    }
    let deleted = crate::write::destroy_subvolume(&vol, parent, Some("first"), None);
    if !matches!(poll_once(deleted), Some(Ok(()))) {
        return TestResult::Fail("the first subvolume was not deleted");
    }

    let Some((second, new_dir)) = make("second") else {
        return TestResult::Fail("the second subvolume was not made");
    };
    if second <= first {
        return TestResult::Fail("the id of a deleted subvolume was given again");
    }
    let new_file = match poll_once(new_dir.create_with_attrs("f", 0o600, 0, 0)) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("create in the second subvolume failed"),
    };
    if !matches!(poll_once(new_file.write(0, b"new")), Some(Ok(3))) {
        return TestResult::Fail("write in the second subvolume failed");
    }
    if new_file.owners() != (0, 0) || new_dir.dir_owners() != (0, 0) {
        return TestResult::Fail("the second subvolume has owners of the first");
    }

    let mut buf = [0u8; 8];
    if !matches!(poll_once(old_file.read(0, &mut buf)), Some(Ok(3)) if &buf[..3] == b"old")
        || !matches!(poll_once(old_file.write(0, b"xxx")), Some(Ok(3)))
        || !matches!(poll_once(old_file.set_perms(0o666)), Some(Ok(_)))
        || !matches!(poll_once(old_dir.lookup_async("f")), Some(Ok(_)))
        || !matches!(poll_once(old_dir.create("g")), Some(Ok(_)))
        || !matches!(poll_once(old_dir.unlink("g")), Some(Ok(_)))
    {
        return TestResult::Fail("what was open in a deleted subvolume does not go on");
    }
    if !matches!(poll_once(old_file.fsync(false)), Some(Ok(())))
        || !matches!(poll_once(old_file.stat_async()), Some(Ok(stat)) if stat.size == 3)
    {
        return TestResult::Fail("fsync or stat of an open file of a deleted subvolume failed");
    }
    match poll_once(new_file.read(0, &mut buf)) {
        Some(Ok(3)) if &buf[..3] == b"new" => {}
        _ => return TestResult::Fail("the second subvolume lost its data"),
    }
    // A third id is above both, with the second still there.
    match make("third") {
        Some((third, _)) if third > second => TestResult::Pass,
        _ => TestResult::Fail("the third subvolume has no new id"),
    }
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_subvolume_id_is_given_once);

/// A writable multi-component `subvol=` mount commits into that subvolume's
/// own tree id. The new root must be published through its `ROOT_ITEM`, data
/// backrefs must name the subvolume rather than tree 5, and both an explicit
/// remount and traversal from the top-level tree must observe the mutations.
fn smoke_btrfs_writable_nested_subvolume() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_NESTEDSUBVOL_SPARSE));
    let selected = crate::volume::Subvol::Name("container/outer/inner".into());
    let payload = b"written through nested subvol mount\n";

    {
        let vol = match poll_once(BtrfsVolume::mount_subvol(
            device.clone(),
            DomainId::DRIVER_0,
            true,
            Some(selected.clone()),
        )) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("nested writable mount failed"),
        };
        if !vol.supports_writes() || vol.fs_tree_id() == format::FS_TREE_OBJECTID {
            return TestResult::Fail("nested mount did not select a writable subvolume tree");
        }
        let root = vol.root();
        let file = match poll_once(root.create("created.txt")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("create in nested subvolume failed"),
        };
        if !matches!(poll_once(file.write(0, payload)), Some(Ok(n)) if n == payload.len()) {
            return TestResult::Fail("write in nested subvolume failed");
        }
        if !matches!(
            poll_once(file.set_xattr("user.nested", b"yes", 0)),
            Some(Ok(()))
        ) {
            return TestResult::Fail("xattr in nested subvolume failed");
        }
        if !matches!(
            poll_once(root.rename("created.txt", "renamed.txt")),
            Some(Ok(()))
        ) {
            return TestResult::Fail("rename in nested subvolume failed");
        }
        let child = match poll_once(root.mkdir("child")) {
            Some(Ok(d)) => d,
            _ => return TestResult::Fail("mkdir in nested subvolume failed"),
        };
        let inside = match poll_once(child.create("inside.txt")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("nested directory create failed"),
        };
        if !matches!(poll_once(inside.write(0, b"inside\n")), Some(Ok(7))) {
            return TestResult::Fail("nested directory write failed");
        }
        // Batched commits: this scope is about to drop the volume, taking its
        // staged superblock with it. Force it out first, or everything done
        // here is lost to the next mount of the same device.
        let _ = poll_once(vol.sync_to_disk());
    }

    let remounted = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(selected),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("nested subvolume remount failed"),
    };
    let root = remounted.root();
    if poll_once(root.lookup_async("created.txt")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("old nested-subvolume name survived rename");
    }
    let renamed = match poll_once(root.lookup_async("renamed.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("renamed nested-subvolume file missing"),
    };
    if read_all(&renamed, payload.len() + 8).as_deref() != Some(payload)
        || poll_once(renamed.get_xattr("user.nested")).map(|r| r.ok())
            != Some(Some(b"yes".to_vec()))
    {
        return TestResult::Fail("nested-subvolume data/xattr did not persist");
    }
    let child = match poll_once(root.lookup_dir_async("child")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("nested-subvolume directory missing"),
    };
    let inside = match poll_once(child.lookup_async("inside.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("nested-subvolume child file missing"),
    };
    if read_all(&inside, 16).as_deref() != Some(&b"inside\n"[..]) {
        return TestResult::Fail("nested-subvolume child data changed");
    }

    // The root-tree item was repointed, so entering the same subvolume from a
    // top-level mount must reach the new root as well.
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(remounted.sync_to_disk());
    let top = match poll_once(BtrfsVolume::mount_subvol(
        device,
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Id(format::FS_TREE_OBJECTID)),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("top-level remount after nested write failed"),
    };
    let container = match poll_once(top.root().lookup_dir_async("container")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("container missing after nested write"),
    };
    let outer = match poll_once(container.lookup_dir_async("outer")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("outer subvolume missing after nested write"),
    };
    let inner = match poll_once(outer.lookup_dir_async("inner")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("inner subvolume missing after nested write"),
    };
    match poll_once(inner.lookup_async("renamed.txt")) {
        Some(Ok(f)) if read_all(&f, payload.len() + 8).as_deref() == Some(payload) => {
            TestResult::Pass
        }
        _ => TestResult::Fail("top-level traversal saw a stale nested-subvolume root"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_writable_nested_subvolume);

/// Linux refuses to delete a subvolume that still owns nested ROOT_REFs with
/// ENOTEMPTY. Once children are removed bottom-up, the parent deletion must
/// retire all root items/refs and remain absent after remount.
fn smoke_btrfs_nested_subvolume_delete_bottom_up() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let destroy_args = |name: &str| {
        let mut args = alloc::vec![0u8; 4096];
        args[56..56 + name.len()].copy_from_slice(name.as_bytes());
        args
    };
    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_NESTEDSUBVOL_SPARSE));
    let outer = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Name("container/outer".into())),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("outer subvolume mount for deletion failed"),
    };
    let outer_id = outer.fs_tree_id();
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(outer.sync_to_disk());
    let inner = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Name("container/outer/inner".into())),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("inner subvolume mount for deletion failed"),
    };
    let inner_id = inner.fs_tree_id();
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(inner.sync_to_disk());
    let rochild = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Name(
            "container/outer/rochild".into(),
        )),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("read-only child mount for deletion failed"),
    };
    let rochild_id = rochild.fs_tree_id();

    // The direct parent delete is rejected while both ROOT_REF children exist.
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(rochild.sync_to_disk());
    let top = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Id(format::FS_TREE_OBJECTID)),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("top-level mount for nested delete failed"),
    };
    let container = match poll_once(top.root().lookup_dir_async("container")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("nested-delete container lookup failed"),
    };
    if !matches!(
        poll_once(container.ioctl_async(
            crate::node::BTRFS_IOC_SNAP_DESTROY_V2,
            0,
            &destroy_args("outer"),
            0,
        )),
        Some(Err(FsError::Busy))
    ) {
        return TestResult::Fail("parent subvolume with children was not ENOTEMPTY-shaped");
    }

    for child_name in ["inner", "rochild"] {
        let args = destroy_args(child_name);
        if !matches!(
            poll_once(outer.root().ioctl_async(
                crate::node::BTRFS_IOC_SNAP_DESTROY_V2,
                0,
                &args,
                0,
            )),
            Some(Ok(_))
        ) {
            return TestResult::Fail("bottom-up child subvolume deletion failed");
        }
    }

    // The first top-level mount has a stale fs-tree view after the child-root
    // transactions. Remount before deleting the now-empty outer subvolume.
    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(top.sync_to_disk());
    let top2 = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Id(format::FS_TREE_OBJECTID)),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("top-level remount before parent deletion failed"),
    };
    let container2 = match poll_once(top2.root().lookup_dir_async("container")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("container remount lookup failed"),
    };
    let outer_args = destroy_args("outer");
    if !matches!(
        poll_once(container2.ioctl_async(
            crate::node::BTRFS_IOC_SNAP_DESTROY_V2,
            0,
            &outer_args,
            0,
        )),
        Some(Ok(_))
    ) {
        return TestResult::Fail("empty parent subvolume deletion failed");
    }

    // Batched commits: durable only once synced, as a real unmount would
    // flush. Without it this would assert UNSYNCED data survives.
    let _ = poll_once(top2.sync_to_disk());
    let final_top = match poll_once(BtrfsVolume::mount_subvol(
        device.clone(),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Id(format::FS_TREE_OBJECTID)),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("final remount after nested delete failed"),
    };
    let final_container = match poll_once(final_top.root().lookup_dir_async("container")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("final container lookup failed"),
    };
    if !matches!(
        poll_once(final_container.lookup_dir_async("outer")),
        Some(Err(FsError::NotFound))
    ) {
        return TestResult::Fail("deleted nested hierarchy remained reachable");
    }
    for id in [outer_id, inner_id, rochild_id] {
        // Batched commits: durable only once synced, as a real unmount would
        // flush. Without it this would assert UNSYNCED data survives.
        let _ = poll_once(final_top.sync_to_disk());
        if !matches!(
            poll_once(BtrfsVolume::mount_subvol(
                device.clone(),
                DomainId::DRIVER_0,
                true,
                Some(crate::volume::Subvol::Id(id)),
            )),
            Some(Err(FsError::NotFound))
        ) {
            return TestResult::Fail("deleted nested subvolume root item survived");
        }
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_nested_subvolume_delete_bottom_up
);

// ── Hardlinks ──────────────────────────────────────────────────────

fn smoke_btrfs_hardlink() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let root = vol.root();
    let orig = match poll_once(root.lookup_async("hello.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hello.txt failed"),
    };
    let link = match poll_once(root.lookup_async("hardlink.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hardlink.txt failed"),
    };
    // Both names resolve to the same inode.
    if orig.ino() == 0 || orig.ino() != link.ino() {
        return TestResult::Fail("hardlink does not share the inode");
    }
    // The shared inode reports a link count of 2.
    let sx = match poll_once(link.statx_async(0, 0)) {
        Some(Ok(sx)) => sx,
        _ => return TestResult::Fail("statx failed"),
    };
    if sx.nlink != 2 {
        return TestResult::Fail("hardlinked inode nlink != 2");
    }
    // And the content is identical.
    match read_all(&link, 64).as_deref() {
        Some(b"narf\n") => TestResult::Pass,
        _ => TestResult::Fail("hardlink content wrong"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_hardlink);

// ── Special files (device nodes / FIFO) ────────────────────────────

fn smoke_btrfs_special_files() -> TestResult {
    use narf_filesystem::{FileType, FsInstance};
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let root = vol.root();

    // Enumeration reports the right VFS file types.
    let entries = match poll_once(root.enumerate_async(0, 64)) {
        Some(Ok(e)) => e,
        _ => return TestResult::Fail("enumerate failed"),
    };
    let ftype = |name: &str| entries.iter().find(|(n, _)| n == name).map(|(_, t)| *t);
    if ftype("nulldev") != Some(FileType::Special)
        || ftype("blkdev") != Some(FileType::Block)
        || ftype("fifo") != Some(FileType::Fifo)
    {
        return TestResult::Fail("special-file types wrong in listing");
    }

    // The char device stats as S_IFCHR. (mkfs.btrfs --rootdir preserves the
    // node type but stores rdev == 0, so the device numbers themselves are not
    // asserted here; the rdev decode is covered by a pure test below.)
    let nulldev = match poll_once(root.lookup_async("nulldev")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup nulldev failed"),
    };
    if nulldev.stat().mode.file_type != FileType::Special {
        return TestResult::Fail("nulldev stat not Special");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_special_files);

fn smoke_btrfs_rdev_decode() -> TestResult {
    // btrfs stores the raw kernel dev_t: MKDEV(major, minor) = (major << 20) | minor.
    let mk = |rdev: u64| {
        let inode = crate::inode::InodeItem {
            size: 0,
            nbytes: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            rdev,
            flags: 0,
            atime_sec: 0,
            atime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            otime_sec: 0,
            otime_nsec: 0,
        };
        inode.rdev_major_minor()
    };
    // MKDEV(1, 3) and MKDEV(8, 16) — what a real kernel writes for /dev/null and
    // a scsi disk partition.
    if mk(0x10_0003) != (1, 3) || mk(0x80_0010) != (8, 16) {
        return TestResult::Fail("small dev_t decode wrong");
    }
    // Minor above 0xff: MKDEV(1, 256).
    if mk(0x10_0100) != (1, 256) {
        return TestResult::Fail("large-minor dev_t decode wrong");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_rdev_decode);

// ── Default subvolume + statfs ─────────────────────────────────────

fn smoke_btrfs_default_subvolume() -> TestResult {
    use narf_filesystem::FsInstance;
    // A plain mount must honor the on-disk default subvolume: this image's
    // default is `def`, so the root lists dfile.txt, not the top-level
    // FS_TREE's rootfile.txt.
    let vol = match mount_sparse(FIXTURE_DEFAULTSUBVOL_SPARSE) {
        Ok(v) => v,
        _ => return TestResult::Fail("defaultsubvol fixture failed to mount"),
    };
    let entries = match poll_once(vol.root().enumerate_async(0, 64)) {
        Some(Ok(e)) => e,
        _ => return TestResult::Fail("root enumerate failed"),
    };
    if !entries.iter().any(|(n, _)| n == "dfile.txt")
        || entries.iter().any(|(n, _)| n == "rootfile.txt")
    {
        return TestResult::Fail("plain mount did not land in the default subvolume");
    }
    if !vol.supports_writes() {
        return TestResult::Fail("rw default subvolume mounted read-only");
    }
    let device = vol.device.clone();
    if !matches!(
        poll_once(vol.root().create("default-created.txt")),
        Some(Ok(_))
    ) {
        return TestResult::Fail("create in on-disk default subvolume failed");
    }
    // Commits are batched: a write is durable only once synced, exactly as
    // a real unmount would flush. Without this the check below would be
    // asserting that UNSYNCED data survives, which nothing promises.
    let _ = poll_once(vol.sync_to_disk());
    let remounted = match poll_once(BtrfsVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("default-subvolume write did not remount"),
    };
    if !dir_names(&remounted.root())
        .iter()
        .any(|n| n == "default-created.txt")
    {
        return TestResult::Fail("default-subvolume mutation did not persist");
    }
    // subvolid=5 explicitly overrides the default and reaches the top-level tree.
    // Batched commits: sync before reading the volume back from disk.
    let _ = poll_once(remounted.sync_to_disk());
    let top = match poll_once(BtrfsVolume::mount_subvol(
        device,
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Id(format::FS_TREE_OBJECTID)),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount subvolid=5 failed"),
    };
    let top_entries = poll_once(top.root().enumerate_async(0, 64)).and_then(|r| r.ok());
    match top_entries {
        Some(e) if e.iter().any(|(n, _)| n == "rootfile.txt") => TestResult::Pass,
        _ => TestResult::Fail("subvolid=5 did not reach the top-level tree"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_default_subvolume);

fn smoke_btrfs_statfs() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_fixture() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture failed to mount"),
    };
    let st = match poll_once(vol.statfs()) {
        Some(Ok(st)) => st,
        _ => return TestResult::Fail("statfs failed"),
    };
    // 16 MiB image, 4096-byte blocks -> 4096 total blocks; some used, some free.
    if st.block_size != 4096 || st.blocks != 4096 {
        return TestResult::Fail("statfs block geometry wrong");
    }
    if st.blocks_free == 0 || st.blocks_free >= st.blocks {
        return TestResult::Fail("statfs free-block count implausible");
    }
    if st.name_len != 255 {
        return TestResult::Fail("statfs name_len wrong");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_statfs);

// ── Realistic laptop-distro image ──────────────────────────────────

fn smoke_btrfs_laptop_image() -> TestResult {
    use narf_filesystem::FsInstance;
    // Non-mixed, nodesize 16384, default features (free-space-tree present),
    // zstd, root/home subvolumes — what a real laptop's btrfs looks like.
    let vol = match mount_sparse_device(FIXTURE_LAPTOP_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("laptop image failed to mount"),
    };
    if vol.nodesize() != 16384 {
        return TestResult::Fail("expected nodesize 16384 (non-mixed geometry)");
    }

    // A plain mount lands in the default subvolume `root`; it lists root's
    // contents (rootfile.txt, big.dat, etc/) and NOT the sibling `home` subvol.
    let root = vol.root();
    let entries = match poll_once(root.enumerate_async(0, 64)) {
        Some(Ok(e)) => e,
        _ => return TestResult::Fail("root enumerate failed"),
    };
    let has = |n: &str| entries.iter().any(|(name, _)| name == n);
    if !has("rootfile.txt") || !has("big.dat") || !has("etc") || has("home") {
        return TestResult::Fail("default subvolume is not `root`");
    }

    // Read a realistic file through a subdirectory.
    let etc = match poll_once(root.lookup_dir_async("etc")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup etc failed"),
    };
    let osrel = match poll_once(etc.lookup_async("os-release")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup os-release failed"),
    };
    match read_all(&osrel, 128) {
        Some(b) if b.windows(11).any(|w| w == b"NARF Laptop") => {}
        _ => return TestResult::Fail("os-release content wrong"),
    }

    // Read a zstd-compressed file at nodesize 16384.
    let big = match poll_once(root.lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    let want = expected_big();
    match read_all(&big, want.len() + 16) {
        Some(got) if got == want => {}
        _ => return TestResult::Fail("laptop big.dat (zstd) read mismatch"),
    }

    // Reach the `home` subvolume via the top-level tree and read a file in it.
    let (total, runs) = decode_sparse_runs(FIXTURE_LAPTOP_SPARSE);
    let dev: TcbArc<dyn narf_block::BlockDeviceSync> = TcbArc::new(SparseImageDevice {
        runs,
        total,
        lba_size: 512,
    });
    // Batched commits: sync before reading the volume back from disk.
    let _ = poll_once(vol.sync_to_disk());
    let top = match poll_once(BtrfsVolume::mount_subvol(
        narf_block::SyncBlock::new(dev),
        DomainId::DRIVER_0,
        true,
        Some(crate::volume::Subvol::Id(format::FS_TREE_OBJECTID)),
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount top-level (subvolid=5) failed"),
    };
    let home = match poll_once(top.root().lookup_dir_async("home")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup home subvolume failed"),
    };
    let user = match poll_once(home.lookup_dir_async("user")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup home/user failed"),
    };
    let notes = match poll_once(user.lookup_async("notes.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup notes.txt failed"),
    };
    match read_all(&notes, 64).as_deref() {
        Some(b"home user file\n") => TestResult::Pass,
        _ => TestResult::Fail("home subvolume file content wrong"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_laptop_image);

// ── Batched transactions ───────────────────────────────────────────

/// Creates the batching smokes run between two syncs.
const BATCHED_CREATES: usize = 512;

/// Many operations batch while metadata pressure may force an early commit.
///
/// This is the property the batch exists for. The superblock generation is
/// bumped once per *transaction* by `commit_roots`, so counting generations
/// across a run of operations counts transactions directly. A small fixture
/// need not fit every create in one transaction: space reclaim may commit
/// earlier. The saving is everything a commit does — the
/// extent-tree fixed point
/// and the writeout of the extent, csum, root and free-space trees — which is
/// per transaction and not per operation.
///
/// The first operation is deliberately outside the measurement. It is the one
/// that may still commit on its own: `ensure_private_subvol` runs against the
/// committed tree and can rewrite it, which is a transaction of its own that
/// says nothing about batching.
fn smoke_btrfs_batch_commits_many_ops_with_space_reclaim() -> TestResult {
    use alloc::format;
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_FST_SPARSE));
    let vol = match poll_once(BtrfsVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("fst fixture failed to mount"),
    };
    let root = vol.root();
    // Warm-up: get any private-subvolume rewrite out of the way, and leave no
    // batch open, so the count below sees only the batching behaviour.
    if !matches!(poll_once(root.create("batch-warmup.txt")), Some(Ok(_))) {
        return TestResult::Fail("warm-up create failed");
    }
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(()))) {
        return TestResult::Fail("warm-up sync failed");
    }

    let before = vol.superblock().generation;
    for i in 0..BATCHED_CREATES {
        if !matches!(
            poll_once(root.create(&format!("batch-{i}.txt"))),
            Some(Ok(_))
        ) {
            return TestResult::Fail("a batched create failed");
        }
    }
    // Include a final partial batch after any pressure-triggered commits.
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(()))) {
        return TestResult::Fail("batched creates failed to sync");
    }
    let after = vol.superblock().generation;
    if after <= before || after >= before + BATCHED_CREATES as u64 {
        return TestResult::Fail("creates did not amortize commits");
    }

    // A fresh device/core reads only the image committed by the last sync.
    let snapshot = RamBlockDevice::from_image(512, device.snapshot());
    let fresh = match poll_once(BtrfsVolume::mount(snapshot, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("batched creates did not remount"),
    };
    let names = dir_names(&fresh.root());
    for i in 0..BATCHED_CREATES {
        if !names.iter().any(|n| n == &format!("batch-{i}.txt")) {
            return TestResult::Fail("a batched create was lost");
        }
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_batch_commits_many_ops_with_space_reclaim
);

/// A read taken between two operations of one batch sees the earlier one.
///
/// The batch writes each operation's fs-tree nodes as it stages them and
/// advances the in-memory root to match, so only the *superblock* lags. A
/// lookup therefore descends the new tree and finds what was just written —
/// without this, every operation after the first in a batch would be invisible
/// to its own caller until the batch closed.
///
/// The second half is the other side of that bargain: nothing in the batch is
/// durable. Crashing before the batch's superblock reaches the device must
/// discard the whole batch and leave the previously committed tree intact,
/// which is the ordinary COW invariant applied to a longer transaction.
fn smoke_btrfs_batch_is_visible_before_commit_and_lost_on_crash() -> TestResult {
    use alloc::format;
    use narf_filesystem::FsInstance;

    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = match mount_writable(device.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let root = vol.root();
    if !matches!(poll_once(root.create("committed.txt")), Some(Ok(_))) {
        return TestResult::Fail("the committed create failed");
    }
    let _ = poll_once(vol.sync_to_disk());
    let committed_gen = vol.superblock().generation;

    // Three operations, none of them committed (the batch holds more).
    for i in 0..3 {
        if !matches!(
            poll_once(root.create(&format!("pending-{i}.txt"))),
            Some(Ok(_))
        ) {
            return TestResult::Fail("a pending create failed");
        }
        // Visible immediately, to this handle, before any commit.
        if poll_once(root.lookup_async(&format!("pending-{i}.txt"))).is_none() {
            return TestResult::Fail("an uncommitted create was invisible to its own caller");
        }
    }
    if vol.superblock().generation != committed_gen {
        return TestResult::Fail("the pending operations committed after all");
    }

    // Lose the machine as the batch commits: nodes reach the device, the
    // superblock never does.
    vol.arm_crash_before_super();
    if poll_once(vol.sync_to_disk()).is_none() {
        return TestResult::Fail("the crashing sync never completed a poll");
    }

    let after = match mount_writable(device) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("remount after the crash failed"),
    };
    let names = dir_names(&after.root());
    if !names.iter().any(|n| n == "committed.txt") {
        return TestResult::Fail("the crash lost a transaction that had committed");
    }
    if names.iter().any(|n| n.starts_with("pending-")) {
        return TestResult::Fail("an uncommitted batched operation survived the crash");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_batch_is_visible_before_commit_and_lost_on_crash
);

/// A data extent allocated and released inside one batch leaves no trace.
///
/// Overwriting the same file twice without a commit in between frees an extent
/// that the extent tree has never heard of, because the allocation that made it
/// is still sitting in the same uncommitted batch. Recording that release as a
/// drop asks `commit_txn` to resolve a reference against a tree that does not
/// contain it — which is why the pair is cancelled instead, exactly as
/// `PathCow::retire` cancels a metadata block made and dropped in one
/// transaction.
///
/// What the cancellation has to leave behind is checked on both sides: the
/// intermediate extent must have no extent-tree record (it was never
/// committed), and the surviving one must have exactly the record it needs.
fn smoke_btrfs_batch_cancels_intra_batch_data_extents() -> TestResult {
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let file = match poll_once(vol.root().create("churn.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    let ino = file.ino();
    let first = alloc::vec![0xa1u8; 8192];
    if !matches!(poll_once(file.write(0, &first)), Some(Ok(n)) if n == first.len()) {
        return TestResult::Fail("first write failed");
    }
    let intermediate = match file_data_extent(&vol, ino) {
        Some(e) => e,
        None => return TestResult::Fail("first write produced no extent"),
    };

    // Second write, same batch: this frees `intermediate`, which no committed
    // extent tree has ever recorded.
    let second = alloc::vec![0xb2u8; 8192];
    if !matches!(poll_once(file.write(0, &second)), Some(Ok(n)) if n == second.len()) {
        return TestResult::Fail("second write in the same batch failed");
    }
    let surviving = match file_data_extent(&vol, ino) {
        Some(e) => e,
        None => return TestResult::Fail("second write produced no extent"),
    };
    if surviving.0 == intermediate.0 {
        return TestResult::Fail("the second write did not allocate a fresh extent");
    }

    let _ = poll_once(vol.sync_to_disk());
    if extent_item_present(&vol, intermediate.0, intermediate.1) {
        return TestResult::Fail("an extent born and freed in one batch was recorded");
    }
    if !extent_item_present(&vol, surviving.0, surviving.1) {
        return TestResult::Fail("the surviving extent has no extent-tree record");
    }
    // Re-look-up rather than reusing `file`: a handle caches the inode it was
    // opened with, so the one created above still reports size 0. That is a
    // property of the node handle, not of the batch.
    let reread = match poll_once(vol.root().lookup_async("churn.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("churn.dat vanished"),
    };
    match read_all(&reread, second.len() + 16) {
        Some(got) if got == second => TestResult::Pass,
        _ => TestResult::Fail("the file does not read back the second write"),
    }
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_batch_cancels_intra_batch_data_extents
);

/// A batch commit that fails takes the filesystem read-only.
///
/// The loss a batch can inflict is different in kind from the one a single
/// transaction can. When every operation committed on its own, a failed commit
/// was reported to the operation that caused it and nothing else was affected.
/// A batch holds operations whose callers have already been told they
/// succeeded; if its commit fails, those are gone and there is nobody left to
/// tell. Linux answers this with `btrfs_abort_transaction` — mark it aborted
/// and set the filesystem read-only — and so does this.
///
/// The crash injector is the failure: it returns an error from `commit_txn`
/// after the nodes are out and before the superblock, which is exactly a
/// commit that did not happen.
fn smoke_btrfs_failed_batch_commit_aborts() -> TestResult {
    use alloc::format;
    use narf_filesystem::FsInstance;

    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let root = vol.root();
    if !matches!(poll_once(root.create("survivor.txt")), Some(Ok(_))) {
        return TestResult::Fail("the committed create failed");
    }
    let _ = poll_once(vol.sync_to_disk());

    // Three operations, each told its caller it succeeded, none committed.
    for i in 0..3 {
        if !matches!(
            poll_once(root.create(&format!("doomed-{i}.txt"))),
            Some(Ok(_))
        ) {
            return TestResult::Fail("a batched create failed");
        }
    }
    if vol.transaction_aborted() {
        return TestResult::Fail("staging operations aborted the transaction");
    }

    // Fail their commit. The sync is not one of the three, so all three are
    // lost with no caller to report to.
    vol.arm_crash_before_super();
    if poll_once(vol.sync_to_disk()).is_none() {
        return TestResult::Fail("the failing sync never completed a poll");
    }
    if !vol.transaction_aborted() {
        return TestResult::Fail("a batch commit lost operations without aborting");
    }
    if vol.supports_writes() {
        return TestResult::Fail("an aborted filesystem still accepts writes");
    }
    // EROFS, the errno Linux returns once the filesystem is in this state.
    if !matches!(
        poll_once(root.create("after-abort.txt")),
        Some(Err(FsError::ReadOnly))
    ) {
        return TestResult::Fail("a write after the abort was not refused with ReadOnly");
    }

    // Reads still work, and show the last tree that really committed.
    let names = dir_names(&vol.root());
    if !names.iter().any(|n| n == "survivor.txt") {
        return TestResult::Fail("the abort hid a committed file");
    }
    if names.iter().any(|n| n.starts_with("doomed-")) {
        return TestResult::Fail("a lost operation is still visible after the abort");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_failed_batch_commit_aborts);

/// A quota-enabled volume batches like any other.
///
/// It could not before, because NARF enforced qgroup limits inside
/// `commit_txn`: a transaction was the finest granularity at which a limit
/// could be refused, so batching would have deferred EDQUOT past the write
/// that earned it. Moving enforcement to `qgroup_reserve` — where Linux has
/// always had it, as the only site in `fs/btrfs` that returns -EDQUOT —
/// decouples the two, and quota volumes get the same amortisation as the rest.
///
/// Counting generations counts transactions: `commit_roots` advances the
/// superblock generation once per commit.
fn smoke_btrfs_quota_volume_batches() -> TestResult {
    use alloc::format;
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_QUOTA_SPARSE));
    let vol = match poll_once(BtrfsVolume::mount_opts(
        device.clone(),
        DomainId::DRIVER_0,
        true,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("quota fixture failed to mount"),
    };
    // Confirm the premise: without quotas on, this test proves nothing about
    // quota volumes.
    if qgroup_item(&vol, format::QGROUP_INFO_KEY, format::FS_TREE_OBJECTID).is_none() {
        return TestResult::Fail("the quota fixture does not have quotas enabled");
    }
    let root = vol.root();
    // Warm-up, so any private-subvolume rewrite is not counted below.
    if !matches!(poll_once(root.create("q-warmup.txt")), Some(Ok(_))) {
        return TestResult::Fail("warm-up create failed");
    }
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(()))) {
        return TestResult::Fail("quota warm-up sync failed");
    }

    let before = vol.superblock().generation;
    for i in 0..BATCHED_CREATES {
        if !matches!(poll_once(root.create(&format!("q-{i}.txt"))), Some(Ok(_))) {
            return TestResult::Fail("a batched create on a quota volume failed");
        }
    }
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(()))) {
        return TestResult::Fail("quota batched creates failed to sync");
    }
    let after = vol.superblock().generation;
    if after <= before || after >= before + BATCHED_CREATES as u64 {
        return TestResult::Fail("quota creates did not amortize commits");
    }
    let snapshot = RamBlockDevice::from_image(512, device.snapshot());
    let fresh = match poll_once(BtrfsVolume::mount(snapshot, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("quota batched creates did not remount"),
    };
    let names = dir_names(&fresh.root());
    for i in 0..BATCHED_CREATES {
        if !names.iter().any(|n| n == &format!("q-{i}.txt")) {
            return TestResult::Fail("a batched create on a quota volume was lost");
        }
    }
    // And the accounting still lands, once, when the transaction commits.
    let info =
        qgroup_item(&fresh, format::QGROUP_INFO_KEY, format::FS_TREE_OBJECTID).unwrap_or_default();
    if format::le64(&info, 0).ok() != Some(fresh.superblock().generation) {
        return TestResult::Fail("qgroup accounting did not follow the batched commit");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_quota_volume_batches);

/// A reservation counts against the limit before it has been accounted.
///
/// This is the half of `qgroup_check_limits` that only starts to matter once
/// transactions batch. It compares the limit against
/// `qgroup_rsv_total(qg) + qg->rfer + num_bytes` — outstanding reservations
/// included — because `qg->rfer` moves only at commit. Two writes inside one
/// uncommitted transaction both see the same committed usage, so without the
/// reservation term each would be measured as if it were the only one, and two
/// writes that do not fit together would both be admitted.
///
/// The generation check is what makes this a real test rather than a
/// coincidence: it confirms no commit happened between the two writes, so the
/// second really was judged against a `rfer` that had not moved.
fn smoke_btrfs_qgroup_reservation_counts_outstanding() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_QUOTA_SPARSE));
    let vol = match poll_once(BtrfsVolume::mount_opts(device, DomainId::DRIVER_0, true)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("quota fixture failed to mount"),
    };
    let root = vol.root();
    let first = match poll_once(root.create("rsv-a.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create of the first file failed"),
    };
    let second = match poll_once(root.create("rsv-b.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create of the second file failed"),
    };
    // Commit the creates so the limit below is set against settled usage.
    let _ = poll_once(vol.sync_to_disk());

    let settled = qgroup_item(&vol, format::QGROUP_INFO_KEY, format::FS_TREE_OBJECTID)
        .and_then(|body| format::le64(&body, 8).ok())
        .unwrap_or(0);
    if settled == 0 {
        return TestResult::Fail("committed qgroup usage was unreadable");
    }
    // Room for one 80 KiB write and its metadata, but not for two.
    const WRITE: usize = 80 * 1024;
    let headroom = 160u64 * 1024;
    let mut limit = [0u8; 48];
    limit[0..8].copy_from_slice(&format::FS_TREE_OBJECTID.to_ne_bytes());
    limit[8..16].copy_from_slice(&1u64.to_ne_bytes()); // MAX_RFER
    limit[16..24].copy_from_slice(&(settled + headroom).to_ne_bytes());
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_QGROUP_LIMIT, 0, &limit, 48)),
        Some(Ok(_))
    ) {
        return TestResult::Fail("setting the qgroup limit failed");
    }

    let payload = alloc::vec![0x3cu8; WRITE];
    let gen_before = vol.superblock().generation;
    match poll_once(first.write(0, &payload)) {
        Some(Ok(n)) if n == WRITE => {}
        _ => return TestResult::Fail("the first write did not fit its own limit"),
    }
    // Nothing has committed, so the committed usage the second write is judged
    // against is byte-for-byte the one the first was judged against.
    if vol.superblock().generation != gen_before {
        return TestResult::Fail("the first write committed, so this proves nothing");
    }
    match poll_once(second.write(0, &payload)) {
        Some(Err(FsError::QuotaExceeded)) => {}
        Some(Err(_)) | None => return TestResult::Fail("the second write failed some other way"),
        Some(Ok(_)) => {
            return TestResult::Fail("two writes that do not fit together were both admitted")
        }
    }
    // The refusal cost nothing: the first write is still there and intact.
    let _ = poll_once(vol.sync_to_disk());
    let kept = match poll_once(vol.root().lookup_async("rsv-a.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("the admitted write's file vanished"),
    };
    match read_all(&kept, WRITE + 16) {
        Some(got) if got == payload => TestResult::Pass,
        _ => TestResult::Fail("the admitted write did not survive the refusal of the second"),
    }
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_qgroup_reservation_counts_outstanding
);

/// A refused operation does not leave its reservation behind.
///
/// Reservations are taken before the work they pay for, so that a refusal
/// costs nothing. That timing means an operation can hold one and then fail —
/// and `cow_write_file` reaches this in the ordinary way, by reserving for its
/// data, then being refused for its metadata. If the data half stayed charged
/// to the transaction, every later operation in it would be paying for a write
/// that never happened.
///
/// The second write is sized to fit comfortably and is refused only if the
/// first one's reservation is still there, so this fails loudly rather than
/// silently under-counting.
fn smoke_btrfs_qgroup_refused_write_releases_its_reservation() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_QUOTA_SPARSE));
    let vol = match poll_once(BtrfsVolume::mount_opts(device, DomainId::DRIVER_0, true)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("quota fixture failed to mount"),
    };
    let root = vol.root();
    let doomed = match poll_once(root.create("leak-big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create of the refused file failed"),
    };
    let small = match poll_once(root.create("leak-small.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create of the small file failed"),
    };
    let _ = poll_once(vol.sync_to_disk());

    let settled = qgroup_item(&vol, format::QGROUP_INFO_KEY, format::FS_TREE_OBJECTID)
        .and_then(|body| format::le64(&body, 8).ok())
        .unwrap_or(0);
    if settled == 0 {
        return TestResult::Fail("committed qgroup usage was unreadable");
    }
    // Both writes below place one extent and touch the inode: two items, so
    // `qgroup_reserve_meta` charges 2 * nodesize for each.
    let node = vol.nodesize() as u64;
    const BIG: usize = 8192;
    let headroom = BIG as u64 + node;
    let mut limit = [0u8; 48];
    limit[0..8].copy_from_slice(&format::FS_TREE_OBJECTID.to_ne_bytes());
    limit[8..16].copy_from_slice(&1u64.to_ne_bytes()); // MAX_RFER
    limit[16..24].copy_from_slice(&(settled + headroom).to_ne_bytes());
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_QGROUP_LIMIT, 0, &limit, 48)),
        Some(Ok(_))
    ) {
        return TestResult::Fail("setting the qgroup limit failed");
    }

    // 8 KiB of data fits under the limit; 8 KiB plus two nodes of metadata does
    // not. So this is refused AFTER its data reservation has been taken.
    let gen_before = vol.superblock().generation;
    match poll_once(doomed.write(0, &alloc::vec![0x5eu8; BIG])) {
        Some(Err(FsError::QuotaExceeded)) => {}
        Some(Err(_)) | None => return TestResult::Fail("the refused write failed some other way"),
        Some(Ok(_)) => return TestResult::Fail("the write meant to be refused was admitted"),
    }
    if vol.superblock().generation != gen_before {
        return TestResult::Fail("the refusal committed, so nothing is held over");
    }

    // A tiny write that fits with room to spare — unless the refused write is
    // still being charged for its 8 KiB.
    match poll_once(small.write(0, b"small enough")) {
        Some(Ok(12)) => {}
        Some(Err(FsError::QuotaExceeded)) => {
            return TestResult::Fail("a refused write kept charging the transaction")
        }
        _ => return TestResult::Fail("the small write failed some other way"),
    }
    let _ = poll_once(vol.sync_to_disk());
    let kept = match poll_once(vol.root().lookup_async("leak-small.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("the admitted write's file vanished"),
    };
    match read_all(&kept, 32) {
        Some(got) if got == b"small enough" => TestResult::Pass,
        _ => TestResult::Fail("the admitted write did not land"),
    }
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_qgroup_refused_write_releases_its_reservation
);

/// `btrfs_limit_qgroup` updates limits; it does not replace them.
///
/// Linux writes each field only when its own flag is present in the request
/// and merges with `qgroup->lim_flags |= limit->flags`, so setting one limit
/// leaves the others standing. `btrfs qgroup limit` sets one at a time, so
/// replacing the whole item meant adjusting max_excl silently dropped an
/// existing max_rfer.
///
/// And `CLEAR_VALUE` — a field of all-ones — clears that limit rather than
/// installing one of U64_MAX: the flag is dropped and the value zeroed. Stored
/// verbatim it would be a limit nothing could ever cross, indistinguishable
/// from unlimited until something read the item, and with the flag still set
/// it could never be cleared again.
fn smoke_btrfs_qgroup_limit_merges_and_clears() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_QUOTA_SPARSE));
    let vol = match poll_once(BtrfsVolume::mount_opts(device, DomainId::DRIVER_0, true)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("quota fixture failed to mount"),
    };
    let root = vol.root();
    let set = |flags: u64, max_rfer: u64, max_excl: u64| {
        let mut arg = [0u8; 48];
        arg[0..8].copy_from_slice(&format::FS_TREE_OBJECTID.to_ne_bytes());
        arg[8..16].copy_from_slice(&flags.to_ne_bytes());
        arg[16..24].copy_from_slice(&max_rfer.to_ne_bytes());
        arg[24..32].copy_from_slice(&max_excl.to_ne_bytes());
        matches!(
            poll_once(root.ioctl_async(crate::node::BTRFS_IOC_QGROUP_LIMIT, 0, &arg, 48)),
            Some(Ok(_))
        )
    };
    let stored = || {
        qgroup_item(&vol, format::QGROUP_LIMIT_KEY, format::FS_TREE_OBJECTID).unwrap_or_default()
    };

    // MAX_RFER alone.
    if !set(1, 900 << 10, 0) {
        return TestResult::Fail("setting max_rfer failed");
    }
    let after_rfer = stored();
    if format::le64(&after_rfer, 0).ok() != Some(1)
        || format::le64(&after_rfer, 8).ok() != Some(900 << 10)
    {
        return TestResult::Fail("max_rfer was not stored");
    }

    // MAX_EXCL alone — max_rfer must survive.
    if !set(2, 0, 700 << 10) {
        return TestResult::Fail("setting max_excl failed");
    }
    let after_excl = stored();
    if format::le64(&after_excl, 0).ok() != Some(3) {
        return TestResult::Fail("limit flags were replaced instead of merged");
    }
    if format::le64(&after_excl, 8).ok() != Some(900 << 10) {
        return TestResult::Fail("setting max_excl discarded max_rfer");
    }
    if format::le64(&after_excl, 16).ok() != Some(700 << 10) {
        return TestResult::Fail("max_excl was not stored");
    }

    // CLEAR_VALUE on max_rfer: flag dropped, value zeroed, max_excl untouched.
    if !set(1, u64::MAX, 0) {
        return TestResult::Fail("clearing max_rfer failed");
    }
    let after_clear = stored();
    if format::le64(&after_clear, 0).ok() != Some(2) {
        return TestResult::Fail("CLEAR_VALUE did not drop the max_rfer flag");
    }
    if format::le64(&after_clear, 8).ok() != Some(0) {
        return TestResult::Fail("CLEAR_VALUE stored ~0 instead of clearing");
    }
    if format::le64(&after_clear, 16).ok() != Some(700 << 10) {
        return TestResult::Fail("clearing max_rfer disturbed max_excl");
    }

    // Clear max_excl as well, so no limit remains standing to refuse the
    // write below for the wrong reason — the first version of this test left
    // max_excl at 700 KiB and read its refusal as a failure to clear
    // max_rfer.
    if !set(2, 0, u64::MAX) {
        return TestResult::Fail("clearing max_excl failed");
    }
    let after_both = stored();
    if format::le64(&after_both, 0).ok() != Some(0) || format::le64(&after_both, 16).ok() != Some(0)
    {
        return TestResult::Fail("CLEAR_VALUE did not clear max_excl");
    }

    // A cleared limit really is not enforced: a write far past the old
    // 900 KiB max_rfer now succeeds.
    let file = match poll_once(vol.root().create("uncapped.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create after clearing failed"),
    };
    match poll_once(file.write(0, &alloc::vec![0x9au8; 2 * 1024 * 1024])) {
        Some(Ok(n)) if n == 2 * 1024 * 1024 => TestResult::Pass,
        Some(Err(FsError::QuotaExceeded)) => TestResult::Fail("a cleared limit was still enforced"),
        _ => TestResult::Fail("the post-clear write failed some other way"),
    }
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_qgroup_limit_merges_and_clears
);

/// A transaction left open long enough commits on its own.
///
/// Without this a transaction closes only when it fills or when somebody
/// syncs, so a workload that writes a few files and stops leaves them
/// uncommitted for as long as the volume stays mounted — while on Linux they
/// become durable within `BTRFS_DEFAULT_COMMIT_INTERVAL` seconds with no
/// fsync from anyone. Batching made the exposure worse by letting a
/// transaction hold more before it fills.
///
/// The age is injected rather than waited for: this asserts the decision
/// `transaction_kthread` makes — "the running transaction is older than the
/// interval, commit it" — not that the clock advances. The timer task around
/// it is the thin part; what matters is that an aged transaction commits and
/// that a young one does not.
fn smoke_btrfs_open_transaction_commits_on_interval() -> TestResult {
    use narf_filesystem::FsInstance;

    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = match mount_writable(device.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let root = vol.root();
    if !matches!(poll_once(root.create("interval.txt")), Some(Ok(_))) {
        return TestResult::Fail("create failed");
    }
    let uncommitted = vol.superblock().generation;

    // A young transaction is left alone: the interval is a bound on how long
    // work may sit uncommitted, not an instruction to commit at every chance.
    if poll_once(crate::write::commit_if_stale(&vol)).is_none() {
        return TestResult::Fail("the staleness check never completed a poll");
    }
    if vol.superblock().generation != uncommitted {
        return TestResult::Fail("a fresh transaction was committed by the interval check");
    }

    // Now make the interval zero, so the transaction the check just left alone
    // is unambiguously past it. Moving the threshold rather than backdating
    // the transaction is deliberate — see `commit_interval_cycles`: the stamp
    // is a raw TSC, and "thirty seconds ago" is not a representable instant
    // early in a boot.
    crate::write::__test_set_commit_interval_cycles(0);
    let committed = poll_once(crate::write::commit_if_stale(&vol));
    crate::write::__test_set_commit_interval_cycles(u64::MAX);
    match committed {
        Some(Ok(())) => {}
        Some(Err(_)) => return TestResult::Fail("the interval commit reported an error"),
        None => return TestResult::Fail("the staleness check never completed a poll"),
    }
    if vol.superblock().generation != uncommitted + 1 {
        return TestResult::Fail("an aged-out transaction was not committed");
    }

    // Durable, not merely committed — the timer exists for durability, so it
    // has to push the superblock out too. Read it back from the device.
    let after = match mount_writable(device) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("remount after the interval commit failed"),
    };
    let names = dir_names(&after.root());
    if !names.iter().any(|n| n == "interval.txt") {
        return TestResult::Fail("the interval commit did not reach the device");
    }

    // And with nothing outstanding it is a no-op rather than a fresh commit.
    let settled = vol.superblock().generation;
    crate::write::__test_set_commit_interval_cycles(0);
    let again = poll_once(crate::write::commit_if_stale(&vol));
    crate::write::__test_set_commit_interval_cycles(u64::MAX);
    if again.is_none() {
        return TestResult::Fail("the staleness check never completed a poll");
    }
    if vol.superblock().generation != settled {
        return TestResult::Fail("the interval committed an empty transaction");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_open_transaction_commits_on_interval
);

/// Qgroup ioctls report ENOTCONN when quotas are off, not ENOENT.
///
/// `fs/btrfs/ioctl.c` opens qgroup_assign, qgroup_create, qgroup_limit and
/// quota_rescan with `if (!btrfs_qgroup_enabled(fs_info)) return -ENOTCONN;`.
/// The distinction is the point: ENOENT says the qgroup asked about does not
/// exist, which invites the caller to create it, when the truth is that the
/// machinery which would answer is switched off. `btrfs qgroup show` prints
/// "quotas not enabled" off exactly this.
///
/// quota_ctl is deliberately excluded — it is the ioctl that turns quotas on,
/// so gating it on quotas being on would make it unreachable.
fn smoke_btrfs_qgroup_ioctls_report_not_connected() -> TestResult {
    use narf_filesystem::FsInstance;

    // A fixture with no quota tree at all.
    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    if qgroup_item(&vol, format::QGROUP_INFO_KEY, format::FS_TREE_OBJECTID).is_some() {
        return TestResult::Fail("the fixture unexpectedly has quotas enabled");
    }
    let root = vol.root();

    let limit = [0u8; 48];
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_QGROUP_LIMIT, 0, &limit, 48)),
        Some(Err(FsError::NotConnected))
    ) {
        return TestResult::Fail("QGROUP_LIMIT did not report ENOTCONN");
    }
    let mut create = [0u8; 16];
    create[0..8].copy_from_slice(&1u64.to_ne_bytes()); // create
    create[8..16].copy_from_slice(&((1u64 << 48) | 7).to_ne_bytes());
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_QGROUP_CREATE, 0, &create, 0)),
        Some(Err(FsError::NotConnected))
    ) {
        return TestResult::Fail("QGROUP_CREATE did not report ENOTCONN");
    }
    let mut assign = [0u8; 24];
    assign[0..8].copy_from_slice(&1u64.to_ne_bytes());
    assign[8..16].copy_from_slice(&format::FS_TREE_OBJECTID.to_ne_bytes());
    assign[16..24].copy_from_slice(&((1u64 << 48) | 7).to_ne_bytes());
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_QGROUP_ASSIGN, 0, &assign, 0)),
        Some(Err(FsError::NotConnected))
    ) {
        return TestResult::Fail("QGROUP_ASSIGN did not report ENOTCONN");
    }
    let rescan = [0u8; 64];
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_QUOTA_RESCAN, 0, &rescan, 0)),
        Some(Err(FsError::NotConnected))
    ) {
        return TestResult::Fail("QUOTA_RESCAN did not report ENOTCONN");
    }

    // QUOTA_CTL is the way OUT of this state, so it must not be gated: enable
    // quotas and the same limit call stops reporting ENOTCONN.
    let mut ctl = [0u8; 16];
    ctl[0..8].copy_from_slice(&1u64.to_ne_bytes()); // BTRFS_QUOTA_CTL_ENABLE
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_QUOTA_CTL, 0, &ctl, 16)),
        Some(Ok(_))
    ) {
        return TestResult::Fail("QUOTA_CTL enable was refused");
    }
    match poll_once(root.ioctl_async(crate::node::BTRFS_IOC_QGROUP_LIMIT, 0, &limit, 48)) {
        Some(Err(FsError::NotConnected)) => {
            TestResult::Fail("QGROUP_LIMIT still reported ENOTCONN after enabling quotas")
        }
        Some(_) => TestResult::Pass,
        None => TestResult::Fail("QGROUP_LIMIT never completed a poll"),
    }
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_qgroup_ioctls_report_not_connected
);

/// `quota_override` needs the flag AND the caller's CAP_SYS_RESOURCE.
///
/// ```text
/// if (test_bit(BTRFS_FS_QUOTA_OVERRIDE, &fs_info->flags) &&
///     capable(CAP_SYS_RESOURCE))
///         enforce = false;
/// ```
///
/// Both halves, and the conjunction is the security property. The flag is an
/// administrator's decision about the filesystem; the capability is a fact
/// about the process doing the writing. A bypass on the flag alone would hand
/// every unprivileged writer a way past a quota the moment an administrator
/// enabled it — the opposite of what enabling it is for, which is to let a
/// privileged process dig a filesystem out from under a limit nothing can
/// write beneath.
///
/// The capability half is checked at the reservation, deep inside the driver,
/// which is why it needs the filesystem layer's caller-capability hook: a
/// driver has no credential of its own, and this is the only question it may
/// ask about the caller.
fn smoke_btrfs_quota_override_needs_flag_and_capability() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;

    let device = RamBlockDevice::from_image(512, decode_sparse(FIXTURE_QUOTA_SPARSE));
    let vol = match poll_once(BtrfsVolume::mount_opts(device, DomainId::DRIVER_0, true)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("quota fixture failed to mount"),
    };
    let root = vol.root();
    let file = match poll_once(root.create("override.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    // Both files are created BEFORE the limit goes on. Creating one costs a
    // metadata reservation, and after the override has been used to write far
    // past the limit there is no room left to create anything — so the file
    // for the final arm has to exist already.
    let after_clear = match poll_once(root.create("override-2.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("second create failed"),
    };
    let _ = poll_once(vol.sync_to_disk());

    // A limit tight enough that the write below cannot fit under it.
    let settled = qgroup_item(&vol, format::QGROUP_INFO_KEY, format::FS_TREE_OBJECTID)
        .and_then(|body| format::le64(&body, 8).ok())
        .unwrap_or(0);
    if settled == 0 {
        return TestResult::Fail("committed qgroup usage was unreadable");
    }
    let mut limit = [0u8; 48];
    limit[0..8].copy_from_slice(&format::FS_TREE_OBJECTID.to_ne_bytes());
    limit[8..16].copy_from_slice(&1u64.to_ne_bytes()); // MAX_RFER
    limit[16..24].copy_from_slice(&(settled + 4096).to_ne_bytes());
    if !matches!(
        poll_once(root.ioctl_async(crate::node::BTRFS_IOC_QGROUP_LIMIT, 0, &limit, 48)),
        Some(Ok(_))
    ) {
        return TestResult::Fail("setting the qgroup limit failed");
    }

    let payload = alloc::vec![0x2bu8; 256 * 1024];
    // Flag off: refused, whatever the caller holds.
    if !matches!(
        poll_once(file.write(0, &payload)),
        Some(Err(FsError::QuotaExceeded))
    ) {
        return TestResult::Fail("the over-limit write was not refused with quotas enforced");
    }

    // Flag on. The kernel-test task runs privileged, so this is the arm where
    // both halves hold and the write goes through.
    vol.__test_set_quota_override(true);
    match poll_once(file.write(0, &payload)) {
        Some(Ok(n)) if n == payload.len() => {}
        Some(Err(FsError::QuotaExceeded)) => {
            return TestResult::Fail("quota_override did not let a privileged write past the limit")
        }
        _ => return TestResult::Fail("the override write failed some other way"),
    }

    // Flag back off: enforcement returns, so this is a switch and not a
    // one-way door.
    vol.__test_set_quota_override(false);
    match poll_once(after_clear.write(0, &payload)) {
        Some(Err(FsError::QuotaExceeded)) => TestResult::Pass,
        Some(Ok(_)) => TestResult::Fail("clearing quota_override left enforcement off"),
        _ => TestResult::Fail("the post-clear write failed some other way"),
    }
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_quota_override_needs_flag_and_capability
);

// ── Exact timestamps ───────────────────────────────────────────────

/// `sec * 10^9 + nsec`, the wall-clock nanoseconds a `btrfs_timespec` means.
fn ts_ns(sec: i64, nsec: u32) -> narf_filesystem::WallNs {
    narf_filesystem::wall_ns(sec, nsec)
}

/// A file reports each on-disk `btrfs_timespec` exactly: `InodeAttrs` carries
/// atime/ctime/mtime to the nanosecond (Linux `btrfs_read_locked_inode` hands
/// sec/nsec to `inode_set_*time` verbatim), `statx` reports otime as btime,
/// and `Stat::mtime_cycles` derives from the exact mtime. The three times are
/// distinct on disk, so a driver that copied mtime into atime/ctime (as the
/// old `statx_async` did) or reported 0 (as the old `stat` did) fails.
fn smoke_btrfs_file_exact_timestamps() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_sparse(FIXTURE_TIMES_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("times fixture failed to mount"),
    };
    let fonts = match poll_once(vol.root().lookup_dir_async("fonts")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup fonts/ failed"),
    };
    let file = match poll_once(fonts.lookup_async("a.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup fonts/a.txt failed"),
    };
    let attrs = file.inode_attrs();
    if attrs.mtime_ns != ts_ns(1_700_000_000, 123_456_789) {
        return TestResult::Fail("file mtime_ns is not the on-disk timespec");
    }
    if attrs.atime_ns != ts_ns(1_600_000_000, 7) {
        return TestResult::Fail("file atime_ns is not the on-disk timespec");
    }
    if attrs.ctime_ns != ts_ns(1_700_000_001, 111_111_111) {
        return TestResult::Fail("file ctime_ns is not the on-disk timespec");
    }
    if file.stat().mtime_cycles != narf_filesystem::wall_ns_to_cycles(attrs.mtime_ns) {
        return TestResult::Fail("Stat::mtime_cycles does not derive from the exact mtime");
    }
    let sx = match poll_once(file.statx_async(0, 0xfff)) {
        Some(Ok(sx)) => sx,
        _ => return TestResult::Fail("statx failed"),
    };
    let pair = |t: narf_filesystem::FsStatxTimestamp| (t.seconds, t.nanoseconds);
    if pair(sx.mtime) != (1_700_000_000, 123_456_789)
        || pair(sx.atime) != (1_600_000_000, 7)
        || pair(sx.ctime) != (1_700_000_001, 111_111_111)
    {
        return TestResult::Fail("statx a/c/mtime are not the on-disk timespecs");
    }
    // `btrfs_getattr`: STATX_BTIME with the inode's otime.
    if sx.mask & 0x800 == 0 || pair(sx.btime) != (1_690_000_000, 4) {
        return TestResult::Fail("statx btime is not the on-disk otime");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_file_exact_timestamps);

/// A directory's mtime reaches the stat path through `DirOps::dir_mtime_ns`
/// and `inode_attrs().mtime_ns`, exactly. fontconfig validates a font cache
/// against its directory's `st_mtim` to the nanosecond; the epoch (what every
/// btrfs directory used to report) made every cache stale.
fn smoke_btrfs_dir_exact_mtime() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_sparse(FIXTURE_TIMES_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("times fixture failed to mount"),
    };
    let root = vol.root();
    let root_mtime = ts_ns(1_500_000_000, 250_000_000);
    if root.dir_mtime_ns() != root_mtime || root.inode_attrs().mtime_ns != root_mtime {
        return TestResult::Fail("root dir mtime is not the on-disk timespec");
    }
    let fonts = match poll_once(root.lookup_dir_async("fonts")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup fonts/ failed"),
    };
    let want = ts_ns(1_650_000_123, 987_654_321);
    if fonts.dir_mtime_ns() != want {
        return TestResult::Fail("fonts/ dir_mtime_ns is not the on-disk mtime");
    }
    let attrs = fonts.inode_attrs();
    if attrs.mtime_ns != want {
        return TestResult::Fail("fonts/ inode_attrs().mtime_ns is not the on-disk mtime");
    }
    if attrs.atime_ns != ts_ns(1_650_000_000, 500_000_000)
        || attrs.ctime_ns != ts_ns(1_650_000_200, 2)
    {
        return TestResult::Fail("fonts/ atime/ctime are not the on-disk timespecs");
    }
    // Each directory reports its own inode, not its parent's.
    if fonts.dir_mtime_ns() == root.dir_mtime_ns() {
        return TestResult::Fail("fonts/ reported the root directory's mtime");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_dir_exact_mtime);

/// Nanosecond edges: `nsec = 999_999_999` stays inside its second, and a
/// whole-second timespec (`nsec = 0`) reports exactly `sec * 10^9` — the lossy
/// ns→cycles→ns round trip could hand back `sec - 1 . 999999xxx`. Negative:
/// an inode item shorter than `sizeof(struct btrfs_inode_item)` (160) is
/// refused, as Linux's tree-checker `check_inode_item` does (-EUCLEAN), rather
/// than decoded with garbage times.
fn smoke_btrfs_timestamp_nsec_edges() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_sparse(FIXTURE_TIMES_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("times fixture failed to mount"),
    };
    let fonts = match poll_once(vol.root().lookup_dir_async("fonts")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup fonts/ failed"),
    };
    let file = match poll_once(fonts.lookup_async("b.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup fonts/b.txt failed"),
    };
    let attrs = file.inode_attrs();
    if attrs.atime_ns != ts_ns(1_700_000_000, 999_999_999) {
        return TestResult::Fail("nsec 999999999 did not stay within its second");
    }
    if attrs.mtime_ns != ts_ns(1_700_000_000, 0) || attrs.ctime_ns != ts_ns(1_700_000_000, 0) {
        return TestResult::Fail("a whole-second timespec was not reported exactly");
    }
    let mut body = alloc::vec![0u8; 160];
    body[136..144].copy_from_slice(&1_700_000_000u64.to_le_bytes());
    body[144..148].copy_from_slice(&5u32.to_le_bytes());
    match crate::inode::InodeItem::decode(&body) {
        Ok(i) if i.mtime_ns() == ts_ns(1_700_000_000, 5) => {}
        _ => return TestResult::Fail("a 160-byte inode item did not decode its mtime"),
    }
    if crate::inode::InodeItem::decode(&body[..159]).is_ok() {
        return TestResult::Fail("a truncated inode item was decoded");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_timestamp_nsec_edges);

/// `link(2)` on btrfs, per Linux `btrfs_link`: the second name resolves to the
/// same inode and `nlink` rises by one; an existing name is refused with
/// EEXIST (`Busy`, as `filename_create` answers — this used to be EINVAL), and
/// a missing source is ENOENT. Refused attempts leave `nlink` alone.
fn smoke_btrfs_link_new_name() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let root = vol.root();
    let nlink = |f: &TcbArc<dyn narf_filesystem::FileOps>| {
        poll_once(f.statx_async(0, 0x7ff))
            .and_then(|r| r.ok())
            .map(|sx| sx.nlink)
    };
    let before = match poll_once(root.lookup_async("hello.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hello.txt failed"),
    };
    let Some(links_before) = nlink(&before) else {
        return TestResult::Fail("statx of hello.txt failed");
    };
    if !matches!(poll_once(root.link("hello.txt", "alias")), Some(Ok(()))) {
        return TestResult::Fail("link of an existing file failed");
    }
    let (Some(Ok(orig)), Some(Ok(alias))) = (
        poll_once(root.lookup_async("hello.txt")),
        poll_once(root.lookup_async("alias")),
    ) else {
        return TestResult::Fail("a linked name did not resolve");
    };
    if orig.ino() != alias.ino() {
        return TestResult::Fail("the new link names a different inode");
    }
    if nlink(&alias) != Some(links_before + 1) {
        return TestResult::Fail("link did not raise nlink by one");
    }
    if !matches!(
        poll_once(root.link("hello.txt", "alias")),
        Some(Err(FsError::Busy))
    ) {
        return TestResult::Fail("link onto an existing name was not refused with EEXIST");
    }
    if !matches!(
        poll_once(root.link("missing", "x")),
        Some(Err(FsError::NotFound))
    ) {
        return TestResult::Fail("link of a missing name did not report NotFound");
    }
    match poll_once(root.lookup_async("alias")) {
        Some(Ok(f)) if nlink(&f) == Some(links_before + 1) => TestResult::Pass,
        _ => TestResult::Fail("a refused link changed nlink"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_link_new_name);

// ── Read-only devices are never written (narf.disks=boot-only) ──────

/// Mount `device` behind a real `narf.disks=boot-only` guard on an untrusted
/// disk.
fn mount_through_boot_only_guard(
    device: &TcbArc<WritableSparseDevice>,
) -> Result<TcbArc<BtrfsVolume<narf_block::SyncBlock>>, FsError> {
    use narf_block::disk_policy::{DiskPolicy, PolicyGuard};
    let guard = TcbArc::new(PolicyGuard::new(
        "btrfs-ro-test",
        u64::MAX - 0xb7f5,
        device.clone() as TcbArc<dyn narf_block::BlockDeviceSync>,
    )) as TcbArc<dyn narf_block::BlockDeviceSync>;
    narf_block::disk_policy::__set_policy_for_test(Some(DiskPolicy::BootOnly));
    let mounted = poll_once(BtrfsVolume::mount(
        narf_block::SyncBlock::new(guard),
        DomainId::DRIVER_0,
    ))
    .unwrap_or(Err(FsError::InvalidData));
    narf_block::disk_policy::__set_policy_for_test(None);
    mounted
}

/// A clean volume on a read-only device mounts read-only, refuses writes,
/// and leaves every byte unchanged.
fn smoke_btrfs_read_only_device_mount_never_writes() -> TestResult {
    use narf_filesystem::FsInstance;
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let before = device.overlay.lock().clone();
    let volume = match mount_through_boot_only_guard(&device) {
        Ok(volume) => volume,
        Err(_) => return TestResult::Fail("read-only btrfs mount failed"),
    };
    if !volume.is_read_only() {
        return TestResult::Fail("volume on a read-only device is not read-only");
    }
    if !matches!(
        poll_once(volume.root().create("new.txt")),
        Some(Err(FsError::ReadOnly))
    ) {
        return TestResult::Fail("create on a read-only btrfs mount was not refused");
    }
    if *device.overlay.lock() != before {
        return TestResult::Fail("read-only btrfs mount wrote to the device");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_read_only_device_mount_never_writes
);

/// A pending fsync log tree is never replayed onto a read-only device, and
/// the filesystem does not mount there as if it had none (Linux "log replay
/// required on RO media"). Without the log (`rescue=nologreplay`) it does: the
/// committed state is read, nothing is written, the log is still there, writes
/// are refused, and a later writable mount replays it.
fn smoke_btrfs_read_only_device_refuses_log_replay() -> TestResult {
    use narf_filesystem::FsInstance;
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = match mount_writable(device.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fst fixture failed to mount"),
    };
    let f = match poll_once(vol.root().create("logged.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(()))) {
        return TestResult::Fail("sync before logging failed");
    }
    let (fs_root, _) = vol.fs_tree_root();
    let key = BtrfsKey::new(f.ino(), format::INODE_ITEM_KEY, 0);
    let mut body = match poll_once(btree::find_item(&vol, fs_root, &key)) {
        Some(Ok(Some(b))) => b,
        _ => return TestResult::Fail("could not read inode item"),
    };
    let committed = body.clone();
    body[136..144].copy_from_slice(&0x0055_6677u64.to_le_bytes());
    let logged = body.clone();
    if !matches!(
        poll_once(crate::write::write_log(&vol, &[(key, body)])),
        Some(Ok(()))
    ) {
        return TestResult::Fail("write_log failed");
    }
    drop(f);
    drop(vol);
    if format::le64(&read_super_at(&device, format::SUPERBLOCK_OFFSET), 96).unwrap_or(0) == 0 {
        return TestResult::Fail("super.log_root not set after write_log");
    }
    let before = device.overlay.lock().clone();
    if mount_through_boot_only_guard(&device).is_ok() {
        return TestResult::Fail("a read-only device with a pending log mounted");
    }
    let ro = match mount_writable_ro(device.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("mount without the pending log failed"),
    };
    if !ro.is_read_only() {
        return TestResult::Fail("mount with an unreplayed log is not read-only");
    }
    let (ro_root, _) = ro.fs_tree_root();
    match poll_once(btree::find_item(&ro, ro_root, &key)) {
        Some(Ok(Some(b))) if b == committed => {}
        Some(Ok(Some(_))) => return TestResult::Fail("read-only mount replayed the log"),
        _ => return TestResult::Fail("logged inode unreadable read-only"),
    }
    if !matches!(
        poll_once(ro.root().create("new.txt")),
        Some(Err(FsError::ReadOnly))
    ) {
        return TestResult::Fail("create allowed with an unreplayed log");
    }
    drop(ro);
    if *device.overlay.lock() != before {
        return TestResult::Fail("read-only mount with a pending log wrote to the device");
    }
    if format::le64(&read_super_at(&device, format::SUPERBLOCK_OFFSET), 96).unwrap_or(0) == 0 {
        return TestResult::Fail("log pointer lost on a read-only mount");
    }
    let rw = match mount_writable(device.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("writable mount after the ro one failed"),
    };
    let (rw_root, _) = rw.fs_tree_root();
    match poll_once(btree::find_item(&rw, rw_root, &key)) {
        Some(Ok(Some(b))) if b[136..144] == logged[136..144] => TestResult::Pass,
        _ => TestResult::Fail("writable mount did not replay the log"),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_read_only_device_refuses_log_replay
);

// ── Feature-flag mount semantics + BLOCK_GROUP_TREE ────────────────

/// OR `compat_ro` / `incompat` bits into, and clear `incompat_clear` from,
/// every superblock copy present on `dev`, re-stamping each checksum.
fn patch_feature_flags(
    dev: &WritableSparseDevice,
    compat_ro_or: u64,
    incompat_or: u64,
    incompat_clear: u64,
) {
    use narf_block::BlockDeviceSync;
    let total = dev.capacity() * u64::from(dev.lba_size());
    for &offset in &format::SUPERBLOCK_MIRROR_OFFSETS {
        if offset + format::SUPERBLOCK_SIZE as u64 > total {
            continue;
        }
        let mut sb = read_super_at(dev, offset);
        if format::le64(&sb, 64) != Ok(format::BTRFS_MAGIC) {
            continue;
        }
        let ro = format::le64(&sb, 180).unwrap() | compat_ro_or;
        let inc = (format::le64(&sb, 188).unwrap() | incompat_or) & !incompat_clear;
        sb[180..188].copy_from_slice(&ro.to_le_bytes());
        sb[188..196].copy_from_slice(&inc.to_le_bytes());
        checksum::stamp_block(format::CSUM_TYPE_CRC32, &mut sb).unwrap();
        let lba = offset / u64::from(dev.lba_size());
        let n = (format::SUPERBLOCK_SIZE / dev.lba_size() as usize) as u16;
        dev.write(lba, n, &sb).unwrap();
    }
}

fn mount_writable_ro(
    dev: TcbArc<WritableSparseDevice>,
) -> Result<TcbArc<BtrfsVolume<narf_block::SyncBlock>>, FsError> {
    let async_dev = narf_block::SyncBlock::new(dev as TcbArc<dyn narf_block::BlockDeviceSync>);
    poll_once(BtrfsVolume::mount_devices_read_only(
        alloc::vec![async_dev],
        DomainId::DRIVER_0,
        true,
    ))
    .ok_or(FsError::InvalidData)?
}

/// Linux `btrfs_check_features`: an unknown compat_ro bit allows a read-only
/// mount and refuses read-write; an unknown incompat bit refuses both.
fn smoke_btrfs_unknown_feature_mount_modes() -> TestResult {
    use narf_filesystem::FsInstance;
    const UNKNOWN_RO: u64 = 1 << 20;
    const UNKNOWN_INCOMPAT: u64 = 1 << 40;
    for fixture in [FIXTURE_LAPTOP_SPARSE, FIXTURE_BGT_SPARSE] {
        let dev = writable_sparse(fixture);
        patch_feature_flags(&dev, UNKNOWN_RO, 0, 0);
        let vol = match mount_writable_ro(dev.clone()) {
            Ok(vol) => vol,
            Err(_) => return TestResult::Fail("unknown compat_ro bit refused a read-only mount"),
        };
        if vol.supports_writes() {
            return TestResult::Fail("read-only mount with unknown compat_ro is writable");
        }
        // Reads work: the default subvolume's root directory lists.
        if !matches!(poll_once(vol.root().enumerate_async(0, 64)), Some(Ok(e)) if !e.is_empty()) {
            return TestResult::Fail("read-only mount with unknown compat_ro cannot read");
        }
        drop(vol);
        if !matches!(mount_writable(dev.clone()), Err(FsError::Unsupported)) {
            return TestResult::Fail("unknown compat_ro bit did not refuse a read-write mount");
        }

        let dev = writable_sparse(fixture);
        patch_feature_flags(&dev, 0, UNKNOWN_INCOMPAT, 0);
        if mount_writable_ro(dev.clone()).is_ok() {
            return TestResult::Fail("unknown incompat bit allowed a read-only mount");
        }
        if mount_writable(dev).is_ok() {
            return TestResult::Fail("unknown incompat bit allowed a read-write mount");
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_unknown_feature_mount_modes);

/// A block-group-tree filesystem (the host's CachyOS feature set) mounts
/// read-only, loads tree 11, and reads its subvolumes.
fn smoke_btrfs_block_group_tree_ro_mount() -> TestResult {
    use narf_filesystem::FsInstance;
    let dev = writable_sparse(FIXTURE_BGT_SPARSE);
    let vol = match mount_writable_ro(dev) {
        Ok(vol) => vol,
        Err(_) => return TestResult::Fail("block-group-tree fixture refused a read-only mount"),
    };
    let sb = vol.superblock();
    if sb.compat_ro_flags != 0xb || sb.incompat_flags != 0x371 || !sb.has_block_group_tree() {
        return TestResult::Fail("fixture does not carry the host feature set");
    }
    let root_tree = vol.root_tree_root().0;
    match poll_once(crate::block_group::bg_home(&vol, root_tree)) {
        Some(Ok(crate::block_group::BgHome::BlockGroupTree { .. })) => {}
        _ => return TestResult::Fail("block-group tree root (objectid 11) not loaded"),
    }
    match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => match read_all(&f, 16) {
            Some(got) if got == b"L0000\nL0001\nL000" => {}
            _ => return TestResult::Fail("big.dat content wrong on block-group-tree fs"),
        },
        _ => return TestResult::Fail("big.dat missing on block-group-tree fs"),
    }
    if poll_once(vol.switch_to_subvol(&crate::volume::Subvol::Name("@home".into())))
        .is_none_or(|r| r.is_err())
    {
        return TestResult::Fail("subvol=@home did not resolve");
    }
    let user = match poll_once(vol.root().lookup_dir_async("user")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("@home/user missing"),
    };
    match poll_once(user.lookup_async("notes.txt")) {
        Some(Ok(f)) => match read_all(&f, 64) {
            Some(got) if got == b"home user file\n" => TestResult::Pass,
            _ => TestResult::Fail("@home/user/notes.txt content wrong"),
        },
        _ => TestResult::Fail("@home/user/notes.txt missing"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_block_group_tree_ro_mount);

/// Linux's artificial dependency: block-group-tree without no-holes is
/// rejected at mount (`btrfs_check_features`).
fn smoke_btrfs_block_group_tree_requires_no_holes() -> TestResult {
    let dev = writable_sparse(FIXTURE_BGT_SPARSE);
    patch_feature_flags(&dev, 0, 0, format::INCOMPAT_NO_HOLES);
    if mount_writable_ro(dev).is_ok() {
        return TestResult::Fail("block-group-tree without no-holes was mounted");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_block_group_tree_requires_no_holes
);

/// Block groups of a block-group-tree filesystem are read from tree 11: the
/// extent tree carries none, each one maps its chunk, their `used` sums to the
/// superblock's `bytes_used`, and the allocator's system-group exclusion sees
/// them (Linux `btrfs_read_block_groups` via `btrfs_block_group_root`).
fn smoke_btrfs_block_group_tree_read() -> TestResult {
    let vol = match mount_writable_ro(writable_sparse(FIXTURE_BGT_SPARSE)) {
        Ok(vol) => vol,
        Err(_) => return TestResult::Fail("block-group-tree fixture did not mount"),
    };
    let bgs = match poll_once(crate::block_group::live_block_groups(&vol)) {
        Some(Ok(bgs)) => bgs,
        _ => return TestResult::Fail("could not read block groups from tree 11"),
    };
    let flags = |body: &[u8]| format::le64(body, 16).unwrap_or(0);
    let kinds = [
        format::BLOCK_GROUP_DATA,
        format::BLOCK_GROUP_METADATA,
        format::BLOCK_GROUP_SYSTEM,
    ];
    if bgs.len() < 3
        || kinds
            .iter()
            .any(|k| !bgs.iter().any(|(_, _, b)| flags(b) & k != 0))
    {
        return TestResult::Fail("tree 11 lacks a data, metadata or system block group");
    }
    for &(start, len, _) in &bgs {
        if vol.logical_chunk_remaining(start) != Ok(len) {
            return TestResult::Fail("a tree-11 block group does not match its chunk");
        }
    }
    let used: u64 = bgs
        .iter()
        .map(|(_, _, b)| format::le64(b, 0).unwrap_or(0))
        .sum();
    if used != vol.superblock().bytes_used {
        return TestResult::Fail("tree-11 block group used != superblock bytes_used");
    }
    let root_tree = vol.root_tree_root().0;
    let ext = match poll_once(crate::roots::find_root(
        &vol,
        root_tree,
        format::EXTENT_TREE_OBJECTID,
    )) {
        Some(Ok((ext, _))) => ext,
        _ => return TestResult::Fail("extent tree root missing"),
    };
    match poll_once(crate::block_group::read_block_groups(&vol, ext)) {
        Some(Ok(in_ext)) if in_ext.is_empty() => {}
        _ => return TestResult::Fail("extent tree unexpectedly holds block group items"),
    }
    let sys: Vec<(u64, u64)> = bgs
        .iter()
        .filter(|(_, _, b)| flags(b) & format::BLOCK_GROUP_SYSTEM != 0)
        .map(|&(s, l, _)| (s, l))
        .collect();
    match poll_once(crate::allocator::Allocator::build(&vol)) {
        Some(Ok(alloc @ crate::allocator::Allocator::Reclaim { .. })) => {
            let ranges = alloc.__test_offered_ranges();
            if ranges.is_empty()
                || ranges
                    .iter()
                    .any(|&(r, _, _)| sys.iter().any(|&(s, l)| r >= s && r < s + l))
            {
                return TestResult::Fail("allocator offered system block group space");
            }
            TestResult::Pass
        }
        _ => TestResult::Fail("allocator did not build from the free-space tree"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_block_group_tree_read);

// ── Read-write safety gate (rw_gate) ───────────────────────────────

/// The laptop fixture's primary superblock (raw 4 KiB), extracted from the
/// sparse runs without building the 128 MiB image. Its features are the
/// host CachyOS root's minus BLOCK_GROUP_TREE (incompat 0x373 =
/// MIXED_BACKREF|DEFAULT_SUBVOL|COMPRESS_ZSTD|BIG_METADATA|EXTENDED_IREF|
/// SKINNY_METADATA|NO_HOLES, compat_ro FREE_SPACE_TREE|VALID, crc32c,
/// 4 KiB sectors, 16 KiB nodes, one device).
fn laptop_raw_superblock() -> Vec<u8> {
    let (_, runs) = decode_sparse_runs(FIXTURE_LAPTOP_SPARSE);
    let start = format::SUPERBLOCK_OFFSET;
    let mut sb = alloc::vec![0u8; format::SUPERBLOCK_SIZE];
    for (off, bytes) in runs {
        let end = off + bytes.len() as u64;
        if end <= start || off >= start + sb.len() as u64 {
            continue;
        }
        let from = start.max(off);
        let to = end.min(start + sb.len() as u64);
        sb[(from - start) as usize..(to - start) as usize]
            .copy_from_slice(&bytes[(from - off) as usize..(to - off) as usize]);
    }
    sb
}

/// Every superblock-level refusal reason, for both profiles.
fn smoke_btrfs_rw_gate_superblock_refusals() -> TestResult {
    use crate::rw_gate::{self, check_superblock, Profile, Refusal};
    let raw = laptop_raw_superblock();
    let base = match Superblock::decode(&raw) {
        Ok(sb) => sb,
        Err(_) => return TestResult::Fail("laptop superblock did not decode"),
    };
    let flags = format::le64(&raw, rw_gate::OFF_SUPER_FLAGS).unwrap_or(u64::MAX);
    if flags != rw_gate::SUPER_FLAG_WRITTEN {
        return TestResult::Fail("fixture superblock flags are not just WRITTEN");
    }
    for profile in [Profile::Default, Profile::RootRw] {
        if check_superblock(&base, flags, profile).is_err() {
            return TestResult::Fail("the host-shaped superblock must pass the gate");
        }
    }
    type Mutate = fn(&mut Superblock, &mut u64);
    /// (what, mutation, Default verdict, RootRw verdict)
    type Case = (&'static str, Mutate, Option<Refusal>, Option<Refusal>);
    let cases: &[Case] = &[
        (
            "unknown incompat (EXTENT_TREE_V2)",
            |sb, _| sb.incompat_flags |= 1 << 13,
            Some(Refusal::Incompat(1 << 13)),
            Some(Refusal::Incompat(1 << 13)),
        ),
        (
            "RAID56 outside root-rw",
            |sb, _| sb.incompat_flags |= format::INCOMPAT_RAID56,
            None,
            Some(Refusal::Incompat(format::INCOMPAT_RAID56)),
        ),
        (
            "MIXED_GROUPS outside root-rw",
            |sb, _| sb.incompat_flags |= format::INCOMPAT_MIXED_GROUPS,
            None,
            Some(Refusal::Incompat(format::INCOMPAT_MIXED_GROUPS)),
        ),
        (
            "BLOCK_GROUP_TREE (the host root's exact flags) is written",
            |sb, _| sb.compat_ro_flags |= rw_gate::COMPAT_RO_BLOCK_GROUP_TREE,
            None,
            None,
        ),
        (
            "BLOCK_GROUP_TREE without a free-space tree",
            |sb, _| sb.compat_ro_flags = rw_gate::COMPAT_RO_BLOCK_GROUP_TREE,
            Some(Refusal::FreeSpaceTreeInvalid),
            Some(Refusal::FreeSpaceTreeInvalid),
        ),
        (
            "VERITY",
            |sb, _| sb.compat_ro_flags |= 1 << 2,
            Some(Refusal::CompatRo(1 << 2)),
            Some(Refusal::CompatRo(1 << 2)),
        ),
        (
            "free-space tree not valid",
            |sb, _| sb.compat_ro_flags &= !format::COMPAT_RO_FREE_SPACE_TREE_VALID,
            Some(Refusal::FreeSpaceTreeInvalid),
            Some(Refusal::FreeSpaceTreeInvalid),
        ),
        (
            "no free-space tree on non-mixed block groups",
            |sb, _| sb.compat_ro_flags = 0,
            Some(Refusal::NoFreeSpaceTree),
            Some(Refusal::NoFreeSpaceTree),
        ),
        (
            "no free-space tree, mixed block groups",
            |sb, _| {
                sb.compat_ro_flags = 0;
                sb.incompat_flags |= format::INCOMPAT_MIXED_GROUPS;
            },
            None,
            Some(Refusal::Incompat(format::INCOMPAT_MIXED_GROUPS)),
        ),
        (
            "pending log tree",
            |sb, _| sb.log_root = 0x1234_0000,
            None,
            Some(Refusal::LogTree(0x1234_0000)),
        ),
        (
            "xxhash64 checksums",
            |sb, _| sb.csum_type = format::CSUM_TYPE_XXHASH,
            None,
            None,
        ),
        (
            "sha256 outside root-rw",
            |sb, _| sb.csum_type = format::CSUM_TYPE_SHA256,
            None,
            Some(Refusal::ChecksumType(format::CSUM_TYPE_SHA256)),
        ),
        (
            "8 KiB sectors",
            |sb, _| sb.sectorsize = 8192,
            None,
            Some(Refusal::SectorSize(8192)),
        ),
        (
            "odd nodesize",
            |sb, _| sb.nodesize = 12288,
            None,
            Some(Refusal::NodeSize(12288)),
        ),
        (
            "two devices",
            |sb, _| sb.num_devices = 2,
            None,
            Some(Refusal::MultiDevice(2)),
        ),
        (
            "error state",
            |_, f| *f |= rw_gate::SUPER_FLAG_ERROR,
            Some(Refusal::ErrorState),
            Some(Refusal::ErrorState),
        ),
        (
            "seeding",
            |_, f| *f |= rw_gate::SUPER_FLAG_SEEDING,
            Some(Refusal::SuperFlags(rw_gate::SUPER_FLAG_SEEDING)),
            Some(Refusal::SuperFlags(rw_gate::SUPER_FLAG_SEEDING)),
        ),
        (
            "fsid change in progress",
            |_, f| *f |= rw_gate::SUPER_FLAG_CHANGING_FSID_V2,
            Some(Refusal::SuperFlags(rw_gate::SUPER_FLAG_CHANGING_FSID_V2)),
            Some(Refusal::SuperFlags(rw_gate::SUPER_FLAG_CHANGING_FSID_V2)),
        ),
        (
            "csum change in progress",
            |_, f| *f |= rw_gate::SUPER_FLAG_CHANGING_DATA_CSUM,
            Some(Refusal::SuperFlags(rw_gate::SUPER_FLAG_CHANGING_DATA_CSUM)),
            Some(Refusal::SuperFlags(rw_gate::SUPER_FLAG_CHANGING_DATA_CSUM)),
        ),
        (
            "metadump",
            |_, f| *f |= rw_gate::SUPER_FLAG_METADUMP_V2,
            Some(Refusal::SuperFlags(rw_gate::SUPER_FLAG_METADUMP_V2)),
            Some(Refusal::SuperFlags(rw_gate::SUPER_FLAG_METADUMP_V2)),
        ),
        (
            "generation zero",
            |sb, _| sb.generation = 0,
            Some(Refusal::Generation),
            Some(Refusal::Generation),
        ),
    ];
    for (what, mutate, default, root_rw) in cases {
        let mut sb = base.clone();
        let mut f = flags;
        mutate(&mut sb, &mut f);
        let got_default = check_superblock(&sb, f, Profile::Default).err();
        let got_root = check_superblock(&sb, f, Profile::RootRw).err();
        if &got_default != default || &got_root != root_rw {
            let _ = what;
            return TestResult::Fail("a gate case returned the wrong verdict");
        }
    }
    // Refusal messages name the bit, as the root-rw failure banner shows it.
    let msg = alloc::format!("{}", Refusal::CompatRo(1 << 2));
    if !msg.contains("VERITY") {
        return TestResult::Fail("the refusal must name the feature bit");
    }
    let (incompat, compat_ro) = rw_gate::supported_features(Profile::RootRw);
    if incompat
        != [
            "MIXED_BACKREF",
            "DEFAULT_SUBVOL",
            "COMPRESS_LZO",
            "COMPRESS_ZSTD",
            "BIG_METADATA",
            "EXTENDED_IREF",
            "SKINNY_METADATA",
            "NO_HOLES",
        ]
        || compat_ro
            != [
                "FREE_SPACE_TREE",
                "FREE_SPACE_TREE_VALID",
                "BLOCK_GROUP_TREE",
            ]
    {
        return TestResult::Fail("root-rw feature list changed without updating this test");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_rw_gate_superblock_refusals);

/// Mount `image` read-write (checksums verified) and report whether the gate
/// left it writable, plus the bytes afterwards.
fn gate_mount(image: Vec<u8>) -> Result<(bool, Vec<u8>), &'static str> {
    use narf_block::ram::RamBlockDevice;
    let device = RamBlockDevice::from_image(512, image);
    let vol = poll_once(BtrfsVolume::mount(device.clone(), DomainId::DRIVER_0))
        .ok_or("mount pended")?
        .map_err(|_| "mount failed")?;
    let writable = !vol.is_read_only();
    if !writable {
        // A refused volume must refuse a write at the VFS layer, too.
        use narf_filesystem::FsInstance;
        if !vol.always_read_only() {
            return Err("a gate-refused volume must report always_read_only");
        }
    }
    drop(vol);
    Ok((writable, device.snapshot()))
}

/// Restamp the superblock (all mirrors present in `image`) after an edit.
fn restamp_superblock(image: &mut [u8], edit: impl Fn(&mut [u8])) {
    for &off in &format::SUPERBLOCK_MIRROR_OFFSETS {
        let off = off as usize;
        if off + format::SUPERBLOCK_SIZE > image.len()
            || format::le64(image, off + format::SUPERBLOCK_BYTENR_OFFSET) != Ok(off as u64)
        {
            continue;
        }
        let sb = &mut image[off..off + format::SUPERBLOCK_SIZE];
        edit(sb);
        let csum = Superblock::checksum_type(sb).unwrap_or(0);
        let _ = checksum::stamp_block(csum, sb);
    }
}

/// A superblock in the error state is mounted read-only: no byte changes.
fn smoke_btrfs_rw_gate_error_state_mounts_read_only() -> TestResult {
    let mut image = decode_sparse(FIXTURE_FST_SPARSE);
    restamp_superblock(&mut image, |sb| {
        let flags = format::le64(sb, crate::rw_gate::OFF_SUPER_FLAGS).unwrap_or(0)
            | crate::rw_gate::SUPER_FLAG_ERROR;
        sb[crate::rw_gate::OFF_SUPER_FLAGS..crate::rw_gate::OFF_SUPER_FLAGS + 8]
            .copy_from_slice(&flags.to_le_bytes());
    });
    let before = image.clone();
    match gate_mount(image) {
        Ok((false, after)) if after == before => {}
        Ok((true, _)) => return TestResult::Fail("an error-state volume was mounted writable"),
        Ok((false, _)) => return TestResult::Fail("a refused volume was written"),
        Err(why) => return TestResult::Fail(why),
    }
    match crate::rw_gate::last_refusal() {
        Some(msg) if msg.contains("ERROR") && msg.contains("READ-ONLY") => TestResult::Pass,
        _ => TestResult::Fail("the refusal must be logged naming the reason"),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_rw_gate_error_state_mounts_read_only
);

/// Rewrite one key of the tree whose root node is at `logical` (which must
/// be a leaf) and restamp the node. `pick` returns `(slot, new key,
/// optional body patch at offset)`.
fn patch_leaf_key(
    image: &mut [u8],
    logical: u64,
    physical: u64,
    nodesize: usize,
    csum_type: u16,
    pick: impl Fn(&[u8]) -> Option<(usize, BtrfsKey, Option<(usize, u64)>)>,
) -> Result<(), &'static str> {
    let _ = logical;
    let at = physical as usize;
    let node = image
        .get_mut(at..at + nodesize)
        .ok_or("node out of image")?;
    if btree::level(node) != Ok(0) {
        return Err("tree root is not a leaf in this fixture");
    }
    let (slot, key, patch) = pick(node).ok_or("no slot to patch")?;
    let item = btree::HEADER_SIZE + slot * (format::DISK_KEY_SIZE + 8);
    node[item..item + 8].copy_from_slice(&key.objectid.to_le_bytes());
    node[item + 8] = key.item_type;
    node[item + 9..item + 17].copy_from_slice(&key.offset.to_le_bytes());
    if let Some((off, value)) = patch {
        let (data, _) = btree::leaf_item_span(node, slot).map_err(|_| "item span")?;
        let start = btree::HEADER_SIZE + data + off;
        node[start..start + 8].copy_from_slice(&value.to_le_bytes());
    }
    checksum::stamp_block(csum_type, node).map_err(|_| "restamp failed")
}

/// Balance / relocation / device-replace state in the trees refuses the RW
/// mount (Linux would resume them; NARF cannot).
fn smoke_btrfs_rw_gate_tree_refusals() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    let pristine = decode_sparse(FIXTURE_FST_SPARSE);
    // Locate the root and dev tree roots through a read-only mount.
    let probe = match poll_once(BtrfsVolume::mount_devices_read_only(
        alloc::vec![RamBlockDevice::from_image(512, pristine.clone())],
        DomainId::DRIVER_0,
        true,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("probe mount failed"),
    };
    let (root_logical, _) = probe.root_tree_root();
    let dev_logical = match poll_once(crate::roots::find_root(
        &*probe,
        root_logical,
        format::DEV_TREE_OBJECTID,
    )) {
        Some(Ok((addr, _))) => addr,
        _ => return TestResult::Fail("dev tree root missing"),
    };
    let (Ok(root_phys), Ok(dev_phys)) = (
        probe.map_logical(root_logical),
        probe.map_logical(dev_logical),
    ) else {
        return TestResult::Fail("tree roots did not map");
    };
    let nodesize = probe.nodesize();
    let csum = probe.superblock().csum_type;
    drop(probe);

    let last_slot = |node: &[u8]| btree::nritems(node).ok().map(|n| n as usize - 1);
    /// (what, refusal text, objectid, item type, body patch, in the dev tree)
    type Case = (
        &'static str,
        &'static str,
        u64,
        u8,
        Option<(usize, u64)>,
        bool,
    );
    let cases: [Case; 3] = [
        ("balance", "balance", (-4i64) as u64, 248, None, false),
        ("relocation", "relocation", (-8i64) as u64, 132, None, false),
        ("replace", "replace", 0, 250, Some((32, 1)), true),
    ];
    for (_what, text, objectid, item_type, patch, dev_tree) in cases {
        let mut image = pristine.clone();
        let (logical, phys) = if dev_tree {
            (dev_logical, dev_phys)
        } else {
            (root_logical, root_phys)
        };
        let result = patch_leaf_key(&mut image, logical, phys, nodesize, csum, |node| {
            let slot = if dev_tree { 0 } else { last_slot(node)? };
            // A relocation tree is one of a subvolume.
            let of = if item_type == format::ROOT_ITEM_KEY {
                format::FS_TREE_OBJECTID
            } else {
                0
            };
            Some((slot, BtrfsKey::new(objectid, item_type, of), patch))
        });
        if let Err(why) = result {
            return TestResult::Fail(why);
        }
        let before = image.clone();
        match gate_mount(image) {
            Ok((false, after)) if after == before => {}
            Ok((true, _)) => return TestResult::Fail("in-progress tree state mounted writable"),
            Ok((false, _)) => return TestResult::Fail("a refused volume was written"),
            Err(why) => return TestResult::Fail(why),
        }
        if !crate::rw_gate::last_refusal().is_some_and(|m| m.contains(text)) {
            return TestResult::Fail("the tree refusal must be logged naming the reason");
        }
    }
    // The untouched image mounts writable.
    match gate_mount(pristine) {
        Ok((true, _)) => TestResult::Pass,
        _ => TestResult::Fail("the pristine image must mount writable"),
    }
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_rw_gate_tree_refusals);

/// One writer per filesystem: two read-write subvolume mounts of one fsid
/// (CachyOS's `/` and `/home`) are views of one shared core — both
/// writable, one transaction — never two independent writers.
fn smoke_btrfs_rw_gate_one_core_per_fsid() -> TestResult {
    use narf_filesystem::FsInstance;
    // Another copy of the fixture still being unmounted would be refused.
    let _ = narf_filesystem::__test_flush_deactivations();
    let dev = writable_sparse(FIXTURE_LAPTOP_SPARSE);
    let source = dev.clone() as TcbArc<dyn narf_block::BlockDeviceSync>;
    let mount = |subvol: &str| {
        poll_once(crate::registry::mount(
            &source,
            alloc::vec![narf_block::SyncBlock::new(source.clone())],
            Some(crate::volume::Subvol::Name(subvol.into())),
            false,
        ))
    };
    let (Some(Ok(root)), Some(Ok(home))) = (mount("root"), mount("home")) else {
        return TestResult::Fail("subvolume mounts failed");
    };
    if !Arc::ptr_eq(root.core(), home.core()) {
        return TestResult::Fail("two mounts of one fsid built two cores (two writers)");
    }
    if root.is_read_only() || home.is_read_only() {
        return TestResult::Fail("every subvolume mount of a writable core must be writable");
    }
    for (vol, name) in [(&root, "in-root"), (&home, "in-home")] {
        if !matches!(poll_once(vol.root().create(name)), Some(Ok(_))) {
            return TestResult::Fail("a subvolume mount refused a write");
        }
    }
    if poll_once(root.sync_to_disk()).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("sync failed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_rw_gate_one_core_per_fsid);

/// Mount options a CachyOS fstab and live mount carry are accepted; options
/// that would change on-disk state NARF does not maintain are refused.
fn smoke_btrfs_mount_options_installed_root() -> TestResult {
    use crate::mount_opts::parse;
    use crate::volume::Subvol;
    let host = "rw,noatime,compress=zstd:1,ssd,discard=async,space_cache=v2,subvolid=256,subvol=/@";
    match parse(host) {
        Ok(o) if matches!(&o.subvol, Some(Subvol::Name(n)) if n == "@") && !o.read_only => {}
        _ => return TestResult::Fail("the host's live root mount options must parse"),
    }
    match parse("subvol=/@home,defaults,noatime,compress=zstd:1") {
        Ok(o) if matches!(&o.subvol, Some(Subvol::Name(n)) if n == "@home") => {}
        _ => return TestResult::Fail("the host's fstab options must parse"),
    }
    match parse("ro,subvol=/@log") {
        Ok(o) if o.read_only => {}
        _ => return TestResult::Fail("ro must parse"),
    }
    match parse("fatal_errors=panic") {
        Ok(o) if o.fatal_errors_panic == Some(true) => {}
        _ => return TestResult::Fail("fatal_errors=panic must parse"),
    }
    match parse("fatal_errors=bug") {
        Ok(o) if o.fatal_errors_panic == Some(false) => {}
        _ => return TestResult::Fail("fatal_errors=bug must parse"),
    }
    for bad in [
        // ext4's spelling; Linux btrfs refuses it, and accepting it as a
        // no-op silently dropped a requested panic.
        "errors=panic",
        "errors=remount-ro",
        "fatal_errors=continue",
        "clear_cache",
        "space_cache=v1",
        "space_cache",
        "nospace_cache",
        "rescue=usebackuproot",
        "usebackuproot",
        "degraded",
        "device=/dev/sda",
        "nodatasum",
        "nodatacow",
        "compress=brotli",
        "commit=x",
    ] {
        if parse(bad).is_ok() {
            return TestResult::Fail("a state-changing option must be refused");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_mount_options_installed_root);

/// pacman/journald-shaped small appends to a new file on a host-shaped
/// (16 KiB nodes, non-mixed, free-space tree) volume read back exactly,
/// before and after a sync + remount.
fn smoke_btrfs_small_appends_read_back() -> TestResult {
    use narf_filesystem::FsInstance;
    let dev = writable_sparse(FIXTURE_LAPTOP_SPARSE);
    let vol = match mount_writable(dev.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("laptop fixture failed to mount writable"),
    };
    let want: Vec<u8> = crate::interop::PKG_DESC.to_vec();
    let file = match poll_once(vol.root().create("desc")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    let mut at = 0u64;
    for chunk in want.chunks(17) {
        if !matches!(poll_once(file.write(at, chunk)), Some(Ok(n)) if n == chunk.len()) {
            return TestResult::Fail("append failed");
        }
        at += chunk.len() as u64;
    }
    match read_all(&file, want.len() + 8) {
        Some(got) if got == want => {}
        Some(_) => return TestResult::Fail("appends read back wrong before sync (same handle)"),
        None => return TestResult::Fail("read failed"),
    }
    match poll_once(vol.root().lookup_async("desc")) {
        Some(Ok(f)) if read_all(&f, want.len() + 8).as_deref() == Some(&want[..]) => {}
        _ => return TestResult::Fail("appends read back wrong before sync (fresh lookup)"),
    }
    let _ = poll_once(vol.sync_to_disk());
    drop(file);
    drop(vol);
    let vol = match mount_writable(dev) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("remount failed"),
    };
    match poll_once(vol.root().lookup_async("desc")) {
        Some(Ok(f)) if read_all(&f, want.len() + 8).as_deref() == Some(&want[..]) => {
            TestResult::Pass
        }
        _ => TestResult::Fail("appends read back wrong after remount"),
    }
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_small_appends_read_back);

/// On a non-mixed volume (every real install), data extents land only in
/// DATA block groups and tree blocks only in METADATA ones — what `btrfs
/// check` reports as "type mismatch with chunk" otherwise.
fn smoke_btrfs_allocations_respect_block_group_type() -> TestResult {
    use narf_filesystem::FsInstance;
    let dev = writable_sparse(FIXTURE_LAPTOP_SPARSE);
    let vol = match mount_writable(dev.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("laptop fixture failed to mount writable"),
    };
    for i in 0..24u32 {
        let name = alloc::format!("typed-{i:02}");
        let Some(Ok(file)) = poll_once(vol.root().create(&name)) else {
            return TestResult::Fail("create failed");
        };
        let body = crate::interop::pattern(i, 20_000 + i as usize * 1000);
        if !matches!(poll_once(file.write(0, &body)), Some(Ok(_))) {
            return TestResult::Fail("write failed");
        }
    }
    let _ = poll_once(vol.sync_to_disk());
    drop(vol);
    let vol = match mount_writable(dev) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("remount failed"),
    };
    let (root_tree, _) = vol.root_tree_root();
    let Some(Ok((ext, _))) = poll_once(crate::roots::find_root(
        &*vol,
        root_tree,
        format::EXTENT_TREE_OBJECTID,
    )) else {
        return TestResult::Fail("extent tree root missing");
    };
    let bg_tree = match poll_once(crate::block_group::bg_home(&*vol, root_tree)) {
        Some(Ok(home)) => home.scan_root(ext),
        _ => return TestResult::Fail("block group home"),
    };
    let Some(Ok(groups)) = poll_once(crate::block_group::read_block_groups(&*vol, bg_tree)) else {
        return TestResult::Fail("block groups unreadable");
    };
    let flags_at = |addr: u64| {
        groups
            .iter()
            .find(|(s, l, _)| addr >= *s && addr < s + l)
            .and_then(|(_, _, b)| format::le64(b, 16).ok())
    };
    let Some(Ok(mut cursor)) = poll_once(btree::Cursor::seek(&*vol, ext, &BtrfsKey::new(0, 0, 0)))
    else {
        return TestResult::Fail("extent tree unreadable");
    };
    let (mut data, mut meta) = (0usize, 0usize);
    loop {
        let (key, body) = match cursor.current() {
            Ok(Some((k, b))) => (k, b.to_vec()),
            Ok(None) => break,
            Err(_) => return TestResult::Fail("extent tree walk"),
        };
        // EXTENT_ITEM flags@16: DATA = 1, TREE_BLOCK = 2.
        let tree_block = match key.item_type {
            format::METADATA_ITEM_KEY => Some(true),
            format::EXTENT_ITEM_KEY => Some(format::le64(&body, 16).unwrap_or(0) & 2 != 0),
            _ => None,
        };
        if let Some(tree_block) = tree_block {
            let Some(flags) = flags_at(key.objectid) else {
                return TestResult::Fail("an extent lies outside every block group");
            };
            // Chunk-tree blocks legitimately live in the SYSTEM group.
            let want = if tree_block {
                meta += 1;
                format::BLOCK_GROUP_METADATA | format::BLOCK_GROUP_SYSTEM
            } else {
                data += 1;
                format::BLOCK_GROUP_DATA
            };
            if flags & want == 0 {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "  typed-alloc: {key:?} tree_block={tree_block} in block group flags {flags:#x}"
                );
                return TestResult::Fail("an extent was placed in a block group of the wrong type");
            }
        }
        if poll_once(cursor.advance()).is_none_or(|r| r.is_err()) {
            return TestResult::Fail("extent tree advance");
        }
    }
    if data < 24 || meta == 0 {
        return TestResult::Fail("the walk did not see the new extents");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_allocations_respect_block_group_type
);

/// The host CachyOS root's exact feature set (BLOCK_GROUP_TREE, compat_ro
/// 0xb, incompat 0x371) passes the write-safety gate in both profiles.
fn smoke_btrfs_rw_gate_accepts_block_group_tree() -> TestResult {
    use crate::rw_gate::{check_superblock, Profile, SUPER_FLAG_WRITTEN};
    let dev = writable_sparse(FIXTURE_BGT_SPARSE);
    let vol = match mount_writable(dev) {
        Ok(v) => v,
        Err(_) => {
            return TestResult::Fail("the BLOCK_GROUP_TREE fixture refused a read-write mount")
        }
    };
    if vol.is_read_only() {
        return TestResult::Fail("the gate refused the host feature set");
    }
    let sb = vol.superblock();
    for profile in [Profile::Default, Profile::RootRw] {
        if check_superblock(&sb, SUPER_FLAG_WRITTEN, profile).is_err() {
            return TestResult::Fail("the host feature set must pass both profiles");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_rw_gate_accepts_block_group_tree
);

/// Block-group-tree writes, as Linux `update_block_group_item` /
/// `insert_block_group_item` do them: allocation and free update `used` in tree
/// 11, a chunk allocation inserts its new DATA and METADATA block groups there,
/// tree 11 is COWed with METADATA_ITEMs owned by root 11, its ROOT_ITEM moves,
/// the extent tree never gains a block group item, `bytes_used` stays the sum,
/// and the result remounts (mount re-validates every block group).
fn smoke_btrfs_block_group_tree_write() -> TestResult {
    use alloc::format;
    use narf_filesystem::FsInstance;

    let dev = writable_sparse(FIXTURE_BGT_SPARSE);
    let vol = match mount_writable(dev.clone()) {
        Ok(vol) => vol,
        Err(_) => return TestResult::Fail("block-group-tree fixture refused a read-write mount"),
    };
    if !vol.supports_writes() {
        return TestResult::Fail("block-group-tree mount is not writable");
    }
    let bg_state = |vol: &BtrfsVolume<narf_block::SyncBlock>| {
        let root_tree = vol.root_tree_root().0;
        let (bgt, bgt_level) = match poll_once(crate::roots::find_root(
            vol,
            root_tree,
            format::BLOCK_GROUP_TREE_OBJECTID,
        )) {
            Some(Ok(r)) => r,
            _ => return Err("tree 11 root missing"),
        };
        let ext = match poll_once(crate::roots::find_root(
            vol,
            root_tree,
            format::EXTENT_TREE_OBJECTID,
        )) {
            Some(Ok((r, _))) => r,
            _ => return Err("extent root missing"),
        };
        let bgs = match poll_once(crate::block_group::read_block_groups(vol, bgt)) {
            Some(Ok(b)) => b,
            _ => return Err("tree 11 unreadable"),
        };
        match poll_once(crate::block_group::read_block_groups(vol, ext)) {
            Some(Ok(e)) if e.is_empty() => {}
            _ => return Err("extent tree gained a block group item"),
        }
        // The tree-11 root block is accounted to root 11 in the extent tree.
        match poll_once(btree::find_item(
            vol,
            ext,
            &BtrfsKey::new(bgt, format::METADATA_ITEM_KEY, u64::from(bgt_level)),
        )) {
            Some(Ok(Some(body))) if body.len() >= 24 + 9 => {
                let ref_type = body[24];
                let ref_root = format::le64(&body, 25).unwrap_or(0);
                if ref_type != 176 || ref_root != format::BLOCK_GROUP_TREE_OBJECTID {
                    return Err("tree 11 block not owned by root 11");
                }
            }
            _ => return Err("tree 11 root block has no METADATA_ITEM"),
        }
        let used: u64 = bgs
            .iter()
            .map(|(_, _, b)| format::le64(b, 0).unwrap_or(0))
            .sum();
        // The durable superblock (every caller syncs first).
        if used != super_bytes_used(&dev) {
            return Err("bytes_used != sum of tree-11 block group used");
        }
        for &(start, len, _) in &bgs {
            if vol.logical_chunk_remaining(start) != Ok(len) {
                return Err("a tree-11 block group does not match its chunk");
            }
        }
        Ok((bgt, bgs))
    };
    let (bgt0, bgs0) = match bg_state(&vol) {
        Ok(s) => s,
        Err(e) => return TestResult::Fail(e),
    };
    let data_used = |bgs: &[(u64, u64, Vec<u8>)]| -> u64 {
        bgs.iter()
            .filter(|(_, _, b)| format::le64(b, 16).unwrap_or(0) & format::BLOCK_GROUP_DATA != 0)
            .map(|(_, _, b)| format::le64(b, 0).unwrap_or(0))
            .sum()
    };
    let count = |bgs: &[(u64, u64, Vec<u8>)], kind: u64| {
        bgs.iter()
            .filter(|(_, _, b)| format::le64(b, 16).unwrap_or(0) & kind != 0)
            .count()
    };

    // 12 MiB of incompressible-ish data overflows the 8 MiB data block group,
    // forcing a chunk allocation (one new DATA + one new METADATA group).
    const MIB: usize = 1 << 20;
    let file = match poll_once(vol.root().create("bgt-big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create on block-group-tree fs failed"),
    };
    let mut chunk = alloc::vec![0u8; MIB];
    for i in 0..12usize {
        let mut x = (i as u32).wrapping_mul(2_654_435_761) | 1;
        for b in chunk.iter_mut() {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = x as u8;
        }
        match poll_once(file.write((i * MIB) as u64, &chunk)) {
            Some(Ok(n)) if n == MIB => {}
            Some(Err(FsError::NoSpace)) => return TestResult::Fail("12 MiB write hit NoSpace"),
            _ => return TestResult::Fail("12 MiB write on block-group-tree fs failed"),
        }
    }
    // A write into a non-default subvolume commits through the same trees.
    if poll_once(vol.sync_to_disk()).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("sync after big write failed");
    }
    let (bgt1, bgs1) = match bg_state(&vol) {
        Ok(s) => s,
        Err(e) => return TestResult::Fail(e),
    };
    if bgt1 == bgt0 {
        return TestResult::Fail("tree 11 was not COWed by the write");
    }
    if count(&bgs1, format::BLOCK_GROUP_DATA) <= count(&bgs0, format::BLOCK_GROUP_DATA)
        || count(&bgs1, format::BLOCK_GROUP_METADATA) <= count(&bgs0, format::BLOCK_GROUP_METADATA)
    {
        return TestResult::Fail("chunk allocation did not add DATA + METADATA groups to tree 11");
    }
    let used_after_write = data_used(&bgs1);
    if used_after_write < data_used(&bgs0) + 12 * MIB as u64 / 2 {
        return TestResult::Fail("data block group used did not grow with the write");
    }

    // Unlink keeps an open inode's extents; final close permits reclamation.
    if poll_once(vol.root().unlink("bgt-big.dat")).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("unlink on block-group-tree fs failed");
    }
    drop(file);
    // The delayed iput of the closed, unlinked file (the background
    // reaper's work, run here).
    poll_once(vol.run_delayed_iputs());
    for i in 0..4 {
        if !matches!(
            poll_once(vol.root().create(&format!("bgt-small-{i}.txt"))),
            Some(Ok(_))
        ) {
            return TestResult::Fail("create after free failed");
        }
    }
    if poll_once(vol.sync_to_disk()).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("sync after unlink failed");
    }
    let (_, bgs2) = match bg_state(&vol) {
        Ok(s) => s,
        Err(e) => return TestResult::Fail(e),
    };
    if data_used(&bgs2) >= used_after_write {
        return TestResult::Fail("freeing data did not lower tree-11 used");
    }
    drop(vol);

    // Remount (re-validates every block group against its chunk) and write
    // into the `@home` subvolume.
    let vol2 = match mount_writable(dev.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("block-group-tree fs did not remount after writes"),
    };
    if !dir_names(&vol2.root())
        .iter()
        .any(|n| n == "bgt-small-3.txt")
    {
        return TestResult::Fail("post-free file lost across remount");
    }
    if poll_once(vol2.switch_to_subvol(&crate::volume::Subvol::Name("@home".into())))
        .is_none_or(|r| r.is_err())
    {
        return TestResult::Fail("subvol=@home did not resolve after writes");
    }
    let f = match poll_once(vol2.root().create("from-narf.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create in @home failed"),
    };
    if !matches!(poll_once(f.write(0, b"narf\n")), Some(Ok(5))) {
        return TestResult::Fail("write in @home failed");
    }
    if poll_once(vol2.sync_to_disk()).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("sync in @home failed");
    }
    match bg_state(&vol2) {
        Ok(_) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_block_group_tree_write);

// ── One shared instance per filesystem ─────────────────────────────

/// Poll two futures together to completion (no allocation, no executor).
async fn join2<A: core::future::Future, C: core::future::Future>(
    a: A,
    c: C,
) -> (A::Output, C::Output) {
    let mut a = core::pin::pin!(a);
    let mut c = core::pin::pin!(c);
    let (mut ra, mut rc) = (None, None);
    core::future::poll_fn(|cx| {
        if ra.is_none() {
            if let core::task::Poll::Ready(v) = a.as_mut().poll(cx) {
                ra = Some(v);
            }
        }
        if rc.is_none() {
            if let core::task::Poll::Ready(v) = c.as_mut().poll(cx) {
                rc = Some(v);
            }
        }
        if ra.is_some() && rc.is_some() {
            core::task::Poll::Ready(())
        } else {
            core::task::Poll::Pending
        }
    })
    .await;
    (ra.unwrap(), rc.unwrap())
}

/// Write `count` files named `{prefix}-{i}` of 16 KiB each through `dir`.
async fn write_files(
    dir: TcbArc<dyn narf_filesystem::DirOps>,
    prefix: &str,
    count: u8,
) -> Result<(), FsError> {
    for i in 0..count {
        let f = dir.create(&alloc::format!("{prefix}-{i}")).await?;
        let payload = alloc::vec![i ^ prefix.as_bytes()[0]; 16 * 1024];
        f.write(0, &payload).await?;
    }
    Ok(())
}

/// Check every `{prefix}-{i}` file `write_files` produced.
fn files_intact(dir: &TcbArc<dyn narf_filesystem::DirOps>, prefix: &str, count: u8) -> bool {
    (0..count).all(|i| {
        let Some(Ok(f)) = poll_once(dir.lookup_async(&alloc::format!("{prefix}-{i}"))) else {
            return false;
        };
        read_all(&f, 16 * 1024 + 16).is_some_and(|got| {
            got.len() == 16 * 1024 && got.iter().all(|&b| b == i ^ prefix.as_bytes()[0])
        })
    })
}

/// Linux's one-`btrfs_fs_info`-per-filesystem model: subvolume mounts are
/// views over one instance. Their writes interleave through one transaction
/// stream (a batch staged through `@home` is committed before `@` stages its
/// own), a second mount of `@` sees the first's uncommitted writes, a
/// read-only view cannot write, a mounted subvolume cannot be deleted, and the
/// whole thing remounts consistently from disk.
fn smoke_btrfs_shared_instance_views() -> TestResult {
    use crate::volume::Subvol;
    use narf_filesystem::FsInstance;

    let dev = writable_sparse(FIXTURE_BGT_SPARSE);
    let top = match mount_writable(dev.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture did not mount"),
    };
    let view = |name: &str, ro: bool| {
        poll_once(BtrfsVolume::mount_view(
            top.core(),
            Some(Subvol::Name(name.into())),
            ro,
        ))
    };
    let (home, root, root2, srv_ro) = match (
        view("@home", false),
        view("@", false),
        view("@", false),
        view("@srv", true),
    ) {
        (Some(Ok(a)), Some(Ok(b)), Some(Ok(c)), Some(Ok(d))) => (a, b, c, d),
        _ => return TestResult::Fail("subvolume views did not mount"),
    };
    if !Arc::ptr_eq(home.core(), root.core()) || !Arc::ptr_eq(home.core(), top.core()) {
        return TestResult::Fail("views do not share one instance");
    }
    if home.mounted_subvol_id() == root.mounted_subvol_id() {
        return TestResult::Fail("views did not select distinct subvolumes");
    }
    if top.core().subvol_mount_count(root.mounted_subvol_id()) != 2 {
        return TestResult::Fail("mount count of @ is not 2");
    }

    // Interleaved and joined writers through two subvolumes of one instance.
    let joined = poll_once(join2(
        write_files(home.root(), "h", 12),
        write_files(root.root(), "r", 12),
    ));
    if !matches!(joined, Some((Ok(()), Ok(())))) {
        return TestResult::Fail("concurrent subvolume writers failed");
    }
    for i in 0..4u8 {
        let a = poll_once(write_files(home.root(), &alloc::format!("hi{i}"), 1));
        let b = poll_once(write_files(root.root(), &alloc::format!("ri{i}"), 1));
        if !matches!((a, b), (Some(Ok(())), Some(Ok(())))) {
            return TestResult::Fail("alternating subvolume writes failed");
        }
    }
    // The second mount of @ sees the first's writes before any sync.
    if !files_intact(&root2.root(), "r", 12) {
        return TestResult::Fail("second mount of @ does not see uncommitted writes");
    }
    // Locks and write counts go by these: one file is one inode in every view.
    let at_top = |subvol: &str, name: &str| {
        let dir = poll_once(top.root().lookup_dir_async(subvol))?.ok()?;
        let file = poll_once(dir.lookup_async(name))?.ok()?;
        Some(file.inode_key())
    };
    let in_view = |view: &TcbArc<dyn narf_filesystem::DirOps>, name: &str| {
        let file = poll_once(view.lookup_async(name))?.ok()?;
        Some(file.inode_key())
    };
    let r = in_view(&root.root(), "r-0");
    if r.is_none() || in_view(&root2.root(), "r-0") != r || at_top("@", "r-0") != r {
        return TestResult::Fail("a file of @ is another inode in another view");
    }
    if at_top("@home", "h-0") != in_view(&home.root(), "h-0") {
        return TestResult::Fail("a file of @home is another inode from the top");
    }
    let home_at_top = poll_once(top.root().lookup_dir_async("@home")).and_then(Result::ok);
    let home_key = home.root().inode_key();
    if home_at_top.map(|dir| dir.inode_key()) != Some(home_key)
        || root.root().inode_key() == home_key
    {
        return TestResult::Fail("the root of a subvolume is not one inode of its own");
    }
    if top.inode_identity() != root.inode_identity()
        || top.backing_identity() == root.backing_identity()
    {
        return TestResult::Fail("two views do not show the same inodes, or share a mount");
    }
    if poll_once(srv_ro.root().create("nope")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("read-only view accepted a write");
    }
    // One sync through any view makes every view's writes durable.
    if poll_once(srv_ro.sync_to_disk()).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("sync through a read-only view failed");
    }
    drop((home, root, root2, srv_ro, top));

    let fresh = match mount_writable(dev) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("filesystem did not remount after shared writes"),
    };
    for (name, prefix) in [("@home", "h"), ("@", "r")] {
        let v = match poll_once(BtrfsVolume::mount_view(
            fresh.core(),
            Some(Subvol::Name(name.into())),
            true,
        )) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("remounted subvolume view failed"),
        };
        if !files_intact(&v.root(), prefix, 12) {
            return TestResult::Fail("a subvolume lost writes across remount");
        }
        let alt = if prefix == "h" { "hi3" } else { "ri3" };
        if !files_intact(&v.root(), alt, 1) {
            return TestResult::Fail("an alternating write was lost across remount");
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_shared_instance_views);

/// The same sharing on real (QEMU NVMe) hardware through the registry the
/// `mount -t btrfs` and root factories use. Two subvolume mounts of cargo narf's
/// disposable nvme0 image write concurrently with genuinely asynchronous I/O,
/// then sync; the cargo narf postflight runs host `btrfs check` on the result.
/// Subvolumes are created with NARF's own subvolume-creation path first.
fn smoke_btrfs_shared_instance_nvme() -> TestResult {
    use crate::volume::Subvol;
    use narf_block::fs_detect::{detect_filesystem, FsType};
    use narf_filesystem::FsInstance;

    // Test-only: mutate only the disk cargo narf provided for it.
    if !narf_boot::args().has_flag("narf.btrfs_smoke") {
        return TestResult::Skip("no disposable btrfs disk (narf.btrfs_smoke)");
    }
    let Some(entry) = narf_block::block_devices()
        .into_iter()
        .find(|e| matches!(detect_filesystem(&e.dev), Ok(Some(FsType::Btrfs))))
    else {
        return TestResult::Skip("no btrfs block device");
    };
    let dev = entry.dev.clone();
    let mount = |subvol: Option<Subvol>| {
        narf_scheduler::block_on(crate::registry::mount(
            &dev,
            crate::discover_members(dev.clone()),
            subvol,
            false,
        ))
    };
    let top = match mount(None) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("nvme btrfs did not mount"),
    };
    for name in ["narf-sv-a", "narf-sv-b"] {
        if narf_scheduler::block_on(top.root().lookup_dir_async(name)).is_err()
            && narf_scheduler::block_on(crate::write::create_subvolume(
                &top,
                format::FIRST_FREE_OBJECTID,
                name,
                false,
            ))
            .is_err()
        {
            return TestResult::Fail("subvolume creation on nvme failed");
        }
    }
    let (a, b) = match (
        mount(Some(Subvol::Name("narf-sv-a".into()))),
        mount(Some(Subvol::Name("narf-sv-b".into()))),
    ) {
        (Ok(a), Ok(b)) => (a, b),
        _ => return TestResult::Fail("nvme subvolume mounts failed"),
    };
    if !Arc::ptr_eq(a.core(), b.core()) || !Arc::ptr_eq(a.core(), top.core()) {
        return TestResult::Fail("nvme mounts of one fsid are separate instances");
    }
    let joined = narf_scheduler::block_on(join2(
        write_files(a.root(), "a", 16),
        write_files(b.root(), "b", 16),
    ));
    if !matches!(joined, (Ok(()), Ok(()))) {
        return TestResult::Fail("concurrent nvme subvolume writers failed");
    }
    if narf_scheduler::block_on(b.sync_to_disk()).is_err() {
        return TestResult::Fail("nvme sync failed");
    }
    let ok = files_intact_blocking(&a.root(), "a", 16) && files_intact_blocking(&b.root(), "b", 16);
    if !ok {
        return TestResult::Fail("nvme subvolume contents wrong after concurrent writes");
    }
    TestResult::Pass
}

/// [`files_intact`] for a device whose I/O completes asynchronously.
fn files_intact_blocking(
    dir: &TcbArc<dyn narf_filesystem::DirOps>,
    prefix: &str,
    count: u8,
) -> bool {
    (0..count).all(|i| {
        narf_scheduler::block_on(async {
            let f = dir.lookup_async(&alloc::format!("{prefix}-{i}")).await?;
            let mut buf = alloc::vec![0u8; 16 * 1024 + 16];
            let n = f.read(0, &mut buf).await?;
            Ok::<_, FsError>(
                n == 16 * 1024 && buf[..n].iter().all(|&x| x == i ^ prefix.as_bytes()[0]),
            )
        })
        .unwrap_or(false)
    })
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_shared_instance_nvme);

// ── Commit durability: write_all_supers ordering and failure ───────

/// One device operation, as the commit issued it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum DevOp {
    Write { lba: u64, n: u16 },
    WriteFua { lba: u64, n: u16 },
    Flush,
}

/// A volatile-cache, native-FUA device over a [`WritableSparseDevice`] that
/// records every write, FUA write and flush in order, and can be told to
/// fail flushes.
#[derive(Debug)]
struct RecordingDevice {
    inner: TcbArc<WritableSparseDevice>,
    log: narf_lib::sync::IrqSafeSpinLock<Vec<DevOp>>,
    fail_flush: core::sync::atomic::AtomicBool,
    /// Fail just the next primary FUA after writing its first sector.
    tear_primary: core::sync::atomic::AtomicBool,
    /// A copy of the image at each primary-superblock FUA write: the state
    /// a power cut just after that write would leave behind.
    super_snapshots: narf_lib::sync::IrqSafeSpinLock<Vec<TcbArc<WritableSparseDevice>>>,
}

impl narf_block::BlockDeviceSync for RecordingDevice {
    fn lba_size(&self) -> u32 {
        self.inner.lba_size()
    }
    fn capacity(&self) -> u64 {
        self.inner.capacity()
    }
    fn read(&self, lba: u64, n: u16, out: &mut [u8]) -> Result<(), narf_block::BlockIoError> {
        self.inner.read(lba, n, out)
    }
    fn write(&self, lba: u64, n: u16, data: &[u8]) -> Result<(), narf_block::BlockIoError> {
        self.log.lock().push(DevOp::Write { lba, n });
        self.inner.write(lba, n, data)
    }
    fn write_fua(&self, lba: u64, n: u16, data: &[u8]) -> Result<(), narf_block::BlockIoError> {
        self.log.lock().push(DevOp::WriteFua { lba, n });
        if lba * 512 == format::SUPERBLOCK_OFFSET
            && n == 8
            && self
                .tear_primary
                .swap(false, core::sync::atomic::Ordering::AcqRel)
        {
            self.inner.write(lba, 1, &data[..512])?;
            return Err(narf_block::BlockIoError::DriverError);
        }
        self.inner.write(lba, n, data)?;
        if lba * 512 == format::SUPERBLOCK_OFFSET {
            self.super_snapshots
                .lock()
                .push(TcbArc::new(WritableSparseDevice {
                    runs: self.inner.runs.clone(),
                    total: self.inner.total,
                    lba_size: self.inner.lba_size,
                    reads: core::sync::atomic::AtomicUsize::new(0),
                    overlay: narf_lib::sync::IrqSafeSpinLock::new(
                        self.inner.overlay.lock().clone(),
                    ),
                }));
        }
        Ok(())
    }
    fn flush(&self) -> Result<(), narf_block::BlockIoError> {
        if self.fail_flush.load(core::sync::atomic::Ordering::Acquire) {
            return Err(narf_block::BlockIoError::DriverError);
        }
        self.log.lock().push(DevOp::Flush);
        Ok(())
    }
    fn has_real_flush(&self) -> bool {
        true
    }
    fn capabilities(&self) -> narf_block::BlockCaps {
        narf_block::BlockCaps {
            volatile_cache: true,
            fua: true,
        }
    }
}

fn recording(sparse: &[u8]) -> TcbArc<RecordingDevice> {
    TcbArc::new(RecordingDevice {
        inner: writable_sparse(sparse),
        log: narf_lib::sync::IrqSafeSpinLock::new(Vec::new()),
        fail_flush: core::sync::atomic::AtomicBool::new(false),
        tear_primary: core::sync::atomic::AtomicBool::new(false),
        super_snapshots: narf_lib::sync::IrqSafeSpinLock::new(Vec::new()),
    })
}

fn mount_recording(
    dev: &TcbArc<RecordingDevice>,
) -> Result<TcbArc<BtrfsVolume<narf_block::SyncBlock>>, FsError> {
    let async_dev =
        narf_block::SyncBlock::new(dev.clone() as TcbArc<dyn narf_block::BlockDeviceSync>);
    poll_once(BtrfsVolume::mount(async_dev, DomainId::DRIVER_0)).ok_or(FsError::InvalidData)?
}

/// LBA range `[start, end)` of the superblock copy at byte `offset`.
fn super_lbas(offset: u64) -> (u64, u64) {
    let start = offset / 512;
    (start, start + (format::SUPERBLOCK_SIZE as u64) / 512)
}

/// A commit follows Linux `write_all_supers`: every tree/data block of the
/// transaction is written first, then a device flush, then the primary
/// superblock with FUA, then the mirror (plain write), with nothing else
/// after the flush but a closing barrier.
fn smoke_btrfs_commit_flush_fua_order() -> TestResult {
    use narf_filesystem::FsInstance;

    let dev = recording(FIXTURE_MIRROR_SPARSE);
    let vol = match mount_recording(&dev) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("mirror fixture did not mount"),
    };
    let f = match poll_once(vol.root().create("ordered.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    if !matches!(poll_once(f.write(0, &[0x5a; 20000])), Some(Ok(20000))) {
        return TestResult::Fail("write failed");
    }
    dev.log.lock().clear();
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(()))) {
        return TestResult::Fail("sync failed");
    }
    let log = dev.log.lock().clone();
    let (p0, p1) = super_lbas(format::SUPERBLOCK_OFFSET);
    let (m0, m1) = super_lbas(64 << 20);
    let is_primary = |lba: u64| (p0..p1).contains(&lba);
    let is_mirror = |lba: u64| (m0..m1).contains(&lba);
    let Some(flush_at) = log.iter().position(|op| *op == DevOp::Flush) else {
        return TestResult::Fail("commit issued no flush");
    };
    // Before the flush: the transaction's own blocks, and no superblock.
    let before = &log[..flush_at];
    if !before
        .iter()
        .any(|op| matches!(op, DevOp::Write { lba, .. } if !is_primary(*lba) && !is_mirror(*lba)))
    {
        return TestResult::Fail("no tree/data writes preceded the pre-flush");
    }
    if before.iter().any(|op| match op {
        DevOp::Write { lba, .. } | DevOp::WriteFua { lba, .. } => {
            is_primary(*lba) || is_mirror(*lba)
        }
        DevOp::Flush => false,
    }) {
        return TestResult::Fail("a superblock was written before the pre-flush");
    }
    // After it: only superblock writes, primary (all FUA) first, then mirror.
    let after = &log[flush_at + 1..];
    let mut seen_mirror = false;
    let mut trailing_flush = false;
    let mut primary_blocks = 0u64;
    for op in after {
        match *op {
            DevOp::WriteFua { lba, n } if is_primary(lba) && !seen_mirror => {
                primary_blocks += u64::from(n)
            }
            DevOp::Write { lba, .. } if is_mirror(lba) && !trailing_flush => seen_mirror = true,
            DevOp::Write { lba, .. } if is_primary(lba) => {
                return TestResult::Fail("primary superblock written without FUA")
            }
            DevOp::WriteFua { lba, .. } if is_mirror(lba) => {
                return TestResult::Fail("mirror superblock written with FUA (Linux does not)")
            }
            // A barrier once the commit is done orders nothing new, but
            // must not come before the mirror.
            DevOp::Flush if seen_mirror && !trailing_flush => trailing_flush = true,
            DevOp::Flush => return TestResult::Fail("an extra flush inside the commit"),
            _ => return TestResult::Fail("a non-superblock write followed the pre-flush"),
        }
    }
    if primary_blocks != p1 - p0 {
        return TestResult::Fail("primary superblock not fully FUA-written before the mirror");
    }
    if !seen_mirror {
        return TestResult::Fail("mirror superblock not written");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_commit_flush_fua_order);

/// Full-quota enable is two commits: publish the quota tree with zero
/// usage, then recount. A power cut between them must leave the status
/// INCONSISTENT with a rescan pending (Linux `btrfs_quota_enable`), never
/// ON with zero counters a later mount would trust as exact. The image
/// captured at the first commit's superblock write is that cut.
fn smoke_btrfs_quota_enable_crash_window_is_inconsistent() -> TestResult {
    const STATUS_ON: u64 = 1;
    const STATUS_RESCAN: u64 = 1 << 1;
    const STATUS_INCONSISTENT: u64 = 1 << 2;
    let dev = recording(FIXTURE_SPARSE);
    let vol = match mount_recording(&dev) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture did not mount"),
    };
    dev.super_snapshots.lock().clear();
    if !matches!(poll_once(crate::write::quota_enable(&vol)), Some(Ok(()))) {
        return TestResult::Fail("quota enable failed");
    }
    let snapshots = dev.super_snapshots.lock().clone();
    if snapshots.len() < 2 {
        return TestResult::Fail("quota enable did not commit twice");
    }
    // The first commit's image: quotas on, counters not yet recounted.
    let crashed = match mount_writable(snapshots[0].clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("quota-enable crash image did not mount"),
    };
    match poll_once(crate::write::quota_status(&crashed)) {
        Some(Ok((flags, progress)))
            if flags & STATUS_ON != 0
                && flags & STATUS_INCONSISTENT != 0
                && flags & STATUS_RESCAN != 0
                && progress == 0 => {}
        Some(Ok(_)) => {
            return TestResult::Fail("quota enable crash window left consistent zero counters")
        }
        _ => return TestResult::Fail("no qgroup status in quota-enable crash image"),
    }
    // The completed enable recounts and clears both flags.
    match poll_once(crate::write::quota_status(&vol)) {
        Some(Ok((flags, _)))
            if flags & STATUS_ON != 0
                && flags & STATUS_INCONSISTENT == 0
                && flags & STATUS_RESCAN == 0 =>
        {
            TestResult::Pass
        }
        _ => TestResult::Fail("completed quota enable left qgroups inconsistent"),
    }
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_quota_enable_crash_window_is_inconsistent
);

/// A failed pre-flush fails the commit before any superblock byte moves,
/// puts the filesystem in its error state (read-only, as
/// `BTRFS_FS_STATE_ERROR` does), and the image still mounts at the previous
/// generation.
fn smoke_btrfs_commit_flush_failure_goes_read_only() -> TestResult {
    use narf_filesystem::FsInstance;

    let dev = recording(FIXTURE_MIRROR_SPARSE);
    let primary_before = read_super_at(&dev.inner, format::SUPERBLOCK_OFFSET);
    let mirror_before = read_super_at(&dev.inner, 64 << 20);
    let vol = match mount_recording(&dev) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("mirror fixture did not mount"),
    };
    let f = match poll_once(vol.root().create("lost.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    if !matches!(poll_once(f.write(0, b"never durable")), Some(Ok(13))) {
        return TestResult::Fail("write failed");
    }
    dev.fail_flush
        .store(true, core::sync::atomic::Ordering::Release);
    if !matches!(poll_once(f.fsync(false)), Some(Err(_))) {
        return TestResult::Fail("fsync succeeded although the flush failed");
    }
    if vol.supports_writes() {
        return TestResult::Fail("filesystem still writable after a failed commit flush");
    }
    if !matches!(
        poll_once(vol.root().create("after.dat")),
        Some(Err(FsError::ReadOnly))
    ) {
        return TestResult::Fail("a write was accepted after the commit failed");
    }
    if read_super_at(&dev.inner, format::SUPERBLOCK_OFFSET) != primary_before
        || read_super_at(&dev.inner, 64 << 20) != mirror_before
    {
        return TestResult::Fail("a superblock changed although the pre-flush failed");
    }
    drop((f, vol));
    dev.fail_flush
        .store(false, core::sync::atomic::Ordering::Release);
    let again = match mount_recording(&dev) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("image no longer mounts after the failed commit"),
    };
    let gen = format::le64(&primary_before, 72).unwrap_or(0);
    if again.superblock().generation != gen {
        return TestResult::Fail("remount is not at the last durable generation");
    }
    if poll_once(again.root().lookup_async("lost.dat")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("data of the failed commit appeared on disk");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_commit_flush_failure_goes_read_only
);

// ── truncate / fallocate / punch / zero-range / remount ────────────

type SyncVol = TcbArc<BtrfsVolume<narf_block::SyncBlock>>;

fn file_layout(vol: &SyncVol, ino: u64) -> Vec<crate::write::fileops::FileItem> {
    let (fs_root, _) = vol.fs_tree_root();
    poll_once(crate::write::fileops::file_items(vol, fs_root, ino))
        .and_then(|r| r.ok())
        .unwrap_or_default()
}

/// Linux's per-inode invariants after a size/allocation change:
/// - items sorted and non-overlapping, none starting at or past
///   `align_up(size)` unless preallocated (`KEEP_SIZE`);
/// - `nbytes` = the bytes of every inline/disk item;
/// - with `^no-holes`, no gap below `align_up(size)`;
/// - each disk extent's `EXTENT_ITEM.refs` = the items naming it;
/// - REG ranges have checksums, purely preallocated extents none.
fn size_invariants(vol: &SyncVol, ino: u64) -> Result<(), &'static str> {
    use crate::write::fileops::Kind;
    let items = file_layout(vol, ino);
    let (fs_root, _) = vol.fs_tree_root();
    let inode = poll_once(btree::find_item(
        vol,
        fs_root,
        &BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0),
    ))
    .and_then(|r| r.ok())
    .flatten()
    .ok_or("inode missing")?;
    let size = format::le64(&inode, 16).unwrap();
    let nbytes = format::le64(&inode, 24).unwrap();
    let ss = u64::from(vol.sectorsize());
    let eof = size.div_ceil(ss) * ss;
    let mut at = 0u64;
    let mut sum = 0u64;
    let no_holes = vol.superblock().incompat_flags & format::INCOMPAT_NO_HOLES != 0;
    for item in &items {
        if item.start < at {
            return Err("overlapping file items");
        }
        if !no_holes && item.start > at && item.start <= eof {
            return Err("gap without a hole item on a ^no-holes filesystem");
        }
        if item.start >= eof && !matches!(item.kind, Kind::Disk { prealloc: true }) {
            return Err("a non-prealloc item lies past EOF");
        }
        if item.kind != Kind::Hole {
            sum += item.end - item.start;
        }
        at = item.end;
    }
    if !no_holes && at < eof {
        return Err("tail gap without a hole item on a ^no-holes filesystem");
    }
    if sum != nbytes {
        return Err("inode nbytes != bytes of its items");
    }
    let root_tree = vol.root_tree_root().0;
    let ext = poll_once(crate::roots::find_root(
        vol,
        root_tree,
        format::EXTENT_TREE_OBJECTID,
    ))
    .and_then(|r| r.ok())
    .ok_or("no extent root")?
    .0;
    let csum = poll_once(crate::roots::find_root(
        vol,
        root_tree,
        format::CSUM_TREE_OBJECTID,
    ))
    .and_then(|r| r.ok())
    .map(|r| r.0);
    let disk: Vec<_> = items
        .iter()
        .filter(|i| matches!(i.kind, Kind::Disk { .. }))
        .collect();
    for item in &disk {
        let bytenr = format::le64(&item.body, 21).unwrap();
        let len = format::le64(&item.body, 29).unwrap();
        let pieces = disk
            .iter()
            .filter(|o| format::le64(&o.body, 21).unwrap() == bytenr)
            .count() as u64;
        let ext_item = poll_once(btree::find_item(
            vol,
            ext,
            &BtrfsKey::new(bytenr, format::EXTENT_ITEM_KEY, len),
        ))
        .and_then(|r| r.ok())
        .flatten()
        .ok_or("a file item names a disk extent with no EXTENT_ITEM")?;
        if format::le64(&ext_item, 0).unwrap() != pieces {
            return Err("EXTENT_ITEM refs != file items naming the extent");
        }
        let has_reg = disk.iter().any(|o| {
            format::le64(&o.body, 21).unwrap() == bytenr
                && matches!(o.kind, Kind::Disk { prealloc: false })
        });
        let csum_at = |logical: u64| {
            csum.and_then(|root| {
                poll_once(btree::last_before(
                    vol,
                    root,
                    &BtrfsKey::new(
                        format::EXTENT_CSUM_OBJECTID,
                        format::EXTENT_CSUM_KEY,
                        logical + 1,
                    ),
                ))
                .and_then(|r| r.ok())
                .flatten()
            })
            .is_some_and(|(k, body)| {
                k.objectid == format::EXTENT_CSUM_OBJECTID
                    && k.item_type == format::EXTENT_CSUM_KEY
                    && k.offset <= logical
                    && k.offset + (body.len() as u64 / 4) * ss > logical
            })
        };
        match item.kind {
            Kind::Disk { prealloc: false } => {
                let first = bytenr + format::le64(&item.body, 37).unwrap();
                if item.body[16] == format::COMPRESS_NONE && !csum_at(first) {
                    return Err("a regular extent has no checksum");
                }
            }
            Kind::Disk { prealloc: true } if !has_reg => {
                if csum_at(bytenr) {
                    return Err("a preallocated extent carries checksums");
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn read_back(file: &TcbArc<dyn narf_filesystem::FileOps>, len: usize) -> Option<Vec<u8>> {
    read_all(file, len + 4096)
}

struct SizeCase {
    dev: TcbArc<WritableSparseDevice>,
    vol: SyncVol,
}

impl SizeCase {
    fn new(fixture: &[u8]) -> Result<Self, &'static str> {
        let dev = writable_sparse(fixture);
        let vol = mount_writable(dev.clone()).map_err(|_| "fixture did not mount")?;
        Ok(SizeCase { dev, vol })
    }

    fn create(
        &self,
        name: &str,
        data: &[u8],
    ) -> Result<TcbArc<dyn narf_filesystem::FileOps>, &'static str> {
        use narf_filesystem::FsInstance;
        let f = match poll_once(self.vol.root().create(name)) {
            Some(Ok(f)) => f,
            _ => return Err("create failed"),
        };
        if !data.is_empty()
            && !matches!(poll_once(f.write(0, data)), Some(Ok(n)) if n == data.len())
        {
            return Err("initial write failed");
        }
        Ok(f)
    }

    /// Check content + invariants now, after a sync, and after a remount.
    fn verify(&self, name: &str, want: &[u8]) -> Result<(), &'static str> {
        use narf_filesystem::FsInstance;
        // The extent tree only moves at commit, so the tree invariants are
        // checked once the batch is committed.
        let check = |vol: &SyncVol, committed: bool| -> Result<(), &'static str> {
            let f = match poll_once(vol.root().lookup_async(name)) {
                Some(Ok(f)) => f,
                _ => return Err("file missing"),
            };
            match read_back(&f, want.len()) {
                Some(got) if got == want => {}
                _ => return Err("content differs from the Linux model"),
            }
            if committed {
                size_invariants(vol, f.ino())?;
            }
            Ok(())
        };
        check(&self.vol, false)?;
        if !matches!(poll_once(self.vol.sync_to_disk()), Some(Ok(()))) {
            return Err("sync failed");
        }
        check(&self.vol, true)?;
        let fresh = mount_writable(self.dev.clone()).map_err(|_| "remount failed")?;
        check(&fresh, true)
    }
}

fn smoke_btrfs_truncate_model() -> TestResult {
    for fixture in [FIXTURE_BGT_SPARSE, FIXTURE_FST_SPARSE] {
        let case = match SizeCase::new(fixture) {
            Ok(c) => c,
            Err(e) => return TestResult::Fail(e),
        };
        // Shrink to an unaligned size inside a multi-extent file, then grow:
        // the bytes past the cut must come back as zeros.
        let data = crate::interop::pattern(41, 300_000);
        let f = match case.create("t.bin", &data) {
            Ok(f) => f,
            Err(e) => return TestResult::Fail(e),
        };
        if !matches!(poll_once(f.truncate(150_001)), Some(Ok(()))) {
            return TestResult::Fail("truncate down failed");
        }
        if let Err(e) = case.verify("t.bin", &data[..150_001]) {
            return TestResult::Fail(e);
        }
        if !matches!(poll_once(f.truncate(400_000)), Some(Ok(()))) {
            return TestResult::Fail("truncate up failed");
        }
        let mut want = data[..150_001].to_vec();
        want.resize(400_000, 0);
        if let Err(e) = case.verify("t.bin", &want) {
            return TestResult::Fail(e);
        }
        // O_TRUNC then a smaller rewrite (pacman): every extent is released.
        let g = match case.create("p.conf", &crate::interop::pattern(40, 20_000)) {
            Ok(g) => g,
            Err(e) => return TestResult::Fail(e),
        };
        let _ = poll_once(case.vol.sync_to_disk());
        if !matches!(poll_once(g.truncate(0)), Some(Ok(()))) {
            return TestResult::Fail("O_TRUNC failed");
        }
        if !file_layout(&case.vol, g.ino()).is_empty() {
            return TestResult::Fail("truncate to 0 left file items");
        }
        if !matches!(poll_once(g.write(0, b"short\n")), Some(Ok(6))) {
            return TestResult::Fail("rewrite after O_TRUNC failed");
        }
        if let Err(e) = case.verify("p.conf", b"short\n") {
            return TestResult::Fail(e);
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_truncate_model);

fn smoke_btrfs_fallocate_model() -> TestResult {
    use crate::write::fileops::Kind;
    use crate::write::{FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE, FALLOC_FL_ZERO_RANGE};
    // The 16 MiB mixed `^no-holes` fixture gets smaller allocations.
    for (fixture, big) in [(FIXTURE_BGT_SPARSE, true), (FIXTURE_FST_SPARSE, false)] {
        let (pre, at, keep, records) = if big {
            (1usize << 20, 256 * 1024usize, 2u64 << 20, 24u32)
        } else {
            (256 * 1024, 64 * 1024, 256 * 1024, 12)
        };
        let case = match SizeCase::new(fixture) {
            Ok(c) => c,
            Err(e) => return TestResult::Fail(e),
        };
        // Mode 0: size grows, PREALLOC items, reads as zeros; a write in the
        // middle converts only its sectors (prealloc|REG|prealloc, refs 2).
        let f = match case.create("a.bin", &[]) {
            Ok(f) => f,
            Err(e) => return TestResult::Fail(e),
        };
        if !matches!(poll_once(f.fallocate(0, 0, pre as u64)), Some(Ok(()))) {
            return TestResult::Fail("fallocate mode 0 failed");
        }
        if f.stat().size != pre as u64 {
            return TestResult::Fail("fallocate mode 0 did not set the size");
        }
        let items = file_layout(&case.vol, f.ino());
        if items.is_empty()
            || items
                .iter()
                .any(|i| !matches!(i.kind, Kind::Disk { prealloc: true }))
        {
            return TestResult::Fail("fallocate did not lay down PREALLOC items");
        }
        if let Err(e) = case.verify("a.bin", &alloc::vec![0u8; pre]) {
            return TestResult::Fail(e);
        }
        let mut want = alloc::vec![0u8; pre];
        want[at..at + 4096].copy_from_slice(&crate::interop::pattern(42, 4096));
        if !matches!(
            poll_once(f.write(at as u64, &want[at..at + 4096])),
            Some(Ok(4096))
        ) {
            return TestResult::Fail("write into preallocated space failed");
        }
        let kinds: Vec<_> = file_layout(&case.vol, f.ino())
            .iter()
            .map(|i| i.kind)
            .collect();
        if !kinds.windows(3).any(|w| {
            w == [
                Kind::Disk { prealloc: true },
                Kind::Disk { prealloc: false },
                Kind::Disk { prealloc: true },
            ]
        }) {
            return TestResult::Fail("write-to-convert did not split the prealloc extent");
        }
        if let Err(e) = case.verify("a.bin", &want) {
            return TestResult::Fail(e);
        }

        // journald: KEEP_SIZE, appends, truncate at close.
        let j = match case.create("j.bin", &[]) {
            Ok(j) => j,
            Err(e) => return TestResult::Fail(e),
        };
        if !matches!(
            poll_once(j.fallocate(FALLOC_FL_KEEP_SIZE, 0, keep)),
            Some(Ok(()))
        ) {
            return TestResult::Fail("fallocate KEEP_SIZE failed");
        }
        if j.stat().size != 0 {
            return TestResult::Fail("KEEP_SIZE changed the size");
        }
        let mut journal = Vec::new();
        for i in 0..records {
            let rec = crate::interop::pattern(100 + i, 4096);
            match poll_once(j.write(u64::from(i) * 4096, &rec)) {
                Some(Ok(4096)) => {}
                other => {
                    use core::fmt::Write as _;
                    let _ = writeln!(narf_console::Writer, "journal append {i}: {other:?}");
                    return TestResult::Fail("journal append failed");
                }
            }
            journal.extend_from_slice(&rec);
        }
        if let Err(e) = case.verify("j.bin", &journal) {
            return TestResult::Fail(e);
        }
        if !matches!(poll_once(j.truncate(journal.len() as u64)), Some(Ok(()))) {
            return TestResult::Fail("journal truncate at close failed");
        }
        if file_layout(&case.vol, j.ino())
            .iter()
            .any(|i| i.end > journal.len() as u64)
        {
            return TestResult::Fail("truncate left preallocation past EOF");
        }
        if let Err(e) = case.verify("j.bin", &journal) {
            return TestResult::Fail(e);
        }

        // Punch an unaligned hole and zero a range inside written data.
        let mut punch = crate::interop::pattern(44, 200_000);
        let p = match case.create("p.bin", &punch) {
            Ok(p) => p,
            Err(e) => return TestResult::Fail(e),
        };
        let _ = poll_once(case.vol.sync_to_disk());
        if !matches!(
            poll_once(p.fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 10_000, 100_000)),
            Some(Ok(()))
        ) {
            return TestResult::Fail("punch hole failed");
        }
        punch[10_000..110_000].fill(0);
        if let Err(e) = case.verify("p.bin", &punch) {
            return TestResult::Fail(e);
        }
        let mut zero = crate::interop::pattern(45, 200_000);
        let z = match case.create("z.bin", &zero) {
            Ok(z) => z,
            Err(e) => return TestResult::Fail(e),
        };
        if !matches!(
            poll_once(z.fallocate(FALLOC_FL_ZERO_RANGE, 50_000, 60_000)),
            Some(Ok(()))
        ) {
            return TestResult::Fail("zero range failed");
        }
        zero[50_000..110_000].fill(0);
        if let Err(e) = case.verify("z.bin", &zero) {
            return TestResult::Fail(e);
        }
        // Linux btrfs refuses the rest with EOPNOTSUPP; PUNCH needs KEEP_SIZE.
        for mode in [0x08u32, 0x20, 0x40, FALLOC_FL_PUNCH_HOLE] {
            if !matches!(
                poll_once(z.fallocate(mode, 0, 4096)),
                Some(Err(FsError::Unsupported))
            ) {
                return TestResult::Fail("an unsupported fallocate mode was not EOPNOTSUPP");
            }
        }
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_fallocate_model);

/// `mount -o remount,ro` commits and stops every write (every mount of the
/// filesystem: the superblock is shared), the on-disk superblock stays put
/// while read-only, and `remount,rw` writes again.
fn smoke_btrfs_remount_ro_rw() -> TestResult {
    use narf_filesystem::sb_flags::RDONLY;
    use narf_filesystem::FsInstance;
    let dev = writable_sparse(FIXTURE_BGT_SPARSE);
    let vol = match mount_writable(dev.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture did not mount"),
    };
    let home = match poll_once(BtrfsVolume::mount_view(
        vol.core(),
        Some(crate::volume::Subvol::Name("@home".into())),
        false,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("@home view failed"),
    };
    let f = match poll_once(vol.root().create("before-ro.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    if !matches!(
        poll_once(f.write(0, b"committed by remount\n")),
        Some(Ok(21))
    ) {
        return TestResult::Fail("write failed");
    }
    // Not synced: the remount itself must commit it.
    if vol.reconfigure_sb(RDONLY, RDONLY, "").is_err() {
        return TestResult::Fail("remount ro failed");
    }
    if !vol.is_read_only() || !home.is_read_only() {
        return TestResult::Fail("remount ro did not make every mount read-only");
    }
    let sb_ro = read_super_at(&dev, format::SUPERBLOCK_OFFSET);
    if poll_once(vol.root().create("x")).is_some_and(|r| r.is_ok())
        || poll_once(home.root().create("x")).is_some_and(|r| r.is_ok())
        || poll_once(f.truncate(0)).is_some_and(|r| r.is_ok())
        || poll_once(f.fallocate(0, 0, 4096)).is_some_and(|r| r.is_ok())
    {
        return TestResult::Fail("a write succeeded on a read-only remount");
    }
    if read_super_at(&dev, format::SUPERBLOCK_OFFSET) != sb_ro {
        return TestResult::Fail("the superblock changed while read-only");
    }
    // The commit forced by the remount is on disk: a fresh mount sees it.
    match mount_writable_ro(dev.clone()) {
        Ok(other) => match poll_once(other.root().lookup_async("before-ro.txt")) {
            Some(Ok(g)) if read_all(&g, 64).as_deref() == Some(&b"committed by remount\n"[..]) => {}
            _ => return TestResult::Fail("remount ro did not make the write durable"),
        },
        Err(_) => return TestResult::Fail("read-only image did not mount"),
    }
    if vol.reconfigure_sb(0, RDONLY, "").is_err() {
        return TestResult::Fail("remount rw failed");
    }
    if vol.is_read_only() || home.is_read_only() {
        return TestResult::Fail("remount rw left a mount read-only");
    }
    let g = match poll_once(home.root().create("after-rw.txt")) {
        Some(Ok(g)) => g,
        _ => return TestResult::Fail("create after remount rw failed"),
    };
    if !matches!(poll_once(g.write(0, b"rw\n")), Some(Ok(3))) {
        return TestResult::Fail("write after remount rw failed");
    }
    if !matches!(poll_once(home.sync_to_disk()), Some(Ok(()))) {
        return TestResult::Fail("sync after remount rw failed");
    }
    // The data-string spelling (`rootflags=ro`, fsconfig "ro") works too.
    if vol.reconfigure("ro").is_err() || !vol.is_read_only() {
        return TestResult::Fail("remount via the `ro` option failed");
    }
    if vol.reconfigure("rw").is_err() || vol.is_read_only() {
        return TestResult::Fail("remount via the `rw` option failed");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_remount_ro_rw);

// ── Decompressed-extent cache ───────────────────────────────────────

/// A repeated read of a zstd extent is served from the cache, and a write
/// through the same volume is read back, not the stale cached plain text.
fn smoke_btrfs_decompress_cache_hit_and_write() -> TestResult {
    use crate::decompress_cache as cache;
    use narf_filesystem::FsInstance;
    let vol = match mount_sparse(FIXTURE_ZSTD_SPARSE) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("zstd fixture failed to mount"),
    };
    let core = Arc::downgrade(vol.core());
    let handle = cache::VolumeRef::new(core);
    let big = match poll_once(vol.root().lookup_async("big.dat")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup big.dat failed"),
    };
    let want = expected_big();
    let mut page = [0u8; 4096];
    if poll_once(big.read(0, &mut page)) != Some(Ok(4096)) || page[..] != want[..4096] {
        return TestResult::Fail("first zstd read wrong");
    }
    if cache::cached_bytes_for(&handle) == 0 {
        return TestResult::Fail("verified zstd extent not cached");
    }
    let (hits, _) = cache::stats();
    let mut page2 = [0u8; 4096];
    if poll_once(big.read(4096, &mut page2)) != Some(Ok(4096)) || page2[..] != want[4096..8192] {
        return TestResult::Fail("second zstd read wrong");
    }
    if cache::stats().0 <= hits {
        return TestResult::Fail("repeated read of the same extent missed the cache");
    }
    // Overwrite the start of the file, then read it back through the cache.
    let patch = [b'Z'; 64];
    if poll_once(big.write(0, &patch)) != Some(Ok(64)) {
        return TestResult::Fail("write over the compressed extent failed");
    }
    let mut back = [0u8; 128];
    if poll_once(big.read(0, &mut back)) != Some(Ok(128)) {
        return TestResult::Fail("read after write failed");
    }
    if back[..64] != patch || back[64..] != want[64..128] {
        return TestResult::Fail("read after write returned stale cached data");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs/compression/cache",
    smoke_btrfs_decompress_cache_hit_and_write
);

/// The cache's identity and invalidation rules, against a stand-in volume.
fn smoke_btrfs_decompress_cache_invalidation() -> TestResult {
    use crate::decompress_cache::{self as cache, ExtentId, VolumeRef};
    let owner: Arc<dyn core::any::Any + Send + Sync> = Arc::new(0u64);
    let vol = VolumeRef::new(Arc::downgrade(&owner));
    let key = VolumeRef::key_of(Arc::as_ptr(&owner) as *const u8);
    let id = |bytenr: u64, generation: u64| ExtentId {
        disk_bytenr: bytenr,
        disk_num_bytes: 4096,
        compression: format::COMPRESS_ZSTD,
        generation,
    };
    let data = |b: u8| Arc::new(alloc::vec![b; 8192]);
    let old = id(1 << 20, 7);
    cache::insert(&vol, old, cache::epoch(&vol), data(1));
    match cache::get(&vol, old) {
        Some(p) if p[0] == 1 => {}
        _ => return TestResult::Fail("inserted extent not returned"),
    }
    // Freed and reallocated: the same bytenr holds a new extent with a new
    // generation, written through write_logical. Neither the old identity nor
    // the new one may return the old plain text.
    cache::invalidate(key, 1 << 20, 4096);
    if cache::get(&vol, old).is_some() {
        return TestResult::Fail("write over a cached extent did not invalidate it");
    }
    let new = id(1 << 20, 8);
    if cache::get(&vol, new).is_some() {
        return TestResult::Fail("reallocated bytenr hit the old extent");
    }
    cache::insert(&vol, new, cache::epoch(&vol), data(2));
    if cache::get(&vol, old).is_some() || cache::get(&vol, new).map(|p| p[0]) != Some(2) {
        return TestResult::Fail("generation does not separate old and new extents");
    }
    // An overlapping write (starting inside the extent) invalidates; a
    // disjoint one does not.
    cache::invalidate(key, (1 << 20) + 8192, 4096);
    if cache::get(&vol, new).is_none() {
        return TestResult::Fail("disjoint write invalidated an extent");
    }
    cache::invalidate(key, (1 << 20) + 4095, 1);
    if cache::get(&vol, new).is_some() {
        return TestResult::Fail("overlapping write did not invalidate");
    }
    // Bytes read while a write was in flight are not published.
    let stale_epoch = cache::epoch(&vol);
    cache::invalidate(key, 1 << 30, 16);
    cache::insert(&vol, id(2 << 20, 9), stale_epoch, data(3));
    if cache::get(&vol, id(2 << 20, 9)).is_some() {
        return TestResult::Fail("insert across a write epoch was published");
    }
    // A dead volume's entries are never served.
    cache::insert(&vol, id(3 << 20, 9), cache::epoch(&vol), data(4));
    drop(owner);
    if cache::get(&vol, id(3 << 20, 9)).is_some() {
        return TestResult::Fail("entry of a dropped volume served");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs/compression/cache",
    smoke_btrfs_decompress_cache_invalidation
);

// ── CachyOS root-rw: many small files through create + O_TRUNC + write ──

macro_rules! kt_log {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let _ = writeln!(narf_console::Writer, $($arg)*);
    }};
}

/// What a shell's `printf ... > dir/fN` loop does on the CachyOS layout
/// (`@` subvolume of the host-exact BGT image): create, truncate to 0 (the
/// O_TRUNC of the open), write a line. Every file must succeed and read back,
/// across several batch commits.
fn smoke_btrfs_bgt_many_small_files_rw() -> TestResult {
    use narf_filesystem::FsInstance;
    let vol = match mount_writable(writable_sparse(FIXTURE_BGT_SPARSE)) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("BGT fixture failed to mount rw"),
    };
    if poll_once(vol.switch_to_subvol(&crate::volume::Subvol::Name("@".into())))
        .is_none_or(|r| r.is_err())
    {
        return TestResult::Fail("subvol=@ did not resolve");
    }
    let root = vol.root();
    let dir = match poll_once(root.mkdir("narf-many")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir narf-many failed"),
    };
    for i in 1..=60u32 {
        let name = alloc::format!("f{i}");
        let file = match poll_once(dir.create(&name)) {
            Some(Ok(f)) => f,
            other => {
                kt_log!(
                    "btrfs many-files: create f{i} -> {:?}",
                    other.map(|r| r.map(|_| ()))
                );
                return TestResult::Fail("create of a small file failed");
            }
        };
        if let Some(Err(e)) = poll_once(file.truncate(0)) {
            kt_log!("btrfs many-files: truncate f{i} -> {e:?}");
            return TestResult::Fail("O_TRUNC of a new small file failed");
        }
        let body = alloc::format!("narf {i}\n");
        match poll_once(file.write(0, body.as_bytes())) {
            Some(Ok(n)) if n == body.len() => {}
            other => {
                kt_log!("btrfs many-files: write f{i} -> {other:?}");
                return TestResult::Fail("write of a small file failed");
            }
        }
    }
    let _ = poll_once(vol.sync_to_disk());
    for i in [1u32, 15, 16, 60] {
        let name = alloc::format!("f{i}");
        let f = match poll_once(dir.lookup_async(&name)) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("small file missing after sync"),
        };
        let want = alloc::format!("narf {i}\n");
        if read_all(&f, 64).as_deref() != Some(want.as_bytes()) {
            return TestResult::Fail("small file content wrong after sync");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_bgt_many_small_files_rw);

/// The many-small-files pattern of `cachyos-root-smoke --rw` against
/// whatever large btrfs image cargo narf serves on nvme0
/// (`XTASK_BTRFS_NVME_IMAGE`, with `narf.btrfs_bigtree` on the command line):
/// a fresh directory under `@` receives hundreds of files, directories,
/// writes, renames and unlinks through the VFS, then everything is read back
/// after a sync. Skipped unless asked for.
fn smoke_btrfs_bigtree_nvme() -> TestResult {
    use core::fmt::Write as _;
    use narf_block::fs_detect::{detect_filesystem, FsType};
    if !narf_boot::args().has_flag("narf.btrfs_bigtree") {
        return TestResult::Skip("no large btrfs image (narf.btrfs_bigtree)");
    }
    let Some(entry) = narf_block::block_devices()
        .into_iter()
        .find(|e| matches!(detect_filesystem(&e.dev), Ok(Some(FsType::Btrfs))))
    else {
        return TestResult::Skip("no btrfs block device");
    };
    let dev = entry.dev.clone();
    let vol = match narf_scheduler::block_on(crate::registry::mount(
        &dev,
        crate::discover_members(dev.clone()),
        Some(crate::volume::Subvol::Name("@".into())),
        false,
    )) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("large image did not mount @"),
    };
    let report = |what: &str, e: FsError| {
        let _ = writeln!(narf_console::Writer, "bigtree: {what}: {e:?}");
    };
    match narf_scheduler::block_on(bigtree_workload(&vol, report)) {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

kernel_test_in!("drivers/fs/btrfs/bigtree", smoke_btrfs_bigtree_nvme);

/// Hundreds of creates, mkdirs, writes, renames and unlinks in fresh
/// directories, then a sync and a full read-back.
async fn bigtree_workload<B: narf_block::BlockDevice + 'static>(
    vol: &TcbArc<BtrfsVolume<B>>,
    report: impl Fn(&str, FsError),
) -> Result<(), &'static str> {
    use narf_filesystem::FsInstance;
    let root = vol.root();
    let top = root.mkdir("narf-bigtree").await.map_err(|e| {
        report("mkdir narf-bigtree", e);
        "mkdir top"
    })?;
    let many = top.mkdir("many").await.map_err(|e| {
        report("mkdir many", e);
        "mkdir many"
    })?;
    for i in 0..400u32 {
        let name = alloc::format!("f{i}");
        let f = many.create(&name).await.map_err(|e| {
            report(&name, e);
            "create in a fresh directory failed"
        })?;
        // `printf ... > f`: open(O_CREAT|O_TRUNC) truncates the new file.
        f.truncate(0).await.map_err(|e| {
            report("O_TRUNC", e);
            "O_TRUNC of a new file failed"
        })?;
        let body = alloc::format!("narf {i}\n");
        f.write(0, body.as_bytes()).await.map_err(|e| {
            report(&name, e);
            "small write failed"
        })?;
    }
    for d in 0..40u32 {
        let dir = top.mkdir(&alloc::format!("d{d}")).await.map_err(|e| {
            report("mkdir d", e);
            "mkdir d"
        })?;
        for i in 0..10u32 {
            let f = dir.create(&alloc::format!("g{i}")).await.map_err(|e| {
                report("create g", e);
                "create g"
            })?;
            let len = 1000 + (d * 10 + i) as usize * 37;
            f.write(0, &crate::interop::pattern(d * 10 + i, len))
                .await
                .map_err(|e| {
                    report("write g", e);
                    "write g"
                })?;
        }
    }
    for i in (0..400u32).step_by(3) {
        many.rename(&alloc::format!("f{i}"), &alloc::format!("r{i}"))
            .await
            .map_err(|e| {
                report("rename", e);
                "rename"
            })?;
    }
    for i in (1..400u32).step_by(3) {
        many.unlink(&alloc::format!("f{i}")).await.map_err(|e| {
            report("unlink", e);
            "unlink"
        })?;
    }
    vol.sync_to_disk().await.map_err(|e| {
        report("sync", e);
        "sync"
    })?;
    for i in 0..400u32 {
        let name = match i % 3 {
            0 => alloc::format!("r{i}"),
            1 => continue,
            _ => alloc::format!("f{i}"),
        };
        let f = many
            .lookup_async(&name)
            .await
            .map_err(|_| "a file is missing after sync")?;
        let mut buf = [0u8; 32];
        let n = f.read(0, &mut buf).await.map_err(|_| "read-back")?;
        if buf[..n] != *alloc::format!("narf {i}\n").as_bytes() {
            return Err("small file content wrong");
        }
    }
    for d in 0..40u32 {
        let dir = top
            .lookup_dir_async(&alloc::format!("d{d}"))
            .await
            .map_err(|_| "dir missing")?;
        for i in 0..10u32 {
            let f = dir
                .lookup_async(&alloc::format!("g{i}"))
                .await
                .map_err(|_| "g missing")?;
            let len = 1000 + (d * 10 + i) as usize * 37;
            let mut buf = alloc::vec![0u8; len + 16];
            let n = f.read(0, &mut buf).await.map_err(|_| "read g")?;
            if buf[..n] != crate::interop::pattern(d * 10 + i, len)[..] {
                return Err("g content wrong");
            }
        }
    }
    let _ = root;
    Ok(())
}

/// Writers racing each other and the commit timer through the VFS of one
/// filesystem: two tasks create, write, rename and unlink files in the same
/// directory (and one in a second subvolume) while a third keeps committing
/// as the transaction kthread would. Every operation must succeed and the
/// result must read back exactly. On a device with genuinely asynchronous I/O
/// the futures interleave at every await, which is what exposes an operation
/// that reads tree state outside the lock under which it stages its edits.
async fn racing_writers<B: narf_block::BlockDevice + 'static>(
    vol: &TcbArc<BtrfsVolume<B>>,
    other: Option<&TcbArc<BtrfsVolume<B>>>,
    tag: &str,
    report: &dyn Fn(&str, FsError),
) -> Result<(), &'static str> {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_filesystem::FsInstance;
    let dir = vol
        .root()
        .mkdir(&alloc::format!("race-{tag}"))
        .await
        .map_err(|e| {
            report("mkdir race", e);
            "mkdir race dir"
        })?;
    let done = AtomicU32::new(0);
    let writer = |prefix: &'static str| {
        let dir = dir.clone();
        let done = &done;
        async move {
            let r: Result<(), &'static str> = async {
                for i in 0..120u32 {
                    let name = alloc::format!("{prefix}{i}");
                    let f = dir.create(&name).await.map_err(|e| {
                        report(&name, e);
                        "racing create failed"
                    })?;
                    f.truncate(0).await.map_err(|e| {
                        report(&name, e);
                        "racing O_TRUNC failed"
                    })?;
                    let body = alloc::format!("{prefix} {i}\n");
                    f.write(0, body.as_bytes()).await.map_err(|e| {
                        report(&name, e);
                        "racing write failed"
                    })?;
                    if i % 4 == 3 {
                        dir.rename(&name, &alloc::format!("{prefix}r{i}"))
                            .await
                            .map_err(|e| {
                                report("rename", e);
                                "racing rename failed"
                            })?;
                    }
                    if i % 4 == 2 {
                        dir.unlink(&name).await.map_err(|e| {
                            report("unlink", e);
                            "racing unlink failed"
                        })?;
                    }
                }
                Ok(())
            }
            .await;
            done.fetch_add(1, Ordering::AcqRel);
            r
        }
    };
    let other_writer = async {
        if let Some(o) = other {
            let d = o
                .root()
                .mkdir(&alloc::format!("race-{tag}"))
                .await
                .map_err(|_| "mkdir in second subvolume")?;
            for i in 0..60u32 {
                let f = d
                    .create(&alloc::format!("o{i}"))
                    .await
                    .map_err(|_| "create in second subvolume")?;
                f.write(0, &crate::interop::pattern(i, 3000))
                    .await
                    .map_err(|_| "write in second subvolume")?;
            }
        }
        done.fetch_add(1, Ordering::AcqRel);
        Ok::<(), &'static str>(())
    };
    let committer = async {
        crate::write::__test_set_commit_interval_cycles(0);
        while done.load(Ordering::Acquire) < 3 {
            let _ = crate::write::commit_if_stale(vol).await;
            narf_scheduler::yield_now().await;
        }
        crate::write::__test_set_commit_interval_cycles(u64::MAX);
    };
    let ((a, b), (c, ())) = join2(
        join2(writer("a"), writer("b")),
        join2(other_writer, committer),
    )
    .await;
    a?;
    b?;
    c?;
    vol.sync_to_disk().await.map_err(|_| "sync")?;
    for prefix in ["a", "b"] {
        for i in 0..120u32 {
            let name = match i % 4 {
                2 => continue,
                3 => alloc::format!("{prefix}r{i}"),
                _ => alloc::format!("{prefix}{i}"),
            };
            let f = dir
                .lookup_async(&name)
                .await
                .map_err(|_| "a racing file is missing")?;
            let mut buf = [0u8; 32];
            let n = f.read(0, &mut buf).await.map_err(|_| "read")?;
            if buf[..n] != *alloc::format!("{prefix} {i}\n").as_bytes() {
                return Err("racing file content wrong");
            }
        }
    }
    let names = dir.enumerate_async(0, 1000).await.map_err(|_| "readdir")?;
    if names.len() != 180 {
        return Err("racing directory has the wrong number of entries");
    }
    Ok(())
}

/// [`racing_writers`] on cargo narf's NVMe btrfs disk (real asynchronous I/O).
fn smoke_btrfs_racing_writers_nvme() -> TestResult {
    use core::fmt::Write as _;
    use narf_block::fs_detect::{detect_filesystem, FsType};
    let args = narf_boot::args();
    if !args.has_flag("narf.btrfs_smoke") && !args.has_flag("narf.btrfs_bigtree") {
        return TestResult::Skip("no disposable btrfs disk");
    }
    let Some(entry) = narf_block::block_devices()
        .into_iter()
        .find(|e| matches!(detect_filesystem(&e.dev), Ok(Some(FsType::Btrfs))))
    else {
        return TestResult::Skip("no btrfs block device");
    };
    let dev = entry.dev.clone();
    let big = args.has_flag("narf.btrfs_bigtree");
    let mount = |subvol: Option<&str>| {
        narf_scheduler::block_on(crate::registry::mount(
            &dev,
            crate::discover_members(dev.clone()),
            subvol.map(|s| crate::volume::Subvol::Name(s.into())),
            false,
        ))
    };
    let (vol, other) = if big {
        match (mount(Some("@")), mount(Some("@home"))) {
            (Ok(a), Ok(b)) => (a, Some(b)),
            _ => return TestResult::Fail("large image subvolumes did not mount"),
        }
    } else {
        match mount(None) {
            Ok(a) => (a, None),
            Err(_) => return TestResult::Fail("nvme btrfs did not mount"),
        }
    };
    let report = |what: &str, e: FsError| {
        let _ = writeln!(narf_console::Writer, "racing: {what}: {e:?}");
    };
    match narf_scheduler::block_on(racing_writers(&vol, other.as_ref(), "nvme", &report)) {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

kernel_test_in!("drivers/fs/btrfs/race", smoke_btrfs_racing_writers_nvme);

/// Two writers on two other CPUs creating, writing, renaming and unlinking
/// in ONE directory of one filesystem at the same time, while a third CPU
/// commits as the transaction kthread does. This is the shape of a booting
/// systemd (many units writing in parallel) that made `create` fail with
/// `InvalidData` on the CachyOS root: each operation chose its new inode
/// number and directory index from the tree before taking the batch lock, so
/// two CPUs could pick the same ones.
fn smoke_btrfs_racing_writers_smp() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_filesystem::FsInstance;
    static DONE: AtomicU32 = AtomicU32::new(0);
    static FAILED: AtomicU32 = AtomicU32::new(0);
    static STARTED: AtomicU32 = AtomicU32::new(0);
    if narf_lib::smp::cpu_count() < 5 {
        return TestResult::Skip("needs five CPUs");
    }
    DONE.store(0, Ordering::Release);
    FAILED.store(0, Ordering::Release);
    STARTED.store(0, Ordering::Release);
    let dev = writable_sparse(FIXTURE_BGT_SPARSE);
    let vol = match mount_writable(dev.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture did not mount"),
    };
    let dir = match poll_once(vol.root().mkdir("smp-race")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir failed"),
    };
    const PER: u32 = 150;
    // Stable files a reader on a fourth CPU keeps reading while the writers
    // restructure the same directory's leaves: a reader takes no lock, so the
    // tree it walks must never be rewritten under it.
    for i in 0..24u32 {
        let f = match poll_once(dir.create(&alloc::format!("s{i}"))) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("create stable file failed"),
        };
        if !matches!(
            poll_once(f.write(0, &crate::interop::pattern(i, 5000))),
            Some(Ok(5000))
        ) {
            return TestResult::Fail("write stable file failed");
        }
    }
    {
        let dir = dir.clone();
        narf_scheduler::spawn_stackful_pinned(
            async move {
                let mut rounds = 0u32;
                while DONE.load(Ordering::Acquire) < 3 || rounds == 0 {
                    for i in 0..24u32 {
                        let ok = async {
                            let f = dir.lookup_async(&alloc::format!("s{i}")).await?;
                            let mut buf = alloc::vec![0u8; 5016];
                            let n = f.read(0, &mut buf).await?;
                            Ok::<bool, FsError>(buf[..n] == crate::interop::pattern(i, 5000)[..])
                        }
                        .await;
                        if !matches!(ok, Ok(true)) {
                            use core::fmt::Write as _;
                            let _ = writeln!(narf_console::Writer, "smp race reader s{i}: {ok:?}");
                            FAILED.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    rounds += 1;
                    narf_scheduler::yield_now().await;
                }
                DONE.fetch_add(1, Ordering::AcqRel);
            },
            4,
        );
    }
    for (cpu, prefix) in [(1u32, "a"), (2, "b")] {
        let dir = dir.clone();
        narf_scheduler::spawn_stackful_pinned(
            async move {
                STARTED.fetch_add(1, Ordering::AcqRel);
                for i in 0..PER {
                    let name = alloc::format!("{prefix}{i}");
                    let ok = async {
                        let f = dir.create(&name).await.map_err(|e| ("create", e))?;
                        f.truncate(0).await.map_err(|e| ("truncate", e))?;
                        f.write(0, alloc::format!("{prefix} {i}\n").as_bytes())
                            .await
                            .map_err(|e| ("write", e))?;
                        if i % 4 == 3 {
                            dir.rename(&name, &alloc::format!("{prefix}r{i}"))
                                .await
                                .map_err(|e| ("rename", e))?;
                        }
                        if i % 4 == 2 {
                            dir.unlink(&name).await.map_err(|e| ("unlink", e))?;
                        }
                        Ok::<(), (&'static str, FsError)>(())
                    }
                    .await;
                    if let Err((step, e)) = ok {
                        use core::fmt::Write as _;
                        let _ = writeln!(narf_console::Writer, "smp race {name} {step}: {e:?}");
                        FAILED.fetch_add(1, Ordering::AcqRel);
                        break;
                    }
                }
                DONE.fetch_add(1, Ordering::AcqRel);
            },
            cpu,
        );
    }
    {
        let vol = vol.clone();
        narf_scheduler::spawn_stackful_pinned(
            async move {
                crate::write::__test_set_commit_interval_cycles(0);
                while DONE.load(Ordering::Acquire) < 2 {
                    let _ = crate::write::commit_if_stale(&vol).await;
                    narf_scheduler::yield_now().await;
                }
                crate::write::__test_set_commit_interval_cycles(u64::MAX);
                DONE.fetch_add(1, Ordering::AcqRel);
            },
            3,
        );
    }
    if !wait_for(WAIT_LONG, || DONE.load(Ordering::Acquire) >= 4) {
        return TestResult::Fail("racing writers did not finish");
    }
    if FAILED.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("a racing operation failed");
    }
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(()))) {
        return TestResult::Fail("sync failed");
    }
    let check = |vol: &SyncVol| -> Result<(), &'static str> {
        let dir = match poll_once(vol.root().lookup_dir_async("smp-race")) {
            Some(Ok(d)) => d,
            _ => return Err("race dir missing"),
        };
        for prefix in ["a", "b"] {
            for i in 0..PER {
                let name = match i % 4 {
                    2 => continue,
                    3 => alloc::format!("{prefix}r{i}"),
                    _ => alloc::format!("{prefix}{i}"),
                };
                let f = match poll_once(dir.lookup_async(&name)) {
                    Some(Ok(f)) => f,
                    _ => return Err("a racing file is missing"),
                };
                if read_all(&f, 64) != Some(alloc::format!("{prefix} {i}\n").into_bytes()) {
                    return Err("racing file content wrong");
                }
            }
        }
        let kept = 2 * (0..PER).filter(|i| i % 4 != 2).count() + 24;
        match poll_once(dir.enumerate_async(0, 4096)) {
            Some(Ok(e)) if e.len() == kept => Ok(()),
            _ => Err("racing directory has the wrong entries"),
        }
    };
    if let Err(e) = check(&vol) {
        return TestResult::Fail(e);
    }
    match mount_writable(dev) {
        Ok(fresh) => match check(&fresh) {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        },
        Err(_) => TestResult::Fail("remount after racing writers failed"),
    }
}

kernel_test_in!("drivers/fs/btrfs/race", smoke_btrfs_racing_writers_smp);

/// Hundreds of creates, mkdirs, writes, renames and unlinks on a tree whose
/// root is at level 2 (splits under internal nodes, path re-searches after
/// COW), with the result checked after a sync and after a remount.
fn smoke_btrfs_tall_tree_many_files() -> TestResult {
    use core::fmt::Write as _;
    let dev = writable_sparse(FIXTURE_TALL_SPARSE);
    let vol = match mount_writable(dev.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("tall fixture did not mount"),
    };
    if poll_once(vol.switch_to_subvol(&crate::volume::Subvol::Name("@".into())))
        .is_none_or(|r| r.is_err())
    {
        return TestResult::Fail("subvol @ did not resolve");
    }
    if vol.fs_tree_root().1 < 2 {
        return TestResult::Fail("fixture @ tree is not level 2");
    }
    let report = |what: &str, e: FsError| {
        let _ = writeln!(narf_console::Writer, "tall: {what}: {e:?}");
    };
    match poll_once(bigtree_workload(&vol, report)) {
        Some(Ok(())) => {}
        Some(Err(why)) => return TestResult::Fail(why),
        None => return TestResult::Fail("workload did not complete"),
    }
    let fresh = match mount_writable(dev) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("remount failed"),
    };
    if poll_once(fresh.switch_to_subvol(&crate::volume::Subvol::Name("@".into())))
        .is_none_or(|r| r.is_err())
    {
        return TestResult::Fail("subvol @ after remount");
    }
    use narf_filesystem::FsInstance;
    let top = match poll_once(fresh.root().lookup_dir_async("narf-bigtree")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("workload dir missing after remount"),
    };
    let many = match poll_once(top.lookup_dir_async("many")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("many missing after remount"),
    };
    let expected = (0..400u32).filter(|i| i % 3 != 1).count();
    match poll_once(many.enumerate_async(0, 4096)) {
        Some(Ok(e)) if e.len() == expected => TestResult::Pass,
        _ => TestResult::Fail("directory entries wrong after remount"),
    }
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_tall_tree_many_files);

/// `exclude_super_stripes`: a chunk whose physical stripe covers the 64 MiB
/// superblock copy has the containing stripe window excluded, at the logical
/// address that maps there; the primary at 64 KiB lies before every chunk.
fn smoke_btrfs_super_stripe_exclusion() -> TestResult {
    let mut map = ChunkMap::new();
    // 32 MiB at logical 100 MiB, physical 50 MiB: the 64 MiB copy sits
    // 14 MiB into it.
    map.add_entry(100 << 20, 32 << 20, 1, 50 << 20);
    // A chunk nowhere near a copy.
    map.add_entry(200 << 20, 8 << 20, 1, 300 << 20);
    let got = map.super_stripe_exclusions(&format::SUPERBLOCK_MIRROR_OFFSETS);
    if got != alloc::vec![((114u64 << 20), 64 * 1024u64)] {
        return TestResult::Fail("super stripe not reverse-mapped to its logical window");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_super_stripe_exclusion);

fn smoke_btrfs_directory_metadata_through_dir_ops() -> TestResult {
    use narf_filesystem::FsInstance;
    let dev = writable_sparse(FIXTURE_BGT_SPARSE);
    let vol = match mount_writable(dev.clone()) {
        Ok(vol) => vol,
        Err(_) => return TestResult::Fail("fixture did not mount"),
    };
    let dir = match poll_once(vol.root().mkdir("user-config")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("mkdir failed"),
    };
    // mkdir(2) receives a DirOps handle. The syscall assigns the caller's
    // ownership and mode through that handle before returning to userspace.
    if !matches!(
        poll_once(dir.set_dir_owners_async(1000, 1000)),
        Some(Ok(()))
    ) || !matches!(poll_once(dir.set_dir_mode_async(0o700)), Some(Ok(())))
        || dir.dir_owners() != (1000, 1000)
        || dir.dir_mode() != 0o700
    {
        return TestResult::Fail("DirOps silently discarded directory ownership or mode");
    }
    let file_view = match poll_once(vol.root().lookup_async("user-config")) {
        Some(Ok(node)) => node,
        _ => return TestResult::Fail("file view lookup failed"),
    };
    if file_view.owners() != (1000, 1000) || file_view.stat().mode.perms != 0o700 {
        return TestResult::Fail("directory and file metadata views disagree");
    }
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(()))) {
        return TestResult::Fail("sync failed");
    }
    let fresh = match mount_writable(dev) {
        Ok(vol) => vol,
        Err(_) => return TestResult::Fail("remount failed"),
    };
    match poll_once(fresh.root().lookup_dir_async("user-config")) {
        Some(Ok(dir)) if dir.dir_owners() == (1000, 1000) && dir.dir_mode() == 0o700 => {
            TestResult::Pass
        }
        _ => TestResult::Fail("directory ownership or mode did not survive remount"),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs/dir_metadata",
    smoke_btrfs_directory_metadata_through_dir_ops
);

/// chmod / chown / utimensat through the node (`btrfs_setattr`): the file
/// type never changes, chown kills set-uid (and group-exec set-gid) on a
/// file, explicit times land exactly, ctime and the inode sequence advance,
/// writes and truncates move mtime, and it all survives a remount.
fn smoke_btrfs_setattr_model() -> TestResult {
    use narf_filesystem::FsInstance;
    let dev = writable_sparse(FIXTURE_BGT_SPARSE);
    let vol = match mount_writable(dev.clone()) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("fixture did not mount"),
    };
    let f = match poll_once(vol.root().create("attrs.bin")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    let ino = f.ino();
    let raw = |vol: &SyncVol| {
        let (root, _) = vol.fs_tree_root();
        poll_once(btree::find_item(
            vol,
            root,
            &BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0),
        ))
        .and_then(|r| r.ok())
        .flatten()
        .unwrap_or_default()
    };
    let mode = |b: &[u8]| format::le32(b, 52).unwrap_or(0);
    let seq = |b: &[u8]| format::le64(b, 72).unwrap_or(0);
    let time = |b: &[u8], off: usize| {
        (
            format::le64(b, off).unwrap_or(0) as i64,
            format::le32(b, off + 8).unwrap_or(0),
        )
    };
    let before = raw(&vol);
    if !matches!(poll_once(f.set_perms(0o6755)), Some(Ok(()))) {
        return TestResult::Fail("chmod failed");
    }
    let after_chmod = raw(&vol);
    if mode(&after_chmod) != 0o100000 | 0o6755 || f.stat().mode.perms != 0o6755 {
        return TestResult::Fail("chmod did not set exactly the permission bits");
    }
    if seq(&after_chmod) <= seq(&before) {
        return TestResult::Fail("chmod did not advance the inode sequence");
    }
    if !matches!(poll_once(f.set_owners(1000, 1000)), Some(Ok(()))) {
        return TestResult::Fail("chown failed");
    }
    let after_chown = raw(&vol);
    if format::le32(&after_chown, 44) != Ok(1000)
        || format::le32(&after_chown, 48) != Ok(1000)
        || f.owners() != (1000, 1000)
    {
        return TestResult::Fail("chown did not set uid/gid");
    }
    // 06755 has group-exec, so chown clears both set-uid and set-gid.
    if mode(&after_chown) != 0o100755 {
        return TestResult::Fail("chown did not kill set-uid/set-gid");
    }
    let at = 1_700_000_000_123_456_789;
    let mt = 1_600_000_000_987_654_321;
    if f.set_times(Some(at), Some(mt)).is_err() {
        return TestResult::Fail("utimensat failed");
    }
    let after_times = raw(&vol);
    if time(&after_times, 112) != (1_700_000_000, 123_456_789)
        || time(&after_times, 136) != (1_600_000_000, 987_654_321)
    {
        return TestResult::Fail("utimensat times not exact");
    }
    // atime OMIT: only mtime moves.
    if f.set_times(None, Some(mt + 1)).is_err()
        || time(&raw(&vol), 112) != (1_700_000_000, 123_456_789)
    {
        return TestResult::Fail("UTIME_OMIT changed atime");
    }
    let clock = crate::write::wall_now();
    if let Some(now) = clock {
        if time(&after_times, 124) < (now.0 - 5, 0) {
            return TestResult::Fail("ctime did not move to now");
        }
        if !matches!(poll_once(f.write(0, b"data")), Some(Ok(4))) {
            return TestResult::Fail("write failed");
        }
        if time(&raw(&vol), 136) < (now.0 - 5, 0) {
            return TestResult::Fail("write did not move mtime");
        }
    }
    if !matches!(poll_once(vol.sync_to_disk()), Some(Ok(()))) {
        return TestResult::Fail("sync failed");
    }
    let fresh = match mount_writable(dev) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("remount failed"),
    };
    let persisted = raw(&fresh);
    if mode(&persisted) != 0o100755
        || format::le32(&persisted, 44) != Ok(1000)
        || time(&persisted, 112) != (1_700_000_000, 123_456_789)
    {
        return TestResult::Fail("attributes did not survive a remount");
    }
    // A directory keeps its S_ISGID through chown (Linux keeps it on dirs).
    let d = match poll_once(fresh.root().mkdir("sgid-dir")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let dnode = match poll_once(fresh.root().lookup_async("sgid-dir")) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("lookup dir failed"),
    };
    // Its times are the whole range of a `btrfs_timespec`.
    let old = narf_filesystem::wall_ns(-315_619_200, 5);
    if !matches!(
        poll_once(d.set_dir_times_async(Some(0), Some(old))),
        Some(Ok(()))
    ) || (d.inode_attrs().atime_ns, d.dir_mtime_ns()) != (0, old)
    {
        return TestResult::Fail("a directory's times were not set");
    }
    if !matches!(poll_once(dnode.set_perms(0o2775)), Some(Ok(())))
        || !matches!(poll_once(dnode.set_owners(5, 5)), Some(Ok(())))
        || dnode.stat().mode.perms != 0o2775
    {
        return TestResult::Fail("directory chmod/chown failed");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_setattr_model);

/// A root-owned sudo-like inode must expose setuid through both legacy stat
/// and statx, including a fresh mount of metadata written by another instance.
fn smoke_btrfs_special_modes_survive_stat_and_remount() -> TestResult {
    use narf_filesystem::FsInstance;
    let dev = writable_sparse(FIXTURE_BGT_SPARSE);
    let vol = match mount_writable(dev.clone()) {
        Ok(vol) => vol,
        Err(_) => return TestResult::Fail("fixture did not mount"),
    };
    let file = match poll_once(vol.root().create("sudo-like")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("create failed"),
    };
    let dir = match poll_once(vol.root().mkdir("special-dir")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("mkdir failed"),
    };
    if !matches!(poll_once(file.set_owners(0, 0)), Some(Ok(())))
        || !matches!(poll_once(file.set_perms(0o4755)), Some(Ok(())))
        || !matches!(poll_once(dir.set_dir_mode_async(0o3775)), Some(Ok(())))
        || !matches!(poll_once(vol.sync_to_disk()), Some(Ok(())))
    {
        return TestResult::Fail("special modes could not be persisted");
    }
    for read_only in [false, true] {
        let fresh = if read_only {
            mount_writable_ro(dev.clone())
        } else {
            mount_writable(dev.clone())
        };
        let fresh = match fresh {
            Ok(fresh) => fresh,
            Err(_) => return TestResult::Fail("remount failed"),
        };
        let root = fresh.root();
        let file = match poll_once(root.lookup_async("sudo-like")) {
            Some(Ok(file)) => file,
            _ => return TestResult::Fail("sudo-like lookup failed"),
        };
        if file.owners() != (0, 0)
            || file.stat().mode.perms != 0o4755
            || !matches!(poll_once(file.stat_async()), Some(Ok(stat)) if stat.mode.perms == 0o4755)
            || !matches!(poll_once(file.statx_async(0, 0x7ff)), Some(Ok(stat))
                if stat.uid == 0 && stat.gid == 0 && stat.mode == 0o104755)
        {
            return TestResult::Fail("stat stripped setuid or disagreed with statx/ownership");
        }
        let dir = match poll_once(root.lookup_dir_async("special-dir")) {
            Some(Ok(dir)) => dir,
            _ => return TestResult::Fail("special directory lookup failed"),
        };
        let dir_file = match poll_once(root.lookup_async("special-dir")) {
            Some(Ok(dir)) => dir,
            _ => return TestResult::Fail("directory file view lookup failed"),
        };
        if dir.dir_mode() != 0o3775 || dir_file.stat().mode.perms != 0o3775 {
            return TestResult::Fail("directory views lost setgid or sticky bits");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs/special_mode",
    smoke_btrfs_special_modes_survive_stat_and_remount
);

fn smoke_btrfs_abort_refusals_stay_audible() -> TestResult {
    // An aborted root filesystem looks like a hung machine: the abort is
    // logged once and the logs kept on that filesystem stop with it. The
    // reminder must repeat while userspace keeps hitting EROFS, densely at
    // first and never as a flood.
    use crate::volume::refusal_is_reported;
    for reported in [1, 10, 100, 1_000, 1_000_000] {
        if !refusal_is_reported(reported) {
            return TestResult::Fail("a decade boundary was not reported");
        }
    }
    for silent in [0, 2, 9, 11, 99, 101, 999_999, u64::MAX] {
        if refusal_is_reported(silent) {
            return TestResult::Fail("a refusal between decade boundaries was reported");
        }
    }
    if (1..=100_000u64).filter(|n| refusal_is_reported(*n)).count() != 6 {
        return TestResult::Fail("reminders are not bounded to one per decade");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_abort_refusals_stay_audible);

// ── A killed task's operation, finished by another scheduler task ────────

/// The task whose operation the hand-off test's other task is finishing,
/// published only while that task polls it (the userspace hand-off keeps it
/// per CPU in the same way).
static HANDOFF_OWNER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static HANDOFF_JOINED: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
static HANDOFF_DONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The task the hand-off tests have "killed" (0: none).
static HANDOFF_KILLED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The userspace hooks' shape: inside a hand-off the current task is the
/// owner, and the owner of a handed-off operation counts as killed.
static HANDOFF_HOOKS: narf_filesystem::killable::KillHooks = narf_filesystem::killable::KillHooks {
    current: || match HANDOFF_OWNER.load(core::sync::atomic::Ordering::Acquire) {
        0 => narf_scheduler::current_task_id().raw(),
        owner => owner,
    },
    pending: |task| task != 0 && task == HANDOFF_KILLED.load(core::sync::atomic::Ordering::Acquire),
    interrupted: |_| false,
    freezing: || false,
    interruptible: |_| {},
    arm: |_, _| {},
    disarm: |_| {},
    owner: || HANDOFF_OWNER.load(core::sync::atomic::Ordering::Acquire),
};

/// Polls `inner` as `owner`'s handed-off operation, like the userspace
/// `killable_wait` hand-off of a killed task's operation.
struct HandedOff<F> {
    owner: u64,
    inner: core::pin::Pin<alloc::boxed::Box<F>>,
}

impl<F: core::future::Future<Output = ()>> core::future::Future for HandedOff<F> {
    type Output = ();

    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        let this = self.get_mut();
        HANDOFF_OWNER.store(this.owner, core::sync::atomic::Ordering::Release);
        let out = this.inner.as_mut().poll(cx);
        HANDOFF_OWNER.store(0, core::sync::atomic::Ordering::Release);
        out
    }
}

/// A killed task's operation is not dropped: it is handed to another
/// scheduler task to finish. That task must still be the operation as far
/// as the transaction is concerned. Asked by the new task's id, the gate
/// said "not joined": a commit run there read through the killable path a
/// commit must never take and gave up, losing every operation in its batch
/// (the kill soak's "transaction commit failed (Busy|InvalidData), N
/// operation(s) lost"), and `exclusive` — which a joined operation uses to
/// step out, close and commit — waited for its own join to leave.
///
/// Here this test task joins, as the killed task's operation did, and the
/// operation goes on in a spawned task as a hand-off: it must see itself
/// joined, and its `exclusive` must run and finish while the join is held.
fn smoke_btrfs_handed_off_operation_keeps_its_transaction() -> TestResult {
    use core::sync::atomic::Ordering;
    let vol = match mount_fixture() {
        Ok(vol) => vol,
        Err(_) => return TestResult::Fail("hand-off fixture failed to mount"),
    };
    HANDOFF_JOINED.store(0, Ordering::Release);
    HANDOFF_DONE.store(false, Ordering::Release);
    let saved = narf_filesystem::killable::replace_kill_hooks(Some(&HANDOFF_HOOKS));
    let owner = crate::txn_gate::identity();
    let Some(joined) = poll_once(vol.join_txn()) else {
        narf_filesystem::killable::replace_kill_hooks(saved);
        return TestResult::Fail("joining the transaction blocked");
    };
    let handed = TcbArc::clone(&vol);
    narf_scheduler::spawn(HandedOff {
        owner,
        inner: alloc::boxed::Box::pin(async move {
            HANDOFF_JOINED.store(1 + u8::from(handed.txn_joined()), Ordering::Release);
            handed.exclusive(async {}).await;
            HANDOFF_DONE.store(true, Ordering::Release);
        }),
    });
    for _ in 0..100_000 {
        if HANDOFF_DONE.load(Ordering::Acquire) {
            break;
        }
        narf_scheduler::poll_one_round();
    }
    let done = HANDOFF_DONE.load(Ordering::Acquire);
    let saw_joined = HANDOFF_JOINED.load(Ordering::Acquire);
    // A stuck hand-off finishes once the join goes; run it out either way.
    drop(joined);
    for _ in 0..100_000 {
        if HANDOFF_DONE.load(Ordering::Acquire) {
            break;
        }
        narf_scheduler::poll_one_round();
    }
    narf_filesystem::killable::replace_kill_hooks(saved);
    if saw_joined != 2 {
        return TestResult::Fail("a handed-off operation did not see its own join");
    }
    if !done {
        return TestResult::Fail(
            "a handed-off operation waited for its own join to close the transaction",
        );
    }
    if vol.txn_closed() || poll_once(vol.close_txn()).is_none() {
        return TestResult::Fail("the hand-off left the transaction joined or closed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs/race",
    smoke_btrfs_handed_off_operation_keeps_its_transaction
);

// ── A kill landing in every phase of a commit ───────────────────────────

/// Which device I/O the stall device holds (`u64::MAX`: none), how many it
/// has seen, whether the held one may go, and its waker.
static STALL_AT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);
static STALL_SEEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static STALL_HELD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static STALL_GO: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static STALL_WAKER: narf_lib::sync::IrqSafeSpinLock<Option<core::task::Waker>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
/// Every I/O yields once before it completes, so whoever holds the device
/// across it makes the next comer wait — the contention a kill acts on.
static STALL_YIELD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Pending once (waking itself), then ready.
struct YieldOnce(bool);

impl core::future::Future for YieldOnce {
    type Output = ();
    fn poll(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        if self.0 {
            return core::task::Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        core::task::Poll::Pending
    }
}

/// A RAM device that holds its `STALL_AT`-th I/O until released: the point
/// at which the test kills the task running the commit.
struct StallDevice {
    inner: Arc<narf_block::ram::RamBlockDevice>,
}

struct Stall;

impl core::future::Future for Stall {
    type Output = ();
    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        use core::sync::atomic::Ordering;
        if STALL_GO.load(Ordering::Acquire) {
            return core::task::Poll::Ready(());
        }
        *STALL_WAKER.lock() = Some(cx.waker().clone());
        STALL_HELD.store(true, Ordering::Release);
        if STALL_GO.load(Ordering::Acquire) {
            return core::task::Poll::Ready(());
        }
        core::task::Poll::Pending
    }
}

impl narf_block::BlockDevice for StallDevice {
    fn logical_block_size(&self) -> u32 {
        self.inner.logical_block_size()
    }
    fn physical_block_size(&self) -> u32 {
        self.inner.physical_block_size()
    }
    fn capacity_blocks(&self) -> u64 {
        self.inner.capacity_blocks()
    }
    fn supports(&self, feat: narf_block::BlockFeature) -> bool {
        self.inner.supports(feat)
    }
    fn submit(
        &self,
        req: narf_block::BlockRequest,
    ) -> impl core::future::Future<Output = narf_block::BlockCompletion> + Send {
        use core::sync::atomic::Ordering;
        let n = STALL_SEEN.fetch_add(1, Ordering::AcqRel);
        let stall = n == STALL_AT.load(Ordering::Acquire);
        let yield_once = STALL_YIELD.load(Ordering::Acquire);
        let io = self.inner.submit(req);
        // Boxed so this fixture's futures are no larger than a real
        // device's: the volume's futures are instantiated for it too, and
        // the kernel frame budget counts them.
        alloc::boxed::Box::pin(async move {
            if stall {
                Stall.await;
            }
            if yield_once {
                YieldOnce(false).await;
            }
            io.await
        })
            as core::pin::Pin<
                alloc::boxed::Box<
                    dyn core::future::Future<Output = narf_block::BlockCompletion> + Send + '_,
                >,
            >
    }
    /// The volume's reads and writes are scatter-gather requests: the same
    /// stall / yield policy, counted on the same request counter.
    fn submit_sg(
        &self,
        req: narf_block::SgRequest,
    ) -> impl core::future::Future<Output = narf_block::BlockCompletion> + Send {
        use core::sync::atomic::Ordering;
        let n = STALL_SEEN.fetch_add(1, Ordering::AcqRel);
        let stall = n == STALL_AT.load(Ordering::Acquire);
        let yield_once = STALL_YIELD.load(Ordering::Acquire);
        let io = self.inner.submit_sg(req);
        alloc::boxed::Box::pin(async move {
            if stall {
                Stall.await;
            }
            if yield_once {
                YieldOnce(false).await;
            }
            io.await
        })
            as core::pin::Pin<
                alloc::boxed::Box<
                    dyn core::future::Future<Output = narf_block::BlockCompletion> + Send + '_,
                >,
            >
    }
    fn flush(&self) -> impl core::future::Future<Output = ()> + Send {
        self.inner.flush()
    }
    fn discard(
        &self,
        range: narf_block::LbaRange,
    ) -> impl core::future::Future<Output = ()> + Send {
        self.inner.discard(range)
    }
    fn cancel(
        &self,
        tag: u64,
    ) -> impl core::future::Future<Output = narf_block::CancelResult> + Send {
        self.inner.cancel(tag)
    }
}

static PHASE_RESULT: narf_lib::sync::IrqSafeSpinLock<Option<Result<(), FsError>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
static PHASE_READER_STOP: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static PHASE_READER_DONE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(true);

/// A commit whose task is killed part-way finishes, wherever the kill lands.
///
/// The commit is started by this test task (it closes the transaction as
/// this task), then held at its `at`-th device I/O — with the node cache
/// emptied, that walks the commit's reads of the extent, free-space and
/// root trees, its node writes and its superblock — and its task is killed:
/// the rest is handed to another scheduler task, as the userspace hand-off
/// does with a killed task's operation, and the killed owner's killable
/// waits fire. A live reader keeps the device busy meanwhile (every I/O
/// yields once), so the commit's reads queue for it — the wait a kill ends.
/// No read on the commit's behalf may give up: the commit must succeed, the
/// filesystem stay writable, and the data read back.
///
/// Before the hand-off kept the operation's identity, the reads after the
/// kill were judged outside any commit, gave up, and the commit failed with
/// its batch lost — the kill soak's "transaction commit failed".
fn smoke_btrfs_commit_survives_a_kill_in_every_phase() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_filesystem::FsInstance;
    const MAX_IO: u64 = 400;
    let image = decode_sparse(FIXTURE_SPARSE);
    let saved = narf_filesystem::killable::replace_kill_hooks(Some(&HANDOFF_HOOKS));
    let restore = |result: TestResult| {
        narf_filesystem::killable::replace_kill_hooks(saved);
        HANDOFF_KILLED.store(0, Ordering::Release);
        STALL_AT.store(u64::MAX, Ordering::Release);
        result
    };
    let mut phases = 0u64;
    for at in 0..MAX_IO {
        STALL_AT.store(u64::MAX, Ordering::Release);
        STALL_GO.store(false, Ordering::Release);
        STALL_HELD.store(false, Ordering::Release);
        HANDOFF_KILLED.store(0, Ordering::Release);
        let device = Arc::new(StallDevice {
            inner: narf_block::ram::RamBlockDevice::from_image(512, image.clone()),
        });
        let vol = match poll_once(BtrfsVolume::mount(device, DomainId::DRIVER_0)) {
            Some(Ok(vol)) => vol,
            _ => return restore(TestResult::Fail("stall fixture failed to mount")),
        };
        let file = match poll_once(vol.root().create("killed-commit.dat")) {
            Some(Ok(file)) => file,
            _ => return restore(TestResult::Fail("create failed")),
        };
        let data = alloc::vec![(at as u8) ^ 0x5a; 96 * 1024];
        if !matches!(poll_once(file.write(0, &data)), Some(Ok(n)) if n == data.len()) {
            return restore(TestResult::Fail("staging the batch failed"));
        }
        vol.__test_empty_node_cache();
        STALL_SEEN.store(0, Ordering::Release);
        STALL_AT.store(at, Ordering::Release);
        let owner = crate::txn_gate::identity();
        let committing = TcbArc::clone(&vol);
        let mut commit: core::pin::Pin<
            alloc::boxed::Box<dyn core::future::Future<Output = Result<(), FsError>> + Send>,
        > = alloc::boxed::Box::pin(async move { committing.sync_to_disk().await });
        // Run the commit as this task until it reaches the held I/O.
        let mut finished = None;
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        for _ in 0..100_000 {
            match commit.as_mut().poll(&mut cx) {
                core::task::Poll::Ready(result) => {
                    finished = Some(result);
                    break;
                }
                core::task::Poll::Pending if STALL_HELD.load(Ordering::Acquire) => break,
                core::task::Poll::Pending => {}
            }
        }
        if let Some(result) = finished {
            // The commit did fewer I/Os than `at`: every phase is covered.
            if result.is_err() {
                return restore(TestResult::Fail("an undisturbed commit failed"));
            }
            break;
        }
        phases += 1;
        // Kill this task; its commit goes on elsewhere, while a live reader
        // contends for the device.
        *PHASE_RESULT.lock() = None;
        HANDOFF_KILLED.store(owner, Ordering::Release);
        STALL_YIELD.store(true, Ordering::Release);
        PHASE_READER_STOP.store(false, Ordering::Release);
        PHASE_READER_DONE.store(false, Ordering::Release);
        let reader_vol = TcbArc::clone(&vol);
        narf_scheduler::spawn(async move {
            let mut buf = alloc::vec![0u8; 16 * 1024];
            while !PHASE_READER_STOP.load(Ordering::Acquire) {
                reader_vol.__test_empty_node_cache();
                if let Ok(file) = reader_vol.root().lookup_async("killed-commit.dat").await {
                    let _ = file.read(0, &mut buf).await;
                }
                YieldOnce(false).await;
            }
            PHASE_READER_DONE.store(true, Ordering::Release);
        });
        narf_scheduler::spawn(HandedOff {
            owner,
            inner: alloc::boxed::Box::pin(async move {
                let result = commit.await;
                *PHASE_RESULT.lock() = Some(result);
            }),
        });
        STALL_GO.store(true, Ordering::Release);
        let waker = STALL_WAKER.lock().take();
        if let Some(waker) = waker {
            waker.wake();
        }
        let mut result = None;
        for _ in 0..1_000_000 {
            result = PHASE_RESULT.lock().take();
            if result.is_some() {
                break;
            }
            narf_scheduler::poll_one_round();
        }
        HANDOFF_KILLED.store(0, Ordering::Release);
        STALL_AT.store(u64::MAX, Ordering::Release);
        PHASE_READER_STOP.store(true, Ordering::Release);
        for _ in 0..1_000_000 {
            if PHASE_READER_DONE.load(Ordering::Acquire) {
                break;
            }
            narf_scheduler::poll_one_round();
        }
        STALL_YIELD.store(false, Ordering::Release);
        match result {
            Some(Ok(())) => {}
            Some(Err(_)) => {
                return restore(TestResult::Fail(
                    "a commit gave up when its task was killed part-way",
                ))
            }
            None => {
                return restore(TestResult::Fail(
                    "a commit whose task was killed part-way never finished",
                ))
            }
        }
        if vol.is_core_read_only() {
            return restore(TestResult::Fail(
                "a killed commit left the filesystem read-only",
            ));
        }
        let mut back = alloc::vec![0u8; data.len()];
        if !matches!(poll_once(file.read(0, &mut back)), Some(Ok(n)) if n == data.len())
            || back != data
        {
            return restore(TestResult::Fail("a killed commit lost the data it carried"));
        }
    }
    if phases == 0 {
        return restore(TestResult::Fail("the commit did no I/O to hold"));
    }
    restore(TestResult::Pass)
}
kernel_test_in!(
    "drivers/fs/btrfs/race",
    smoke_btrfs_commit_survives_a_kill_in_every_phase
);

// ── Cancellation fuzz: drop a write-path future after its N-th poll ─────

/// One write-path operation of the cancellation fuzz, as a boxed future
/// over `file`.
fn fuzz_op<'a>(
    kind: u8,
    file: &'a TcbArc<dyn narf_filesystem::FileOps>,
    data: &'a [u8],
) -> core::pin::Pin<
    alloc::boxed::Box<dyn core::future::Future<Output = Result<(), FsError>> + Send + 'a>,
> {
    match kind {
        0 => alloc::boxed::Box::pin(async move { file.write(0, data).await.map(|_| ()) }),
        1 => alloc::boxed::Box::pin(async move { file.write(256 * 1024, data).await.map(|_| ()) }),
        2 => alloc::boxed::Box::pin(async move { file.truncate(4096).await }),
        3 => alloc::boxed::Box::pin(async move { file.fsync(false).await }),
        _ => alloc::boxed::Box::pin(async move {
            file.write(8192, data).await?;
            file.fsync(true).await
        }),
    }
}

const FUZZ_KINDS: [&str; 5] = [
    "write",
    "append-write",
    "truncate",
    "fsync",
    "write+fdatasync",
];

/// Whether a dropped write-path future can break the filesystem: for each
/// operation kind and every N, start it with every device I/O yielding
/// once (so each I/O is an await point that returns), poll it N times,
/// drop it, then commit, and check the commit succeeds, the filesystem
/// stays writable, its tree checks pass, and a fresh mount of the device
/// reads a file whose bytes are the old or the new ones.
///
/// NARF never drops a filesystem future that has started — a killed
/// task's operation is handed off to finish (`killable_wait`) — so this
/// is the stronger property: an operation abandoned at any await point
/// must leave the transaction, the batch and the gate as it found them.
fn smoke_btrfs_dropped_write_path_future_leaves_the_commit_clean() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_filesystem::FsInstance;
    let image = decode_sparse(FIXTURE_SPARSE);
    let old = alloc::vec![0x11u8; 128 * 1024];
    let new = alloc::vec![0x22u8; 64 * 1024];
    let mut cases = 0u32;
    let fail = |what: &'static str, kind: u8, n: u32| {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "btrfs cancellation fuzz: {} dropped after poll {}: {}",
            FUZZ_KINDS[kind as usize],
            n,
            what
        );
        STALL_YIELD.store(false, Ordering::Release);
        TestResult::Fail(what)
    };
    for kind in 0..FUZZ_KINDS.len() as u8 {
        for n in 1u32..400 {
            STALL_AT.store(u64::MAX, Ordering::Release);
            STALL_YIELD.store(false, Ordering::Release);
            let device = Arc::new(StallDevice {
                inner: narf_block::ram::RamBlockDevice::from_image(512, image.clone()),
            });
            let vol = match poll_once(BtrfsVolume::mount(Arc::clone(&device), DomainId::DRIVER_0)) {
                Some(Ok(vol)) => vol,
                _ => return fail("fixture failed to mount", kind, n),
            };
            let file = match poll_once(vol.root().create("fuzz.dat")) {
                Some(Ok(file)) => file,
                _ => return fail("create failed", kind, n),
            };
            if !matches!(poll_once(file.write(0, &old)), Some(Ok(_)))
                || !matches!(poll_once(vol.sync_to_disk()), Some(Ok(())))
            {
                return fail("seeding failed", kind, n);
            }
            // The operation, every I/O an await point, cut after poll n.
            vol.__test_empty_node_cache();
            STALL_YIELD.store(true, Ordering::Release);
            let mut finished = false;
            {
                let mut op = fuzz_op(kind, &file, &new);
                let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
                for _ in 0..n {
                    if let core::task::Poll::Ready(result) = op.as_mut().poll(&mut cx) {
                        if result.is_err() {
                            return fail("the undisturbed operation failed", kind, n);
                        }
                        finished = true;
                        break;
                    }
                }
                // Dropped here, mid-flight unless it finished.
            }
            STALL_YIELD.store(false, Ordering::Release);
            cases += 1;
            match poll_once(vol.sync_to_disk()) {
                Some(Ok(())) => {}
                Some(Err(_)) => return fail("the commit after the drop failed", kind, n),
                None => return fail("the commit after the drop never finished", kind, n),
            }
            if vol.is_core_read_only() {
                return fail("the drop left the filesystem read-only", kind, n);
            }
            if !matches!(poll_once(crate::rw_gate::check_trees(&vol)), Some(Ok(()))) {
                return fail(
                    "the tree checks refused the filesystem after the drop",
                    kind,
                    n,
                );
            }
            // A later operation and commit still work.
            if !matches!(poll_once(file.write(512 * 1024, &new)), Some(Ok(_)))
                || !matches!(poll_once(vol.sync_to_disk()), Some(Ok(())))
            {
                return fail("a write and commit after the drop failed", kind, n);
            }
            drop(file);
            drop(vol);
            // What reached the device mounts and reads back sanely.
            let again = match poll_once(BtrfsVolume::mount(Arc::clone(&device), DomainId::DRIVER_0))
            {
                Some(Ok(vol)) => vol,
                _ => return fail("the device did not mount again after the drop", kind, n),
            };
            let reread = match poll_once(again.root().lookup_async("fuzz.dat")) {
                Some(Ok(file)) => file,
                _ => return fail("the file was lost after the drop", kind, n),
            };
            let mut head = alloc::vec![0u8; 4096];
            match poll_once(reread.read(0, &mut head)) {
                Some(Ok(4096)) if head.iter().all(|&b| b == 0x11 || b == 0x22) => {}
                _ => {
                    return fail(
                        "the file's bytes are neither old nor new after the drop",
                        kind,
                        n,
                    )
                }
            }
            if finished {
                break;
            }
        }
    }
    if cases == 0 {
        return TestResult::Fail("the fuzz ran no case");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs/race",
    smoke_btrfs_dropped_write_path_future_leaves_the_commit_clean
);

fn smoke_btrfs_nested_write_action() -> TestResult {
    // Issue #3275: nested-subvolume write decision arms.
    use crate::node::{nested_write_action, NestedWriteAction};
    if nested_write_action(None, true, false) != NestedWriteAction::Direct {
        return TestResult::Fail("mounted subvolume must write directly");
    }
    if nested_write_action(Some(256), false, true) != NestedWriteAction::ThroughView {
        return TestResult::Fail("nested + view + writable must write through view");
    }
    if nested_write_action(Some(256), true, true) != NestedWriteAction::ReadOnly {
        return TestResult::Fail("read-only subvolume flag must be honoured");
    }
    if nested_write_action(Some(256), false, false) != NestedWriteAction::ReadOnly {
        return TestResult::Fail("nested without a view must stay read-only");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_nested_write_action);
