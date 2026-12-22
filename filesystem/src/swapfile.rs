// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: mm/swapfile.c, mm/page_io.c.

//! Swap files and swap partitions: `swapon(2)` / `swapoff(2)` below the
//! system call.
//!
//! `narf_memory::swap` keeps the slots of an area and moves pages; this
//! module gives it the storage. [`activate`] checks the `mkswap` header, maps
//! the file to the blocks of its device once, and hands `narf_memory` a
//! backend that does its I/O on those blocks directly, as Linux's swap I/O
//! bypasses the filesystem. The blocks must therefore stay where they are:
//! while an area is active [`is_active`] answers for its file, and the VFS
//! refuses to write, resize, unlink, rename or map it shared-writable
//! (`IS_SWAPFILE`).
//!
//! A filesystem takes part by implementing [`FileOps::bmap`] and
//! [`FileOps::swap_device`]; on any other, `swapon` is `EINVAL`.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_block::BlockDeviceSync;
use narf_lib::readiness::WaitQueue;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::swap::SwapTier;
use narf_memory::swap_block::{
    parse_swap_header, BlockSwapBackend, SwapBlockIo, SwapHeaderError, SWAP_SECTOR_SIZE,
};
use narf_memory::ActivateSwapError;

use crate::{FileOps, FileType, FsError};

const PAGE: usize = 4096;
const SECTORS_PER_PAGE: u64 = (PAGE / SWAP_SECTOR_SIZE) as u64;
/// Largest transfer handed to a device in one call.
const MAX_TRANSFER_PAGES: u64 = 256;
/// Blocks of a swap file mapped between two chances for other tasks to run.
const MAP_BATCH: u64 = 512;

/// Why [`activate`] refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SwapOnError {
    /// The file is an active swap area already, or its device is mounted.
    Busy,
    /// Not a swap area, or one that cannot be used from here.
    Invalid,
    NoMemory,
    /// `MAX_SWAPFILES` areas are active.
    TableFull,
    Fs(FsError),
}

impl From<FsError> for SwapOnError {
    fn from(error: FsError) -> Self {
        SwapOnError::Fs(error)
    }
}

/// The choices `swapon(2)` makes with its flags.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SwapOnOptions {
    /// `SWAP_FLAG_PREFER`'s priority; `None` is Linux's default, -1.
    pub priority: Option<u16>,
    /// Discard the whole area once, now.
    pub discard_area: bool,
    /// Discard clusters of freed slots before they are used again.
    pub discard_pages: bool,
}

/// What an area lives on: which file, or which device whatever node names it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Backing {
    Device(u64),
    File { dev: u64, ino: u64 },
}

impl Backing {
    fn of(file: &dyn FileOps) -> Self {
        if file.stat().mode.file_type == FileType::Block {
            Backing::Device(file.rdev())
        } else {
            Backing::File {
                dev: file.inode_attrs().dev,
                ino: file.ino(),
            }
        }
    }
}

/// An active swap area, or one that is being activated.
struct Area {
    backing: Backing,
    path: String,
    /// `None` until `narf_memory` has the area.
    swap_type: Option<u8>,
    /// Keeps the file, and with it the mount, alive.
    _file: Arc<dyn FileOps>,
}

static AREAS: IrqSafeSpinLock<Vec<Area>> = IrqSafeSpinLock::new(Vec::new());
/// `AREAS.len()`, for [`is_active`] on the write path.
static AREA_COUNT: AtomicUsize = AtomicUsize::new(0);

/// `proc_poll_event`: counts the changes to `/proc/swaps`.
static CHANGES: AtomicU64 = AtomicU64::new(0);
/// `proc_poll_wait`.
pub(crate) static CHANGE_WAIT: WaitQueue = WaitQueue::new();

pub(crate) fn changes() -> u64 {
    CHANGES.load(Ordering::Acquire)
}

fn note_change() {
    CHANGES.fetch_add(1, Ordering::AcqRel);
    CHANGE_WAIT.wake(crate::POLL_PRI | crate::POLL_ERR | crate::POLL_IN);
}

/// `IS_SWAPFILE`: whether `file` is an active swap area, or its device is.
pub fn is_active(file: &dyn FileOps) -> bool {
    if AREA_COUNT.load(Ordering::Acquire) == 0 {
        return false;
    }
    let backing = Backing::of(file);
    AREAS.lock().iter().any(|area| area.backing == backing)
}

/// Whether the registered block device `name` is an active swap area: a
/// filesystem on it must not be mounted.
pub fn device_is_active(name: &str) -> bool {
    AREA_COUNT.load(Ordering::Acquire) != 0
        && crate::devfs_block::lookup_block_file(name).is_some_and(|file| is_active(file.as_ref()))
}

/// The swap type of the active area on `file`.
pub fn swap_type_of(file: &dyn FileOps) -> Option<u8> {
    let backing = Backing::of(file);
    let areas = AREAS.lock();
    areas
        .iter()
        .find(|area| area.backing == backing)
        .and_then(|area| area.swap_type)
}

/// An entry of [`AREAS`] that goes away again unless it is completed.
struct Reservation {
    backing: Backing,
    keep: bool,
}

impl Reservation {
    fn new(path: String, file: Arc<dyn FileOps>) -> Result<Self, SwapOnError> {
        let backing = Backing::of(file.as_ref());
        let mut areas = AREAS.lock();
        if areas.iter().any(|area| area.backing == backing) {
            return Err(SwapOnError::Busy);
        }
        areas.try_reserve(1).map_err(|_| SwapOnError::NoMemory)?;
        areas.push(Area {
            backing,
            path,
            swap_type: None,
            _file: file,
        });
        AREA_COUNT.store(areas.len(), Ordering::Release);
        Ok(Self {
            backing,
            keep: false,
        })
    }

    fn complete(mut self, swap_type: u8) {
        self.keep = true;
        let mut areas = AREAS.lock();
        if let Some(area) = areas.iter_mut().find(|area| area.backing == self.backing) {
            area.swap_type = Some(swap_type);
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.keep {
            forget(|area| area.backing == self.backing);
        }
    }
}

/// Take the area `which` picks out of [`AREAS`]. Its file may be the last
/// reference to a filesystem, so it is dropped after the lock.
fn forget(which: impl Fn(&Area) -> bool) {
    let removed = {
        let mut areas = AREAS.lock();
        let removed = areas
            .iter()
            .position(which)
            .map(|index| areas.remove(index));
        AREA_COUNT.store(areas.len(), Ordering::Release);
        removed
    };
    drop(removed);
}

/// Consecutive pages of an area that are consecutive on its device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Extent {
    first_page: u64,
    pages: u64,
    /// First block, in the device's logical blocks.
    lba: u64,
}

/// An area as a run of 512-byte sectors on its device.
struct SwapDevice {
    dev: Arc<dyn BlockDeviceSync>,
    blocks_per_page: u64,
    /// Ascending and without gaps.
    extents: Vec<Extent>,
    pages: u64,
}

impl SwapDevice {
    fn new(dev: Arc<dyn BlockDeviceSync>) -> Result<Self, SwapOnError> {
        let block = dev.lba_size() as usize;
        if !PAGE.is_multiple_of(block) {
            return Err(SwapOnError::Invalid);
        }
        Ok(Self {
            blocks_per_page: (PAGE / block) as u64,
            dev,
            extents: Vec::new(),
            pages: 0,
        })
    }

    /// Append `pages` pages at device page `at`.
    fn push(&mut self, at: u64, pages: u64) -> Result<(), SwapOnError> {
        let lba = at * self.blocks_per_page;
        match self.extents.last_mut() {
            Some(last) if last.lba + last.pages * self.blocks_per_page == lba => {
                last.pages += pages;
            }
            _ => {
                self.extents
                    .try_reserve(1)
                    .map_err(|_| SwapOnError::NoMemory)?;
                self.extents.push(Extent {
                    first_page: self.pages,
                    pages,
                    lba,
                });
            }
        }
        self.pages += pages;
        Ok(())
    }

    /// Call `op(lba, blocks, bytes)` for each piece of the `len` bytes at
    /// `sector` that one request can cover; `bytes` is relative to the start.
    fn for_each_piece(
        &self,
        sector: u64,
        len: usize,
        mut op: impl FnMut(u64, u64, core::ops::Range<usize>) -> Result<(), ()>,
    ) -> Result<(), ()> {
        if !sector.is_multiple_of(SECTORS_PER_PAGE) || !len.is_multiple_of(PAGE) {
            return Err(());
        }
        let mut page = sector / SECTORS_PER_PAGE;
        let end = page + (len / PAGE) as u64;
        if end > self.pages {
            return Err(());
        }
        let mut index = self
            .extents
            .partition_point(|extent| extent.first_page + extent.pages <= page);
        let mut done = 0;
        while page < end {
            let extent = self.extents.get(index).ok_or(())?;
            let skip = page - extent.first_page;
            let pages = (extent.pages - skip)
                .min(end - page)
                .min(MAX_TRANSFER_PAGES);
            let bytes = pages as usize * PAGE;
            op(
                extent.lba + skip * self.blocks_per_page,
                pages * self.blocks_per_page,
                done..done + bytes,
            )?;
            done += bytes;
            page += pages;
            if page == extent.first_page + extent.pages {
                index += 1;
            }
        }
        Ok(())
    }
}

impl SwapBlockIo for SwapDevice {
    fn sector_count(&self) -> u64 {
        self.pages * SECTORS_PER_PAGE
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.for_each_piece(lba, buf.len(), |lba, blocks, bytes| {
            self.dev
                .read(lba, blocks as u16, &mut buf[bytes])
                .map_err(|_| ())
        })
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), ()> {
        self.for_each_piece(lba, buf.len(), |lba, blocks, bytes| {
            self.dev
                .write(lba, blocks as u16, &buf[bytes])
                .map_err(|_| ())
        })
    }

    fn discard_sectors(&self, lba: u64, sectors: u64) {
        if !self.dev.supports_trim() {
            return;
        }
        let bytes = sectors as usize * SWAP_SECTOR_SIZE;
        // A discard that fails costs nothing but the hint.
        let _ = self.for_each_piece(lba, bytes, |lba, blocks, _| {
            self.dev.trim(lba, blocks).map_err(|_| ())
        });
    }
}

/// `generic_swapfile_activate`: the first `pages` pages of `file` on `dev`. A
/// hole, or a page that is not contiguous and aligned on the device, makes
/// the file unusable.
async fn map_file(
    file: &dyn FileOps,
    dev: Arc<dyn BlockDeviceSync>,
    pages: u64,
) -> Result<SwapDevice, SwapOnError> {
    let mut device = SwapDevice::new(dev)?;
    let capacity = device.dev.capacity() / device.blocks_per_page;
    for page in 0..pages {
        if page % MAP_BATCH == MAP_BATCH - 1 {
            narf_scheduler::yield_now().await;
        }
        let at = match file.bmap(page, PAGE as u32).await {
            Ok(at) => at,
            Err(FsError::Unsupported) => return Err(SwapOnError::Invalid),
            Err(error) => return Err(error.into()),
        };
        if at == 0 || at >= capacity {
            return Err(SwapOnError::Invalid);
        }
        device.push(at, 1)?;
    }
    Ok(device)
}

fn header_error(error: SwapHeaderError) -> SwapOnError {
    match error {
        SwapHeaderError::Io => SwapOnError::Fs(FsError::Io(narf_block::BlockError::IOError)),
        SwapHeaderError::NoMemory => SwapOnError::NoMemory,
        _ => SwapOnError::Invalid,
    }
}

/// The device blocks of a swap file, up to the last page its header names.
async fn open_file(file: &dyn FileOps) -> Result<SwapDevice, SwapOnError> {
    if file.inode_flags() & crate::fscrypt::FS_ENCRYPT_FL != 0 {
        return Err(SwapOnError::Invalid);
    }
    let mut page = alloc::vec![0u8; PAGE];
    let mut have = 0;
    while have < PAGE {
        match file.read(have as u64, &mut page[have..]).await? {
            0 => return Err(SwapOnError::Invalid),
            n => have += n,
        }
    }
    let dev = file.swap_device().ok_or(SwapOnError::Invalid)?;
    let page: &[u8; PAGE] = page
        .as_slice()
        .try_into()
        .map_err(|_| SwapOnError::Invalid)?;
    let size = file.stat().size / PAGE as u64;
    let header = parse_swap_header(page, size).map_err(header_error)?;
    // Bad blocks are the filesystem's business (`read_swap_header`).
    if !header.badpages.is_empty() {
        return Err(SwapOnError::Invalid);
    }
    map_file(file, dev, u64::from(header.last_page) + 1).await
}

/// The whole of a block device.
fn open_device(file: &dyn FileOps) -> Result<SwapDevice, SwapOnError> {
    let mut device = SwapDevice::new(file.swap_device().ok_or(SwapOnError::Invalid)?)?;
    let pages = device.dev.capacity() / device.blocks_per_page;
    device.push(0, pages)?;
    Ok(device)
}

/// Start swapping to `file`, which the caller opened for reading and writing
/// at `path`. A regular file must hold an area `mkswap` made, without holes,
/// on a filesystem that supports it. The caller has checked that a block
/// device is not mounted. Sleeps.
pub fn activate(
    path: String,
    file: Arc<dyn FileOps>,
    options: SwapOnOptions,
) -> Result<(), SwapOnError> {
    // From here on the VFS leaves the file's blocks in place.
    let reservation = Reservation::new(path, file.clone())?;
    let device = crate::fs_registry::mount_wait(async {
        // What `mkswap` wrote, and the allocation of the blocks, may still be
        // in memory only.
        match file.fsync(false).await {
            Ok(()) | Err(FsError::Unsupported) => {}
            Err(error) => return Err(error.into()),
        }
        match file.stat().mode.file_type {
            FileType::Block => open_device(file.as_ref()),
            FileType::File => open_file(file.as_ref()).await,
            _ => Err(SwapOnError::Invalid),
        }
    })?;
    let rotational = device.dev.topology().rotational;
    let backend = BlockSwapBackend::admit(device).map_err(header_error)?;
    if options.discard_area {
        backend.discard_all();
    }
    let capacity_pages = backend.capacity_pages() as u64;
    let bad_slots = backend.bad_slots();
    let discard_clusters = options.discard_pages && backend.device().dev.supports_trim();
    let swap_type = narf_memory::activate_swap_area(narf_memory::SwapAreaSpec {
        backend: Arc::new(backend),
        priority: options.priority.map_or(-1, i32::from),
        tier: if rotational {
            SwapTier::SlowBlock
        } else {
            SwapTier::FastBlock
        },
        capacity_pages,
        bad_slots: &bad_slots,
        discard_clusters,
    })
    .map_err(|error| match error {
        ActivateSwapError::TableFull => SwapOnError::TableFull,
        ActivateSwapError::NoMemory => SwapOnError::NoMemory,
        ActivateSwapError::Empty => SwapOnError::Invalid,
    })?;
    reservation.complete(swap_type);
    note_change();
    Ok(())
}

/// The end of a swapoff: `narf_memory` no longer has the area `swap_type`.
pub fn deactivated(swap_type: u8) {
    forget(|area| area.swap_type == Some(swap_type));
    note_change();
}

/// One line of `/proc/swaps`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SwapRow {
    pub(crate) path: String,
    pub(crate) is_device: bool,
    pub(crate) pages: u64,
    pub(crate) used: u64,
    pub(crate) priority: i32,
}

pub(crate) fn rows() -> Vec<SwapRow> {
    let descs = narf_memory::swap_area_descs();
    let areas = AREAS.lock();
    descs
        .iter()
        .filter_map(|desc| {
            let area = areas
                .iter()
                .find(|area| area.swap_type == Some(desc.swap_type))?;
            Some(SwapRow {
                path: area.path.clone(),
                is_device: matches!(area.backing, Backing::Device(_)),
                pages: desc.capacity_pages?,
                used: desc.resident,
                priority: desc.priority,
            })
        })
        .collect()
}

/// `si_swapinfo`: total and free swap, in pages. An area without a size does
/// not count.
pub fn totals() -> (u64, u64) {
    let (mut total, mut used) = (0, 0);
    for area in narf_memory::swap_area_descs() {
        if let Some(pages) = area.capacity_pages {
            total += pages;
            used += area.resident;
        }
    }
    (total, total - used.min(total))
}

mod tests {
    use super::*;
    use crate::{FsFuture, Mode, Stat};
    use alloc::boxed::Box;
    use narf_block::BlockIoError;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A device that only records what it is asked, as (first block, blocks).
    struct Recorder {
        block: u32,
        capacity: u64,
        reads: IrqSafeSpinLock<Vec<(u64, u64)>>,
    }

    impl Recorder {
        fn new(block: u32, capacity: u64) -> Arc<Self> {
            Arc::new(Self {
                block,
                capacity,
                reads: IrqSafeSpinLock::new(Vec::new()),
            })
        }
    }

    impl BlockDeviceSync for Recorder {
        fn lba_size(&self) -> u32 {
            self.block
        }
        fn capacity(&self) -> u64 {
            self.capacity
        }
        fn read(&self, lba: u64, blocks: u16, _out: &mut [u8]) -> Result<(), BlockIoError> {
            self.reads.lock().push((lba, u64::from(blocks)));
            Ok(())
        }
        fn write(&self, _lba: u64, _blocks: u16, _data: &[u8]) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    /// A file whose page `i` is at device page `map[i]`.
    struct Mapped(Vec<u64>);

    impl FileOps for Mapped {
        fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }
        fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Err(FsError::ReadOnly) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: (self.0.len() * PAGE) as u64,
                blocks: 0,
                mode: Mode {
                    file_type: FileType::File,
                    perms: 0o600,
                },
                mtime_cycles: 0,
            }
        }
        fn bmap<'a>(&'a self, block: u64, _block_size: u32) -> FsFuture<'a, u64> {
            let at = self.0.get(block as usize).copied();
            Box::pin(async move { at.ok_or(FsError::InvalidData) })
        }
    }

    fn map(pages: &[u64], dev: Arc<Recorder>) -> Result<SwapDevice, SwapOnError> {
        let file = Mapped(pages.to_vec());
        crate::fs_registry::mount_wait(map_file(&file, dev, pages.len() as u64))
    }

    /// A fragmented file: contiguous pieces are merged, and a transfer that
    /// crosses pieces is split where the device's blocks jump.
    fn smoke_swapfile_extents() -> TestResult {
        for (block, per_page) in [(512, 8), (4096, 1)] {
            let dev = Recorder::new(block, 100 * per_page);
            let Ok(device) = map(&[10, 11, 12, 40, 41, 9], dev.clone()) else {
                return TestResult::Fail("a file without holes was refused");
            };
            if device.extents.len() != 3 || device.sector_count() != 48 {
                return TestResult::Fail("the extents were not merged");
            }
            let mut buf = alloc::vec![0u8; 5 * PAGE];
            if device.read_sectors(8, &mut buf).is_err() {
                return TestResult::Fail("a read inside the file failed");
            }
            let expected = [
                (11 * per_page, 2 * per_page),
                (40 * per_page, 2 * per_page),
                (9 * per_page, per_page),
            ];
            if *dev.reads.lock() != expected {
                return TestResult::Fail("the read went to the wrong blocks");
            }
            if device.read_sectors(16, &mut buf).is_ok() {
                return TestResult::Fail("a read past the end was accepted");
            }
            if device.read_sectors(1, &mut buf[..PAGE]).is_ok() {
                return TestResult::Fail("a read of half pages was accepted");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/swapfile", smoke_swapfile_extents);

    /// Holes, blocks past the device, and odd block sizes are refused.
    fn smoke_swapfile_refuses_unmappable() -> TestResult {
        let refused = |pages: &[u64], block: u32| {
            matches!(
                map(pages, Recorder::new(block, 800)),
                Err(SwapOnError::Invalid)
            )
        };
        if !refused(&[10, 0, 12], 512) {
            return TestResult::Fail("a file with a hole was accepted");
        }
        if !refused(&[99, 100], 512) {
            return TestResult::Fail("a block past the device was accepted");
        }
        if !refused(&[10], 520) {
            return TestResult::Fail("a block size that does not divide a page was accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/swapfile", smoke_swapfile_refuses_unmappable);

    /// A large run is cut into transfers a device takes in one request.
    fn smoke_swapfile_splits_large_transfers() -> TestResult {
        let dev = Recorder::new(512, 8 * 1000);
        let Ok(mut device) = SwapDevice::new(dev) else {
            return TestResult::Fail("a 512-byte device was refused");
        };
        if device.push(0, 1000).is_err() {
            return TestResult::Fail("one extent does not fit");
        }
        let mut pieces = Vec::new();
        let done = device.for_each_piece(8, 600 * PAGE, |lba, blocks, bytes| {
            pieces.push((lba, blocks, bytes.len()));
            Ok(())
        });
        let full = MAX_TRANSFER_PAGES;
        let expected = [
            (8, 8 * full, full as usize * PAGE),
            (8 + 8 * full, 8 * full, full as usize * PAGE),
            (
                8 + 16 * full,
                8 * (600 - 2 * full),
                (600 - 2 * full as usize) * PAGE,
            ),
        ];
        if done.is_ok() && pieces == expected {
            TestResult::Pass
        } else {
            TestResult::Fail("the transfer was not split at the limit")
        }
    }
    kernel_test_in!("filesystem/swapfile", smoke_swapfile_splits_large_transfers);
}
