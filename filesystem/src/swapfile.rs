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
//! refuses to write, shrink, unlink, rename or map it shared-writable
//! (`IS_SWAPFILE`). A caller that does not go through the VFS checks, or that
//! passed them just before the area was activated, is refused by the
//! filesystem itself, which [`FileOps::pin_blocks`] told.
//!
//! A filesystem takes part by implementing [`FileOps::bmap`],
//! [`FileOps::swap_device`] and [`FileOps::pin_blocks`]; on any other,
//! `swapon` is `EINVAL`.
//!
//! LINUX-GAP: so is one on a loop device or anything on it. Its I/O goes
//! through the filesystem of its backing file, which may be what is waiting
//! for the memory that a page-out is to free.

use crate::tcb_map::ArenaString;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;

use narf_block::BlockDeviceSync;
use narf_lib::readiness::WaitQueue;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::swap::{RemoveSwapError, SwapTier};
use narf_memory::swap_block::{
    parse_swap_header, BlockSwapBackend, SwapBlockIo, SwapHeaderError, SWAP_SECTOR_SIZE,
};
use narf_memory::ActivateSwapError;

use crate::{FileOps, FileType, FsError, FsInstance, SuperActive};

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
    /// The address of the registered device. A device number would not do: a
    /// node's follows the device's place in the registry, which changes when
    /// another one is unplugged. The area holds the device, so no other can
    /// have its address meanwhile.
    Device(usize),
    File {
        dev: u64,
        ino: u64,
    },
}

/// What tells two devices apart, whatever they were looked up by.
fn device_key(device: &TcbArc<dyn BlockDeviceSync>) -> usize {
    TcbArc::as_ptr(device).cast::<()>() as usize
}

impl Backing {
    /// `None` for a node whose device cannot hold an area.
    fn of(file: &dyn FileOps) -> Option<Self> {
        if file.stat().mode.file_type == FileType::Block {
            Some(Backing::Device(device_key(&file.swap_device()?)))
        } else {
            Some(Backing::File {
                dev: file.inode_attrs().dev,
                ino: file.ino(),
            })
        }
    }
}

/// An active swap area, or one that is being activated.
struct Area {
    backing: Backing,
    path: ArenaString,
    /// `None` until `narf_memory` has the area.
    swap_type: Option<u8>,
    /// Keeps the inode in memory, and with it what `pin_blocks` left there.
    file: TcbArc<dyn FileOps>,
    /// The device the I/O goes to.
    device: TcbArc<dyn BlockDeviceSync>,
    /// Keeps the superblock of a swap file alive on a mount that is detached
    /// lazily (`si->swap_file->f_path.mnt`).
    mount: Option<TcbArc<SuperActive>>,
}

static AREAS: IrqSafeSpinLock<TcbVec<Area>> = IrqSafeSpinLock::new(TcbVec::new());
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

/// Whether any area is active, or about to be.
pub fn any_active() -> bool {
    AREA_COUNT.load(Ordering::Acquire) != 0
}

/// `IS_SWAPFILE`: whether `file` is an active swap area, or its device is.
pub fn is_active(file: &dyn FileOps) -> bool {
    if !any_active() {
        return false;
    }
    let Some(backing) = Backing::of(file) else {
        return false;
    };
    AREAS.lock().iter().any(|area| area.backing == backing)
}

/// The registered block devices that a claim on the device `name` covers: its
/// own, the disk it is a partition of and the partitions of it
/// (`bd_may_claim`).
pub fn claimed_with(name: &str) -> Vec<&'static str> {
    let registered = narf_block::block_devices();
    let parent = (registered.iter())
        .find(|entry| entry.name == name)
        .and_then(|entry| entry.parent);
    registered
        .iter()
        .filter(|entry| {
            entry.name == name || entry.parent == Some(name) || parent == Some(entry.name)
        })
        .map(|entry| entry.name)
        .collect()
}

/// Whether the registered block device `name`, its disk or a partition of it
/// is an active swap area: a filesystem on it must not be mounted.
pub fn device_is_active(name: &str) -> bool {
    any_active()
        && claimed_with(name).into_iter().any(|name| {
            crate::devfs_block::lookup_block_file(name).is_some_and(|file| is_active(file.as_ref()))
        })
}

/// Whether an area does its I/O on the registered block device `name`: the
/// device is one, or holds the filesystem of a swap file.
pub fn device_holds_area(name: &str) -> bool {
    if !any_active() {
        return false;
    }
    let Some(device) = crate::devfs_block::lookup_block_file(name)
        .and_then(|file| file.swap_device())
        .map(|device| device_key(&device))
    else {
        return false;
    };
    AREAS
        .lock()
        .iter()
        .any(|area| device_key(&area.device) == device)
}

/// Whether `which` holds for the path of an active swap file on the
/// filesystem with device number `dev`. An open file holds its mount, so such
/// a mount is busy.
pub fn any_file_on(dev: u64, which: impl Fn(&str) -> bool) -> bool {
    any_active()
        && AREAS.lock().iter().any(|area| {
            matches!(area.backing, Backing::File { dev: on, .. } if on == dev)
                && which(area.path.as_str())
        })
}

/// Whether an active swap file is on `fs`: it must stay writable.
pub fn any_in(fs: &TcbArc<dyn FsInstance>) -> bool {
    any_active()
        && (AREAS.lock().iter())
            .any(|area| (area.mount.as_ref()).is_some_and(|mount| mount.is_of(fs)))
}

/// Whether swap I/O may go to `device`: not on a loop device, on a partition
/// of one or on a mapping that uses either, nor on a device that is gone from
/// the registry, about which nothing is known.
fn may_hold_area(device: &TcbArc<dyn BlockDeviceSync>) -> bool {
    let registered = narf_block::block_devices();
    let key = device_key(device);
    let Some(entry) = (registered.iter()).find(|entry| device_key(&entry.dev) == key) else {
        return false;
    };
    // The device, and those below it.
    let mut names = alloc::vec![entry.name];
    let mut next = 0;
    while let Some(&name) = names.get(next) {
        next += 1;
        let Some(this) = registered.iter().find(|entry| entry.name == name) else {
            return false;
        };
        if crate::devfs_loop::is_loop_name(this.parent.unwrap_or(this.name)) {
            return false;
        }
        let Some(mapping) = crate::device_mapper::mapping_info(name) else {
            continue;
        };
        for (backing, _) in mapping.backings {
            if !names.contains(&backing) {
                names.push(backing);
            }
        }
    }
    true
}

/// An entry of [`AREAS`] that goes away again unless it is completed.
struct Reservation {
    backing: Backing,
    keep: bool,
}

impl Reservation {
    fn new(
        path: String,
        file: TcbArc<dyn FileOps>,
        mount: Option<TcbArc<SuperActive>>,
    ) -> Result<Self, SwapOnError> {
        let device = file.swap_device().ok_or(SwapOnError::Invalid)?;
        let backing = Backing::of(file.as_ref()).ok_or(SwapOnError::Invalid)?;
        if !may_hold_area(&device) {
            return Err(SwapOnError::Invalid);
        }
        let mut areas = AREAS.lock();
        if areas.iter().any(|area| area.backing == backing) {
            return Err(SwapOnError::Busy);
        }
        areas.reserve(1);
        areas.push(Area {
            backing,
            path: ArenaString::copy_from_str(&path),
            swap_type: None,
            file,
            device,
            mount,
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
            let area = take_area(&mut AREAS.lock(), |area| area.backing == self.backing);
            drop(area);
        }
    }
}

/// Take the area `which` picks out of `areas` and let its file change again.
/// The area may be the last reference to a filesystem, so the caller drops it
/// after the lock.
#[must_use]
fn take_area(areas: &mut TcbVec<Area>, which: impl Fn(&Area) -> bool) -> Option<Area> {
    let index = areas.iter().position(which)?;
    // Before the entry goes: after that, the next swapon may pin the file.
    areas[index].file.unpin_blocks();
    let area = areas.remove(index);
    AREA_COUNT.store(areas.len(), Ordering::Release);
    Some(area)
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
    dev: TcbArc<dyn BlockDeviceSync>,
    blocks_per_page: u64,
    /// Ascending and without gaps.
    extents: Vec<Extent>,
    pages: u64,
    /// The area has its device open (`claim_swapfile`).
    _opener: Option<narf_block::Opener>,
}

impl SwapDevice {
    fn new(dev: TcbArc<dyn BlockDeviceSync>) -> Result<Self, SwapOnError> {
        let block = dev.lba_size() as usize;
        if PAGE % block != 0 {
            return Err(SwapOnError::Invalid);
        }
        Ok(Self {
            blocks_per_page: (PAGE / block) as u64,
            _opener: dev.open(),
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
    /// `sector` that is contiguous on the device and at most `limit` pages
    /// long; `bytes` is relative to the start.
    fn for_each_piece(
        &self,
        sector: u64,
        len: usize,
        limit: u64,
        mut op: impl FnMut(u64, u64, core::ops::Range<usize>) -> Result<(), ()>,
    ) -> Result<(), ()> {
        if sector % SECTORS_PER_PAGE != 0 || len % PAGE != 0 {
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
            let pages = (extent.pages - skip).min(end - page).min(limit);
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

    fn synchronous(&self) -> bool {
        self.dev.is_ram_backed()
    }

    fn rotational(&self) -> bool {
        self.dev.topology().rotational
    }

    fn page_freed(&self, lba: u64) {
        let _ = self.for_each_piece(lba, PAGE, 1, |lba, blocks, _| {
            self.dev.swap_blocks_freed(lba, blocks);
            Ok(())
        });
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.for_each_piece(lba, buf.len(), MAX_TRANSFER_PAGES, |lba, blocks, bytes| {
            self.dev
                .read(lba, blocks as u16, &mut buf[bytes])
                .map_err(|_| ())
        })
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), ()> {
        self.for_each_piece(lba, buf.len(), MAX_TRANSFER_PAGES, |lba, blocks, bytes| {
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
        // It moves no data, so one covers a whole extent. A discard that fails
        // costs nothing but the hint.
        let _ = self.for_each_piece(lba, bytes, u64::MAX, |lba, blocks, _| {
            self.dev.trim(lba, blocks).map_err(|_| ())
        });
    }
}

/// `generic_swapfile_activate`: the first `pages` pages of `file` on `dev`. A
/// hole, or a page that is not contiguous and aligned on the device, makes
/// the file unusable.
async fn map_file(
    file: &dyn FileOps,
    dev: TcbArc<dyn BlockDeviceSync>,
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
async fn open_file(
    file: &dyn FileOps,
    dev: TcbArc<dyn BlockDeviceSync>,
) -> Result<SwapDevice, SwapOnError> {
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
fn open_device(dev: TcbArc<dyn BlockDeviceSync>) -> Result<SwapDevice, SwapOnError> {
    let mut device = SwapDevice::new(dev)?;
    let pages = device.dev.capacity() / device.blocks_per_page;
    device.push(0, pages)?;
    Ok(device)
}

/// The blocks of the area on `file`. What `mkswap` wrote, and the allocation
/// of the blocks, may still be in memory only, so they are written first.
async fn sync_and_map(
    file: &dyn FileOps,
    dev: TcbArc<dyn BlockDeviceSync>,
) -> Result<SwapDevice, SwapOnError> {
    match file.fsync(false).await {
        Ok(()) | Err(FsError::Unsupported) => {}
        Err(error) => return Err(error.into()),
    }
    match file.stat().mode.file_type {
        FileType::Block => open_device(dev),
        FileType::File => open_file(file, dev).await,
        _ => Err(SwapOnError::Invalid),
    }
}

/// Start swapping to `file`, which the caller opened for reading and writing
/// at `path`. A regular file must hold an area `mkswap` made, without holes,
/// on a filesystem that supports it; `mount` is the reference its mount holds.
/// `in_use` answers whether something else, like a mounted filesystem, uses a
/// block device; it is asked once a new mount of the device is refused, though
/// one that is under way then still goes through. Sleeps.
pub fn activate(
    path: String,
    file: TcbArc<dyn FileOps>,
    mount: Option<TcbArc<SuperActive>>,
    options: SwapOnOptions,
    in_use: impl FnOnce() -> bool,
) -> Result<(), SwapOnError> {
    // From here on the VFS leaves the file's blocks in place.
    let reservation = Reservation::new(path, file.clone(), mount)?;
    let dev = file.swap_device().ok_or(SwapOnError::Invalid)?;
    if in_use() {
        return Err(SwapOnError::Busy);
    }
    let device = crate::fs_registry::mount_wait(async {
        // A file that is no swap area must be found out before it is pinned: a
        // program that has it mapped would get a SIGBUS.
        sync_and_map(file.as_ref(), dev.clone()).await?;
        // From here on the filesystem protects the blocks, too, and a write to
        // a file that passed the check before that is over. It, or a store
        // through a mapping, may have changed what was found.
        file.pin_blocks().await?;
        sync_and_map(file.as_ref(), dev).await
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

/// The start of a swapoff: no new pages go to the area on `file`, whose swap
/// type is returned. `None` when it is not an active area, or another swapoff
/// has it already.
pub fn start_deactivation(file: &dyn FileOps) -> Option<u8> {
    let backing = Backing::of(file)?;
    // Under the lock, or the type could be another area's by now.
    let areas = AREAS.lock();
    let swap_type = areas
        .iter()
        .find(|area| area.backing == backing)?
        .swap_type?;
    narf_memory::set_swap_area_writable(swap_type, false).then_some(swap_type)
}

/// The end of a swapoff that emptied the area `swap_type`.
pub fn finish_deactivation(swap_type: u8) -> Result<(), RemoveSwapError> {
    // The type first: once `narf_memory` lets go of it, the next swapon may
    // get it.
    let backing = {
        let mut areas = AREAS.lock();
        let Some(area) = (areas.iter_mut()).find(|area| area.swap_type == Some(swap_type)) else {
            return Ok(());
        };
        area.swap_type = None;
        area.backing
    };
    if let Err(error @ RemoveSwapError::Resident(_)) = narf_memory::remove_swap_area(swap_type) {
        if let Some(area) = (AREAS.lock().iter_mut()).find(|area| area.backing == backing) {
            area.swap_type = Some(swap_type);
        }
        return Err(error);
    }
    let area = take_area(&mut AREAS.lock(), |area| area.backing == backing);
    drop(area);
    note_change();
    Ok(())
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
                path: String::from(area.path.as_str()),
                is_device: matches!(area.backing, Backing::Device(_)),
                pages: desc.capacity_pages?,
                used: desc.resident,
                priority: desc.priority,
            })
        })
        .collect()
}

/// `si_swapinfo`: total and free swap, in pages. An area without a size does
/// not count, and of one that a swapoff is emptying only what it still holds,
/// as free: each such page is about to need memory instead.
pub fn totals() -> (u64, u64) {
    let (mut total, mut used) = (0, 0);
    for area in narf_memory::swap_area_descs() {
        match area.capacity_pages {
            Some(pages) if area.writable => {
                total += pages;
                used += area.resident;
            }
            Some(_) => total += area.resident,
            None => {}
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
        fn new(block: u32, capacity: u64) -> TcbArc<Self> {
            TcbArc::new(Self {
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

    fn map(pages: &[u64], dev: TcbArc<Recorder>) -> Result<SwapDevice, SwapOnError> {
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
        if !refused(&[10], 8192) {
            return TestResult::Fail("blocks larger than a page were accepted");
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
        let done =
            device.for_each_piece(8, 600 * PAGE, MAX_TRANSFER_PAGES, |lba, blocks, bytes| {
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
