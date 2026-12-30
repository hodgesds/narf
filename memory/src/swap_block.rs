// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Block swap backend: a Linux-format swap area (`mkswap` /
//! `SWAPSPACE2`) as a [`SwapBackend`] (#3697).
//!
//! The tiered swap design names block tiers (fast block, block,
//! slow block) but shipped only the compressed-RAM backend; zswap
//! writeback and tier demotion had no real block tier to land on.
//! This is that tier. `narf-memory` cannot depend on the block
//! crate (the block layer sits above memory), so the device is a
//! narrow synchronous sector seam ([`SwapBlockIo`]) the frame /
//! block layer adapts its device to — the same shape as the
//! `Pager` seam, one level down.
//!
//! On-disk format is Linux's (`include/linux/swap.h`
//! `union swap_header`, `mm/swapfile.c` `read_swap_header`):
//! page 0 is the header (`bootbits`, version, `last_page`,
//! `nr_badpages`, UUID, volume label, bad-page list) with the
//! `SWAPSPACE2` signature in the last 10 bytes of the page.
//! Slot `i` lives at page `i + 1`; usable slots are
//! `0..last_page`, so the capacity handed to
//! `activate_swap_area` is `last_page` pages. Bad pages named
//! in the header are never written: `swapon` keeps their slots
//! out of the slot allocator, and a batch naming one anyway
//! fails whole, before any I/O.
//!
//! Bulk is the default, as everywhere in this subsystem: a
//! contiguous slot run is one coalesced sector write / read
//! (`write_batch` / `read_batch_into`), never per-page I/O.
//! Single-page fault-in still reads exactly one page. Batch
//! failure is all-or-nothing in the populated map: bytes may
//! have reached the platter, but no slot is marked populated,
//! so the caller rolls the run back exactly as with the
//! in-RAM backend, and the device is told that the run's
//! pages are unused.
//!
//! Swap-out runs when memory is short, so staging a run in one
//! buffer is an optimisation: when the buffer cannot be had,
//! the pages are transferred one by one from their frames.
//! Freeing slots starts no I/O. The device hears of unused
//! space in whole clusters ([`SwapBackend::discard_range`]),
//! and only for areas that asked for it. A device that keeps
//! its pages in RAM also hears of every freed slot at once
//! ([`SwapBlockIo::page_freed`]).

extern crate alloc as alloc_crate;

use alloc_crate::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::swap::{SwapBackend, SwapError, SwapSlot};
use crate::zpool::ZPAGE_SIZE;
use crate::PhysAddr;

/// Sector size of the [`SwapBlockIo`] seam (Linux swap areas are
/// page-addressed; the device below speaks 512-byte sectors).
pub const SWAP_SECTOR_SIZE: usize = 512;
const SECTORS_PER_PAGE: u64 = (ZPAGE_SIZE / SWAP_SECTOR_SIZE) as u64;
/// `SWAPSPACE2` signature, last 10 bytes of header page 0.
pub const SWAP_SIGNATURE: &[u8; 10] = b"SWAPSPACE2";
/// The only header version Linux writes (`SWAP_VERSION` in
/// `mm/swapfile.c` is checked as `version != 1` → refuse).
pub const SWAP_HEADER_VERSION: u32 = 1;
const OFF_VERSION: usize = 1024;
const OFF_LAST_PAGE: usize = 1028;
const OFF_NR_BADPAGES: usize = 1032;
const OFF_UUID: usize = 1036;
const OFF_VOLUME: usize = 1052;
const OFF_BADPAGES: usize = 1536;
/// Bad-page entries that fit in the header page, up to the signature
/// (`MAX_SWAP_BADPAGES`).
pub const MAX_BADPAGES: usize = (ZPAGE_SIZE - SWAP_SIGNATURE.len() - OFF_BADPAGES) / 4;

/// Synchronous sector I/O for a swap device. Implementations are
/// the block layer's adapter over a real device; reads/writes
/// are whole-sector, `buf.len()` a multiple of
/// [`SWAP_SECTOR_SIZE`]. `Err(())` is any device error — swap
/// does not distinguish them.
pub trait SwapBlockIo: Send + Sync + 'static {
    /// Device size in 512-byte sectors.
    fn sector_count(&self) -> u64;
    /// Read `buf.len()` bytes starting at sector `lba`.
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), ()>;
    /// Write `buf` starting at sector `lba`.
    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), ()>;
    /// Best-effort discard (TRIM) of `sectors` from `lba`.
    /// Default: unsupported, silently kept — Linux treats swap
    /// discard the same way when the device refuses it.
    fn discard_sectors(&self, _lba: u64, _sectors: u64) {}
    /// [`SwapBackend::synchronous`] (`BLK_FEAT_SYNCHRONOUS`).
    fn synchronous(&self) -> bool {
        false
    }
    /// [`SwapBackend::rotational`] (`bdev_rot`).
    fn rotational(&self) -> bool {
        false
    }
    /// Swap no longer needs the page at sector `lba`. Must not sleep,
    /// allocate or start I/O; for a device that keeps the page in RAM.
    fn page_freed(&self, _lba: u64) {}
}

/// Why a device was refused as a swap area (Linux
/// `read_swap_header`'s `-EINVAL` cases, named).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SwapHeaderError {
    /// Header page could not be read.
    Io,
    /// No `SWAPSPACE2` signature: not a swap area (or v0).
    BadSignature,
    /// Header version other than 1.
    BadVersion(u32),
    /// `last_page` is zero or past the device end.
    BadLastPage(u32),
    /// Not enough memory for the area's tables.
    NoMemory,
    /// `nr_badpages` past the header page's capacity, or a
    /// bad-page entry outside `1..=last_page`.
    BadBadPages,
}

/// Parsed Linux swap header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapHeader {
    pub version: u32,
    /// Highest usable page index; capacity in slots.
    pub last_page: u32,
    pub uuid: [u8; 16],
    pub volume: [u8; 16],
    /// Bad page numbers (page indices, header page excluded), ascending.
    pub badpages: Vec<u32>,
}

fn u32_at(page: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([page[off], page[off + 1], page[off + 2], page[off + 3]])
}

/// Parse and validate a swap header page against a device of
/// `device_pages` pages. A header written by a machine of the
/// other byte order is accepted, as in Linux. Pure: admission I/O lives in
/// [`BlockSwapBackend::admit`].
pub fn parse_swap_header(
    page: &[u8; ZPAGE_SIZE],
    device_pages: u64,
) -> Result<SwapHeader, SwapHeaderError> {
    if &page[ZPAGE_SIZE - 10..] != SWAP_SIGNATURE {
        return Err(SwapHeaderError::BadSignature);
    }
    let foreign = u32_at(page, OFF_VERSION).swap_bytes() == SWAP_HEADER_VERSION;
    let field = |off| {
        let value = u32_at(page, off);
        if foreign {
            value.swap_bytes()
        } else {
            value
        }
    };
    let version = field(OFF_VERSION);
    if version != SWAP_HEADER_VERSION {
        return Err(SwapHeaderError::BadVersion(version));
    }
    let last_page = field(OFF_LAST_PAGE);
    if last_page == 0 || u64::from(last_page) >= device_pages {
        return Err(SwapHeaderError::BadLastPage(last_page));
    }
    let nr_badpages = field(OFF_NR_BADPAGES) as usize;
    if nr_badpages > MAX_BADPAGES {
        return Err(SwapHeaderError::BadBadPages);
    }
    let mut badpages = Vec::with_capacity(nr_badpages);
    for i in 0..nr_badpages {
        let bad = field(OFF_BADPAGES + i * 4);
        if bad == 0 || bad > last_page {
            return Err(SwapHeaderError::BadBadPages);
        }
        badpages.push(bad);
    }
    badpages.sort_unstable();
    badpages.dedup();
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&page[OFF_UUID..OFF_UUID + 16]);
    let mut volume = [0u8; 16];
    volume.copy_from_slice(&page[OFF_VOLUME..OFF_VOLUME + 16]);
    Ok(SwapHeader {
        version,
        last_page,
        uuid,
        volume,
        badpages,
    })
}

struct BlockInner {
    /// Populated-slot bitmap, bit `i` = slot `i` holds a page.
    populated: TcbVec<u64>,
    populated_count: usize,
}

/// A Linux-format block swap area as a [`SwapBackend`].
pub struct BlockSwapBackend<D: SwapBlockIo> {
    dev: D,
    header: SwapHeader,
    inner: IrqSafeSpinLock<BlockInner>,
}

impl<D: SwapBlockIo> core::fmt::Debug for BlockSwapBackend<D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlockSwapBackend")
            .field("capacity_pages", &self.capacity_pages())
            .field("badpages", &self.header.badpages.len())
            .finish_non_exhaustive()
    }
}

impl<D: SwapBlockIo> BlockSwapBackend<D> {
    /// Admit a device as a swap area: read header page 0,
    /// validate it against the device size, and refuse anything
    /// Linux `swapon` would refuse. The caller registers the
    /// result with `activate_swap_area`, passing
    /// `capacity_pages()` and `bad_slots()`.
    pub fn admit(dev: D) -> Result<Self, SwapHeaderError> {
        let device_pages = dev.sector_count() / SECTORS_PER_PAGE;
        if device_pages < 2 {
            return Err(SwapHeaderError::BadLastPage(0));
        }
        let mut page = alloc_crate::vec![0u8; ZPAGE_SIZE];
        dev.read_sectors(0, &mut page)
            .map_err(|_| SwapHeaderError::Io)?;
        let page: &[u8; ZPAGE_SIZE] = page.as_slice().try_into().unwrap();
        let header = parse_swap_header(page, device_pages)?;
        let words = (header.last_page as usize).div_ceil(64);
        let mut populated = TcbVec::new();
        populated.resize(words, 0u64);
        Ok(Self {
            dev,
            header,
            inner: IrqSafeSpinLock::new(BlockInner {
                populated,
                populated_count: 0,
            }),
        })
    }

    /// Usable slots (`last_page`): slot `i` is page `i + 1`.
    pub fn capacity_pages(&self) -> usize {
        self.header.last_page as usize
    }

    pub fn header(&self) -> &SwapHeader {
        &self.header
    }

    /// The device the area lives on.
    pub fn device(&self) -> &D {
        &self.dev
    }

    /// Slots of the bad pages.
    pub fn bad_slots(&self) -> Vec<u64> {
        self.header
            .badpages
            .iter()
            .map(|page| u64::from(*page) - 1)
            .collect()
    }

    /// Discard the whole area, which holds no page yet (Linux
    /// `discard_swap`, at swapon). The header page is kept.
    pub fn discard_all(&self) {
        self.dev.discard_sectors(
            SECTORS_PER_PAGE,
            u64::from(self.header.last_page) * SECTORS_PER_PAGE,
        );
    }

    /// A buffer for a run of `pages` pages, or `None` when one page needs
    /// none or memory is too short for it.
    fn staging(pages: usize) -> Option<Vec<u8>> {
        if pages < 2 {
            return None;
        }
        let len = pages * ZPAGE_SIZE;
        let mut buf = Vec::new();
        buf.try_reserve_exact(len).ok()?;
        buf.resize(len, 0);
        Some(buf)
    }

    /// Slots currently holding a page.
    pub fn populated_pages(&self) -> usize {
        self.inner.lock().populated_count
    }

    fn slot_page(slot: SwapSlot) -> Option<u64> {
        slot.raw().checked_add(1)
    }

    fn validate_run(&self, slots: &[SwapSlot]) -> Result<u64, SwapError> {
        let first = slots.first().ok_or(SwapError::InvalidBatch)?;
        let first_page = Self::slot_page(*first).ok_or(SwapError::InvalidBatch)?;
        for (i, slot) in slots.iter().enumerate() {
            if slot.raw() != first.raw() + i as u64 {
                return Err(SwapError::InvalidBatch);
            }
            let page = first_page + i as u64;
            if page > u64::from(self.header.last_page) {
                return Err(SwapError::NoSlots);
            }
            if self.header.badpages.binary_search(&(page as u32)).is_ok() {
                return Err(SwapError::BackendFull);
            }
        }
        Ok(first_page)
    }

    fn set_populated(inner: &mut BlockInner, slot: u64, on: bool) {
        let word = &mut inner.populated[(slot / 64) as usize];
        let bit = 1u64 << (slot % 64);
        if on && *word & bit == 0 {
            *word |= bit;
            inner.populated_count += 1;
        } else if !on && *word & bit != 0 {
            *word &= !bit;
            inner.populated_count -= 1;
        }
    }

    fn is_populated(inner: &BlockInner, slot: u64) -> bool {
        inner
            .populated
            .get((slot / 64) as usize)
            .is_some_and(|w| w & (1u64 << (slot % 64)) != 0)
    }
}

impl<D: SwapBlockIo> SwapBackend for BlockSwapBackend<D> {
    fn name(&self) -> &'static str {
        "block"
    }

    fn synchronous(&self) -> bool {
        self.dev.synchronous()
    }

    fn rotational(&self) -> bool {
        self.dev.rotational()
    }

    fn write_batch(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
        if slots.len() != pages.len() || slots.is_empty() {
            return Err(SwapError::InvalidBatch);
        }
        let first_page = self.validate_run(slots)?;
        let first = first_page * SECTORS_PER_PAGE;
        let frame = |phys: &PhysAddr| {
            // SAFETY: caller contract — frames unmapped, shootdown
            // done, exclusively owned until this returns.
            unsafe { core::slice::from_raw_parts(phys.kernel_ptr::<u8>(), ZPAGE_SIZE) }
        };
        // One coalesced write for the whole run: stage the frames
        // into a single buffer so the device sees one submission.
        let written = if let Some(mut buf) = Self::staging(pages.len()) {
            for (phys, out) in pages.iter().zip(buf.chunks_exact_mut(ZPAGE_SIZE)) {
                out.copy_from_slice(frame(phys));
            }
            self.dev.write_sectors(first, &buf)
        } else {
            pages.iter().enumerate().try_for_each(|(i, phys)| {
                self.dev
                    .write_sectors(first + i as u64 * SECTORS_PER_PAGE, frame(phys))
            })
        };
        if written.is_err() {
            // Some of the pages may have been stored. Nobody will free these
            // slots, so a device that keeps pages in RAM hears of it here.
            {
                let mut inner = self.inner.lock();
                for slot in slots {
                    Self::set_populated(&mut inner, slot.raw(), false);
                }
            }
            for page in slots.iter().filter_map(|slot| Self::slot_page(*slot)) {
                self.dev.page_freed(page * SECTORS_PER_PAGE);
            }
            return Err(SwapError::BackendFull);
        }
        let mut inner = self.inner.lock();
        for slot in slots {
            Self::set_populated(&mut inner, slot.raw(), true);
        }
        Ok(())
    }

    fn read(&self, slot: SwapSlot, out: &mut [u8; ZPAGE_SIZE]) -> Result<(), SwapError> {
        let page = Self::slot_page(slot).ok_or(SwapError::SlotNotFound)?;
        if page > u64::from(self.header.last_page)
            || !Self::is_populated(&self.inner.lock(), slot.raw())
        {
            return Err(SwapError::SlotNotFound);
        }
        self.dev
            .read_sectors(page * SECTORS_PER_PAGE, out)
            .map_err(|_| SwapError::BackendFull)
    }

    fn read_batch_into(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
        if slots.len() != pages.len() || slots.is_empty() {
            return Err(SwapError::InvalidBatch);
        }
        let first_page = self.validate_run(slots)?;
        {
            let inner = self.inner.lock();
            if slots.iter().any(|s| !Self::is_populated(&inner, s.raw())) {
                return Err(SwapError::SlotNotFound);
            }
        }
        let first = first_page * SECTORS_PER_PAGE;
        let frame = |phys: &PhysAddr| {
            // SAFETY: caller contract — fresh exclusive frames,
            // unpublished until the whole batch returns Ok.
            unsafe { core::slice::from_raw_parts_mut(phys.kernel_mut_ptr::<u8>(), ZPAGE_SIZE) }
        };
        if let Some(mut buf) = Self::staging(pages.len()) {
            self.dev
                .read_sectors(first, &mut buf)
                .map_err(|()| SwapError::BackendFull)?;
            for (phys, page) in pages.iter().zip(buf.chunks_exact(ZPAGE_SIZE)) {
                frame(phys).copy_from_slice(page);
            }
        } else {
            for (i, phys) in pages.iter().enumerate() {
                self.dev
                    .read_sectors(first + i as u64 * SECTORS_PER_PAGE, frame(phys))
                    .map_err(|()| SwapError::BackendFull)?;
            }
        }
        Ok(())
    }

    fn discard(&self, slot: SwapSlot) {
        self.discard_batch(&[slot]);
    }

    fn discard_batch(&self, slots: &[SwapSlot]) {
        {
            let mut inner = self.inner.lock();
            for slot in slots {
                if slot.raw() < self.capacity_pages() as u64 {
                    Self::set_populated(&mut inner, slot.raw(), false);
                }
            }
        }
        for page in slots.iter().filter_map(|slot| Self::slot_page(*slot)) {
            self.dev.page_freed(page * SECTORS_PER_PAGE);
        }
    }

    fn discard_range(&self, base: SwapSlot, slots: u64) {
        if let Some(page) = Self::slot_page(base) {
            self.dev
                .discard_sectors(page * SECTORS_PER_PAGE, slots * SECTORS_PER_PAGE);
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use alloc_crate::sync::Arc;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// RAM-backed swap device with a synthetic mkswap header.
    struct RamDev {
        data: IrqSafeSpinLock<Vec<u8>>,
        fail_writes: core::sync::atomic::AtomicBool,
        discards: IrqSafeSpinLock<Vec<(u64, u64)>>,
        freed: IrqSafeSpinLock<Vec<u64>>,
    }

    impl RamDev {
        fn new(pages: usize, badpages: &[u32]) -> Arc<Self> {
            let mut data = alloc_crate::vec![0u8; pages * ZPAGE_SIZE];
            data[OFF_VERSION..OFF_VERSION + 4].copy_from_slice(&1u32.to_le_bytes());
            data[OFF_LAST_PAGE..OFF_LAST_PAGE + 4]
                .copy_from_slice(&((pages - 1) as u32).to_le_bytes());
            data[OFF_NR_BADPAGES..OFF_NR_BADPAGES + 4]
                .copy_from_slice(&(badpages.len() as u32).to_le_bytes());
            for (i, bad) in badpages.iter().enumerate() {
                data[OFF_BADPAGES + i * 4..OFF_BADPAGES + i * 4 + 4]
                    .copy_from_slice(&bad.to_le_bytes());
            }
            data[ZPAGE_SIZE - 10..ZPAGE_SIZE].copy_from_slice(SWAP_SIGNATURE);
            Arc::new(Self {
                data: IrqSafeSpinLock::new(data),
                fail_writes: core::sync::atomic::AtomicBool::new(false),
                discards: IrqSafeSpinLock::new(Vec::new()),
                freed: IrqSafeSpinLock::new(Vec::new()),
            })
        }
    }

    impl SwapBlockIo for Arc<RamDev> {
        fn sector_count(&self) -> u64 {
            (self.data.lock().len() / SWAP_SECTOR_SIZE) as u64
        }
        fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), ()> {
            let data = self.data.lock();
            let start = lba as usize * SWAP_SECTOR_SIZE;
            let end = start.checked_add(buf.len()).ok_or(())?;
            buf.copy_from_slice(data.get(start..end).ok_or(())?);
            Ok(())
        }
        fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), ()> {
            if self.fail_writes.load(core::sync::atomic::Ordering::Relaxed) {
                return Err(());
            }
            let mut data = self.data.lock();
            let start = lba as usize * SWAP_SECTOR_SIZE;
            let end = start.checked_add(buf.len()).ok_or(())?;
            data.get_mut(start..end).ok_or(())?.copy_from_slice(buf);
            Ok(())
        }
        fn discard_sectors(&self, lba: u64, sectors: u64) {
            self.discards.lock().push((lba, sectors));
        }
        fn page_freed(&self, lba: u64) {
            self.freed.lock().push(lba);
        }
    }

    fn frame_with(byte: u8) -> PhysAddr {
        let phys = crate::frame::alloc_frame().expect("frame").start_address();
        // SAFETY: fresh exclusive frame from the buddy.
        unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), byte, ZPAGE_SIZE) };
        phys
    }

    fn smoke_swap_block_header_admission() -> TestResult {
        // No signature → refused, as Linux refuses a non-swap area.
        let plain = RamDev::new(64, &[]);
        plain.data.lock()[ZPAGE_SIZE - 10] = b'X';
        if BlockSwapBackend::admit(plain).is_ok() {
            return TestResult::Fail("unsigned area admitted");
        }
        // last_page past the device → refused.
        let over = RamDev::new(64, &[]);
        over.data.lock()[OFF_LAST_PAGE..OFF_LAST_PAGE + 4].copy_from_slice(&4096u32.to_le_bytes());
        match BlockSwapBackend::admit(over) {
            Err(SwapHeaderError::BadLastPage(4096)) => {}
            _ => return TestResult::Fail("oversized last_page admitted"),
        }
        // Bad-page entry outside the area → refused.
        if BlockSwapBackend::admit(RamDev::new(64, &[64])).is_ok() {
            return TestResult::Fail("out-of-area badpage admitted");
        }
        let ok = match BlockSwapBackend::admit(RamDev::new(64, &[7])) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("valid area refused"),
        };
        if ok.capacity_pages() != 63 || ok.header().badpages != alloc_crate::vec![7] {
            return TestResult::Fail("capacity/badpages wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_swap_block_header_admission);

    fn smoke_swap_block_batch_round_trip() -> TestResult {
        let dev = RamDev::new(64, &[7]);
        let backend = match BlockSwapBackend::admit(dev.clone()) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("admit failed"),
        };
        // Batched write of a contiguous run, batched read back.
        let src: Vec<PhysAddr> = (0..4).map(|i| frame_with(0xA0 + i)).collect();
        let slots: Vec<SwapSlot> = (0..4).map(SwapSlot).collect();
        if backend.write_batch(&slots, &src).is_err() || backend.populated_pages() != 4 {
            return TestResult::Fail("batch write failed");
        }
        let dst: Vec<PhysAddr> = (0..4).map(|_| frame_with(0)).collect();
        if backend.read_batch_into(&slots, &dst).is_err() {
            return TestResult::Fail("batch read failed");
        }
        for (i, phys) in dst.iter().enumerate() {
            // SAFETY: frames this test allocated.
            let byte = unsafe { *phys.kernel_ptr::<u8>() };
            if byte != 0xA0 + i as u8 {
                return TestResult::Fail("batch round-trip byte wrong");
            }
        }
        // Single-page fault-in read; unpopulated slot refused.
        let mut out = [0u8; ZPAGE_SIZE];
        if backend.read(SwapSlot(2), &mut out).is_err() || out[0] != 0xA2 {
            return TestResult::Fail("single read wrong");
        }
        if backend.read(SwapSlot(9), &mut out) != Err(SwapError::SlotNotFound) {
            return TestResult::Fail("unpopulated read accepted");
        }
        // A run naming the bad page (slot 6 = page 7) fails whole.
        let bad_slots = [SwapSlot(5), SwapSlot(6)];
        let bad_src = [frame_with(1), frame_with(2)];
        if backend.write_batch(&bad_slots, &bad_src).is_ok() || backend.populated_pages() != 4 {
            return TestResult::Fail("badpage run not refused whole");
        }
        // Device failure: nothing becomes populated, and the device may
        // forget what it stored of the run.
        dev.fail_writes
            .store(true, core::sync::atomic::Ordering::Relaxed);
        if backend
            .write_batch(&[SwapSlot(10), SwapSlot(11)], &bad_src)
            .is_ok()
            || backend.populated_pages() != 4
        {
            return TestResult::Fail("failed write populated a slot");
        }
        if core::mem::take(&mut *dev.freed.lock()) != [11 * SECTORS_PER_PAGE, 12 * SECTORS_PER_PAGE]
        {
            return TestResult::Fail("the device keeps the pages of a failed write");
        }
        dev.fail_writes
            .store(false, core::sync::atomic::Ordering::Relaxed);
        // Discard releases the slots without I/O; the device is told of
        // unused space a range at a time.
        backend.discard_batch(&slots);
        if backend.populated_pages() != 0
            || backend.read(SwapSlot(0), &mut out) != Err(SwapError::SlotNotFound)
        {
            return TestResult::Fail("discard did not release");
        }
        if !dev.discards.lock().is_empty() {
            return TestResult::Fail("freeing slots started a discard");
        }
        if dev.freed.lock().len() != slots.len() {
            return TestResult::Fail("the device did not hear of the freed slots");
        }
        backend.discard_range(SwapSlot(0), 4);
        if dev.discards.lock().as_slice() != [(SECTORS_PER_PAGE, 4 * SECTORS_PER_PAGE)] {
            return TestResult::Fail("range discard missed the slots' sectors");
        }
        for phys in src.iter().chain(dst.iter()).chain(bad_src.iter()) {
            crate::frame::free_frame(crate::frame::PhysFrame::new(*phys));
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_swap_block_batch_round_trip);

    /// A header written with the other byte order describes the same area.
    fn smoke_swap_block_foreign_endian_header() -> TestResult {
        let dev = RamDev::new(64, &[9, 7]);
        {
            let mut data = dev.data.lock();
            for off in [
                OFF_VERSION,
                OFF_LAST_PAGE,
                OFF_NR_BADPAGES,
                OFF_BADPAGES,
                OFF_BADPAGES + 4,
            ] {
                data[off..off + 4].reverse();
            }
        }
        match BlockSwapBackend::admit(dev) {
            Ok(area)
                if area.capacity_pages() == 63 && area.bad_slots() == alloc_crate::vec![6, 8] =>
            {
                TestResult::Pass
            }
            Ok(_) => TestResult::Fail("byte-swapped header misread"),
            Err(_) => TestResult::Fail("byte-swapped header refused"),
        }
    }
    kernel_test_in!("memory/swap", smoke_swap_block_foreign_endian_header);
}
