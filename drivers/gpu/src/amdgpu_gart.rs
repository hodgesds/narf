// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! The GART: system memory in the kernel's own address space, VMID 0. Its size
//! is the generation's or the boot argument's ([`size`]), and its table lies in
//! VRAM (`amdgpu_gart_table_vram_alloc`).
//!
//! Two things have entries in it. One is what a job's ring packets write in
//! VMID 0 besides the driver's own fences: the job's user fence, at the GPU
//! address that its buffer has there (`job->uf_addr`, `amdgpu_bo_gpu_offset`).
//! The other is the driver's own memory ([`Range`]), such as the stage of the
//! buffer moves.
//!
//! A buffer in VRAM is reached at its frame-buffer address. A buffer in system
//! memory gets an entry in the card's VMID 0 page table
//! (`amdgpu_ttm_alloc_gart`, `amdgpu_gart_map`/`amdgpu_gart_unbind`). All
//! entries past the ones that the bring-up made form the card's window, which
//! is given out in ranges (`amdgpu_gtt_mgr_new`). Only this module writes them, and a client
//! chooses neither the entry nor the address. A client's jobs run in another
//! VMID, whose page tables do not hold the window.
//!
//! - An entry is made when a job is put on its ring, and the job holds the
//!   buffer where it is until [`Submitter::gone`] says that no hardware can
//!   write for it. The rings hold far fewer jobs than [`FENCE_PAGES`]; a job
//!   that finds so many entries in use waits for one.
//! - An entry stays with its page for the next job. It is cleared when the
//!   page is freed or moved, or when [`FENCE_PAGES`] others were used later.
//! - The rings flush VMID 0's translations themselves, as `vm_flush` does for
//!   a client's: a job that uses an entry carries the flush until one that ran
//!   after the entry was written has reported so. The report is a write of the
//!   ring, never inferred from a fence, which a reset can force.
//! - A page that had an entry goes back to its allocator only after a flush
//!   that ran after the entry was cleared.
//!
//! [`Submitter::gone`]: crate::amdgpu_cs::Submitter::gone
//!
//! LINUX-GAP: Linux flushes from the CPU when it unbinds. Here the next job on
//! any of the card's graphics, compute or SDMA rings does, and the freed pages,
//! at most [`FENCE_PAGES`] of clients, wait for it.
//! Linux also flushes every hub. Here it is the GFX hub alone, so no engine
//! of the MMHUB may ever be given an address of the window.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::amdgpu_dma::alloc_coherent;
use narf_bus::MmioRegion;
use narf_driver_runtime::{DmaBuffer, DomainId};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::amdgpu_gem::GemMapping;
use crate::amdgpu_vm::{self as vm, HdpFlush, PteFormat, GPU_PAGE_SIZE};

/// `gmc.gart_size` in bytes, where the generation's own is `default`:
/// `amdgpu.gartsize`, in MiB, takes its place (`gmc_v*_mc_init`) unless it is
/// below 32 (`amdgpu_device_check_arguments`).
pub(crate) fn size(default: u64) -> u64 {
    size_from(narf_boot::args().value("amdgpu.gartsize"), default)
}
fn size_from(argument: Option<&str>, default: u64) -> u64 {
    argument
        .and_then(|value| crate::amdgpu_navi22_power_profile::kstrtol(value).ok())
        .and_then(|mib| i32::try_from(mib).ok())
        .filter(|&mib| mib >= 32)
        .map_or(default, |mib| u64::from(mib.unsigned_abs()) << 20)
}
/// `gart.table_size`, eight bytes for each page of `size`, in whole pages.
pub(crate) const fn table_size(size: u64) -> u64 {
    (size / GPU_PAGE_SIZE * 8).next_multiple_of(GPU_PAGE_SIZE)
}

/// Entries that clients' user fences have at most.
const FENCE_PAGES: usize = 4096;

/// What a frame writes in VMID 0 besides the driver's own fences.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RingWrites {
    /// Invalidate VMID 0's translations first, then write this 64-bit value at
    /// this address.
    pub flush: Option<(u64, u64)>,
    /// `job->uf_addr` and `job->uf_sequence`.
    pub user_fence: Option<(u64, u64)>,
}

/// `amdgpu_ttm_tt_pte_flags` with the GMC's `gart_pte_flags`, for pages that
/// the CPU caches.
pub(crate) const fn pte_flags(format: PteFormat) -> u64 {
    let flags = format.with_mtype(
        vm::PTE_VALID
            | vm::PTE_SYSTEM
            | vm::PTE_SNOOPED
            | vm::PTE_EXECUTABLE
            | vm::PTE_READABLE
            | vm::PTE_WRITEABLE,
        vm::MTYPE_UC,
    );
    match format {
        PteFormat::Nv10 => flags,
        PteFormat::Gfx12 => flags | vm::PDE_PTE_GFX12,
    }
}

/// The part of a card's VMID 0 page table that its window owns.
#[derive(Clone, Debug)]
pub(crate) struct Table {
    /// The CPU's mapping of the entries.
    entries: MmioRegion,
    pages: u64,
    /// The GPU address that the first entry translates.
    start: u64,
    flags: u64,
    hdp: Arc<dyn HdpFlush>,
}
impl Table {
    /// The entries `at` of `table`, a flat VMID 0 table, the first of which
    /// translates GPU address `start`. `None` if the table is too short.
    ///
    /// # Safety
    /// `table` stays mapped and allocated until [`detach`] or the next
    /// [`attach`], no one else writes these entries, and only VMID 0 uses it.
    /// Each entry is zero, or as the card's window left it.
    pub(crate) unsafe fn new(
        table: MmioRegion,
        at: core::ops::Range<u64>,
        start: u64,
        format: PteFormat,
        hdp: Arc<dyn HdpFlush>,
    ) -> Option<Self> {
        let pages = at.end.checked_sub(at.start).filter(|&pages| pages > 1)?;
        Some(Self {
            entries: table.subregion(at.start * 8, pages * 8)?,
            pages,
            start,
            flags: pte_flags(format),
            hdp,
        })
    }
    fn address(&self, entry: u64) -> u64 {
        self.start + entry * GPU_PAGE_SIZE
    }
    fn write(&self, entry: u64, value: u64) {
        // SAFETY: `new`'s caller gave these entries to the window, and
        // `entry` is one of its `pages`.
        unsafe { self.entries.write64(entry * 8, value) };
    }
}

/// What keeps a page allocated.
type Held = Box<dyn core::any::Any + Send + Sync>;

/// One page's entry in a card's window.
#[derive(Debug)]
pub(crate) struct Binding {
    card: u32,
    entry: u64,
    /// The entry still is this page's.
    live: AtomicBool,
    /// `Window::changed` when the entry last changed for this page.
    changed: AtomicU64,
    /// Jobs that may write through it.
    users: AtomicU32,
    last_use: AtomicU64,
}
impl Binding {
    fn is_live(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }
    /// The entry is no longer this page's, since change `changed`.
    fn end(&self, changed: u64) {
        self.changed.store(changed, Ordering::Release);
        self.live.store(false, Ordering::Release);
    }
}

/// A job's use of a [`Binding`].
#[derive(Debug)]
struct Use(Arc<Binding>);
impl Drop for Use {
    fn drop(&mut self) {
        self.0.users.fetch_sub(1, Ordering::Release);
    }
}

/// The entries of a window that no one has: ranges of first entry and length,
/// in order, none next to another.
#[derive(Debug)]
struct Free(Vec<(u64, u64)>);
impl Free {
    /// `amdgpu_gtt_mgr_new`'s `DRM_MM_INSERT_BEST`: the start of the smallest
    /// range that holds `pages`.
    fn take(&mut self, pages: u64) -> Option<u64> {
        let (at, (first, len)) = self
            .0
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, (_, len))| *len >= pages)
            .min_by_key(|(_, (_, len))| *len)?;
        if len == pages {
            self.0.remove(at);
        } else {
            self.0[at] = (first + pages, len - pages);
        }
        Some(first)
    }
    fn give(&mut self, first: u64, pages: u64) {
        let at = self.0.partition_point(|&(start, _)| start < first);
        let next = self.0.get(at).filter(|next| next.0 == first + pages);
        let next = next.map(|next| next.1);
        if at > 0 && self.0[at - 1].0 + self.0[at - 1].1 == first {
            self.0[at - 1].1 += pages + next.unwrap_or(0);
            if next.is_some() {
                self.0.remove(at);
            }
        } else if let Some(next) = next {
            self.0[at] = (first, pages + next);
        } else {
            self.0.insert(at, (first, pages));
        }
    }
}

/// Where a [`Range`] lies.
#[derive(Clone, Copy, Debug)]
struct Extent {
    entry: u64,
    pages: u64,
    /// The bus address of its memory.
    memory: u64,
}

#[derive(Debug)]
struct Window {
    /// `None` while the card's queues are withdrawn.
    table: Option<Table>,
    /// The table's entries, which stay as many when the queues start again.
    pages: u64,
    /// The page whose first word the rings report their flushes in. Entry 0
    /// maps it.
    report: DmaBuffer,
    free: Free,
    /// The entries from here on were never written.
    fresh: u64,
    /// The clients' pages that have an entry.
    bindings: Vec<Arc<Binding>>,
    ranges: Vec<Extent>,
    /// Counts the changes of entries.
    changed: u64,
    /// A flush ran after this many of them.
    flushed: u64,
    uses: u64,
    /// Pages that had an entry, each with the change that cleared it.
    held: Vec<(u64, Held)>,
    // One future retirement per mapped range and per client with a
    // cached entry, even if evicted. Drop cannot allocate or fail.
    outstanding: usize,
}
impl Window {
    /// Adopt what the rings reported. Returns the pages that may go now, to be
    /// dropped without the lock.
    fn settle(&mut self, freed: &mut [Option<Held>]) -> usize {
        // SAFETY: the report page is this window's own, and its first word is
        // aligned.
        let seen = unsafe { core::ptr::read_volatile(self.report.cpu_ptr_at::<u64>(0)) };
        fence(Ordering::Acquire);
        if seen <= self.changed {
            self.flushed = self.flushed.max(seen);
        }
        let mut count = 0;
        let mut at = 0;
        while at < self.held.len() && count < freed.len() {
            if self.held[at].0 <= self.flushed {
                freed[count] = Some(self.held.swap_remove(at).1);
                count += 1;
            } else {
                at += 1;
            }
        }
        count
    }
    /// The flush that a job carries if it uses an entry which changed last at
    /// `used`.
    fn flush(&self, used: Option<u64>) -> Option<(u64, u64)> {
        let table = self.table.as_ref()?;
        let needed = used.is_some_and(|changed| changed > self.flushed) || !self.held.is_empty();
        needed.then(|| (table.address(0), self.changed))
    }
    /// The GPU address and the entry of `page`, whose last binding is `bound`.
    fn bind(
        &mut self,
        card: u32,
        page: u64,
        bound: &mut Option<Bound>,
        candidate: Option<Bound>,
    ) -> Result<(u64, Use), FsError> {
        if bound.as_ref().is_some_and(|b| b.binding.card != card) {
            return Err(FsError::InvalidData);
        }
        let table = self.table.as_ref().ok_or(FsError::NoDevice)?;
        self.uses += 1;
        if bound.as_ref().is_none_or(|b| !b.binding.is_live()) {
            let mut fresh = candidate.ok_or(FsError::OutOfMemory)?;
            let binding = Arc::get_mut(&mut fresh.binding).ok_or(FsError::InvalidData)?;
            let pte = vm::make_pte(page, table.flags)?;
            let free = if self.bindings.len() < FENCE_PAGES {
                self.free.take(1)
            } else {
                None
            };
            self.changed += 1;
            let entry = match free {
                Some(entry) => entry,
                None => {
                    // The one unused for longest.
                    let (at, _) = self
                        .bindings
                        .iter()
                        .enumerate()
                        .filter(|(_, b)| b.users.load(Ordering::Acquire) == 0)
                        .min_by_key(|(_, b)| b.last_use.load(Ordering::Relaxed))
                        .ok_or(FsError::OutOfMemory)?;
                    let evicted = self.bindings.swap_remove(at);
                    evicted.end(self.changed);
                    evicted.entry
                }
            };
            binding.entry = entry;
            binding.changed.store(self.changed, Ordering::Relaxed);
            table.write(entry, pte);
            self.fresh = self.fresh.max(entry + 1);
            if bound.is_none() {
                self.outstanding += 1;
            }
            if let Err(error) = table.hdp.flush() {
                // A write may have reached the hub. Keep a non-live
                // retirement record with the backing until a later flush.
                self.clear(entry, 1);
                *bound = Some(fresh);
                return Err(error);
            }
            binding.live.store(true, Ordering::Release);
            self.bindings.push(fresh.binding.clone());
            *bound = Some(fresh);
        }
        let binding = &bound.as_ref().ok_or(FsError::InvalidData)?.binding;
        binding.last_use.store(self.uses, Ordering::Relaxed);
        binding.users.fetch_add(1, Ordering::AcqRel);
        Ok((table.address(binding.entry), Use(binding.clone())))
    }
    /// `binding`'s page is about to be freed. Returns `page` if no translation
    /// of it can be left.
    fn unbind(&mut self, binding: &Binding, page: Held) -> Option<Held> {
        if binding.is_live() {
            self.changed += 1;
            binding.end(self.changed);
            self.bindings
                .retain(|bound| !core::ptr::eq(Arc::as_ptr(bound), binding));
            self.clear(binding.entry, 1);
        }
        self.hold(binding.changed.load(Ordering::Acquire), page)
    }
    /// Clear `pages` entries from `entry` on, which are free from now on.
    fn clear(&mut self, entry: u64, pages: u64) {
        if let Some(table) = &self.table {
            for entry in entry..entry + pages {
                table.write(entry, 0);
            }
            // Do not reuse entries after a failed invalidation. A
            // successful attach rewrites all entries before resuming.
            if table.hdp.flush().is_err() {
                self.table = None;
            }
        }
        self.free.give(entry, pages);
    }
    /// Keep `page`, whose entries went with change `changed`, until a flush
    /// ran that came later. Returns it if one has.
    fn hold(&mut self, changed: u64, page: Held) -> Option<Held> {
        self.outstanding -= 1;
        if changed <= self.flushed {
            return Some(page);
        }
        self.held.push((changed, page));
        None
    }
    /// Entries for `pages` pages of the driver's own from bus address `memory`
    /// on (`amdgpu_gart_map`). Returns their GPU address and the first entry.
    fn map(
        &mut self,
        backing: &mut Option<Box<DmaBuffer>>,
        pages: u64,
    ) -> Result<(u64, u64), FsError> {
        let memory = backing
            .as_ref()
            .ok_or(FsError::InvalidData)?
            .dma_addr()
            .raw();
        let table = self.table.as_ref().ok_or(FsError::NoDevice)?;
        let entry = self.free.take(pages).ok_or(FsError::NoSpace)?;
        self.changed += 1;
        self.fresh = self.fresh.max(entry + pages);
        let extent = Extent {
            entry,
            pages,
            memory,
        };
        let result = extent.write(table).and_then(|()| table.hdp.flush());
        let address = table.address(entry);
        self.outstanding += 1;
        if let Err(error) = result {
            self.clear(entry, pages);
            if let Some(memory) = backing.take() {
                // No report can cover this change yet.
                let _ = self.hold(self.changed, memory);
            }
            return Err(error);
        }
        self.ranges.push(extent);
        Ok((address, entry))
    }
    /// `memory`, which has the range from `entry` on, is about to be freed
    /// (`amdgpu_gart_unbind`). Returns it if no translation of it can be left.
    fn unmap(&mut self, entry: u64, memory: Held) -> Option<Held> {
        if let Some(at) = self.ranges.iter().position(|r| r.entry == entry) {
            let extent = self.ranges.swap_remove(at);
            self.changed += 1;
            self.clear(entry, extent.pages);
        }
        self.hold(self.changed, memory)
    }
    /// Start on `table`, whose card runs no job of its earlier queues.
    fn attach(&mut self, table: Table) -> Result<(), FsError> {
        self.table = None;
        if table.pages != self.pages {
            return Err(FsError::InvalidData);
        }
        self.changed += 1;
        for binding in self.bindings.drain(..) {
            binding.end(self.changed);
            self.free.give(binding.entry, 1);
        }
        for entry in 1..self.fresh {
            table.write(entry, 0);
        }
        for extent in &self.ranges {
            extent.write(&table)?;
        }
        table.write(0, vm::make_pte(self.report.dma_addr().raw(), table.flags)?);
        table.hdp.flush()?;
        self.table = Some(table);
        Ok(())
    }
}

impl Extent {
    fn write(&self, table: &Table) -> Result<(), FsError> {
        for page in 0..self.pages {
            let pte = vm::make_pte(self.memory + page * GPU_PAGE_SIZE, table.flags)?;
            table.write(self.entry + page, pte);
        }
        Ok(())
    }
}

type Shared = Arc<IrqSafeSpinLock<Window>>;
static WINDOWS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u32, Shared)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

fn window(card: u32) -> Option<Shared> {
    WINDOWS
        .lock()
        .iter()
        .find(|(c, _)| *c == card)
        .map(|(_, window)| window.clone())
}

// As in NARF lib/src/sync.rs::lock_with_spare_in (4bfd0e3332,
// https://github.com/hodgesds/narf), grow outside the lock and recheck
// the final snapshot. Every disjoint free interval except one needs a
// live allocation separating it from the next.
fn mapping_room(
    shared: &Shared,
    client: bool,
) -> Result<narf_lib::sync::IrqSafeSpinLockGuard<'_, Window>, FsError> {
    fn grow<T>(
        shared: &Shared,
        field: fn(&mut Window) -> &mut Vec<T>,
        more: usize,
    ) -> Result<(), FsError> {
        let mut guard = narf_lib::sync::lock_with_spare_in(|| shared.lock(), field, more);
        let v = field(&mut guard);
        if v.capacity() - v.len() < more {
            return Err(FsError::OutOfMemory);
        }
        Ok(())
    }
    loop {
        let w = shared.lock();
        let free = w.bindings.len() + w.ranges.len() + 2;
        let retire = w.outstanding + 1;
        if w.held.capacity() - w.held.len() < retire {
            drop(w);
            grow(shared, |w| &mut w.held, retire)?;
        } else if w.free.0.capacity() < free {
            let more = free - w.free.0.len();
            drop(w);
            grow(shared, |w| &mut w.free.0, more)?;
        } else if client
            && w.bindings.len() == w.bindings.capacity()
            && w.bindings.len() < FENCE_PAGES
        {
            drop(w);
            grow(shared, |w| &mut w.bindings, 1)?;
        } else if !client && w.ranges.len() == w.ranges.capacity() {
            drop(w);
            grow(shared, |w| &mut w.ranges, 1)?;
        } else {
            return Ok(w);
        }
    }
}

/// Give card `card`'s window its entries. Call it before the card's queues
/// take jobs, each time they start: entries of an earlier start are gone, and
/// a page that had one is given another at its next use.
pub(crate) fn attach(card: u32, table: Option<Table>) {
    let result = table
        .ok_or(FsError::Unsupported)
        .and_then(|table| shared(card, table.pages)?.lock().attach(table));
    if let Err(error) = result {
        use core::fmt::Write;
        detach(card);
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: card {card} no GART window: {error:?}"
        );
    }
}

/// `card`'s window, made of `pages` entries on its first use.
fn shared(card: u32, pages: u64) -> Result<Shared, FsError> {
    if let Some(window) = window(card) {
        return Ok(window);
    }
    let report = alloc_coherent(GPU_PAGE_SIZE as usize, DomainId::DRIVER_2)
        .map_err(|_| FsError::OutOfMemory)?;
    // SAFETY: the new page is this window's alone; its first word is aligned.
    unsafe { core::ptr::write_volatile(report.cpu_mut_ptr_at::<u64>(0), 0) };
    let mut free = Vec::new();
    free.try_reserve_exact(1)
        .map_err(|_| FsError::OutOfMemory)?;
    free.push((1, pages - 1));
    let new = Arc::try_new(IrqSafeSpinLock::new(Window {
        table: None,
        pages,
        report,
        free: Free(free),
        fresh: 1,
        bindings: Vec::new(),
        ranges: Vec::new(),
        changed: 0,
        flushed: 0,
        uses: 0,
        held: Vec::new(),
        outstanding: 0,
    }))
    .map_err(|_| FsError::OutOfMemory)?;
    let mut windows = narf_lib::sync::lock_with_spare(|| WINDOWS.lock(), 1);
    if let Some((_, window)) = windows.iter().find(|(c, _)| *c == card) {
        return Ok(window.clone());
    }
    if windows.len() == windows.capacity() {
        return Err(FsError::OutOfMemory);
    }
    windows.push((card, new.clone()));
    Ok(new)
}

/// Card `card`'s queues are withdrawn, and its memory may be out of reach
/// until the next [`attach`]. Pages that had an entry stay held until then.
pub(crate) fn detach(card: u32) {
    if let Some(window) = window(card) {
        window.lock().table = None;
    }
}

/// Free what the flushes let go that ran on card `card`.
pub(crate) fn settle(card: u32) {
    if let Some(window) = window(card) {
        settle_window(&window);
    }
}

fn settle_window(window: &Shared) {
    loop {
        let mut freed = [const { None }; 16];
        let n = window.lock().settle(&mut freed);
        if n < freed.len() {
            return;
        }
    }
}

/// [`settle`] when job `ticket` of card `card` has ended.
pub(crate) fn settle_after(card: u32, ticket: u64) {
    struct Settle(u32);
    impl Drop for Settle {
        fn drop(&mut self) {
            settle(self.0);
        }
    }
    crate::amdgpu_cs::defer_until(card, alloc::vec![ticket], Box::new(Settle(card)));
}

/// The flush of VMID 0 that a job of the driver's own on card `card` runs
/// first, as in [`RingWrites::flush`], unless one ran after the last change.
/// Asked directly before the job is made, with [`settle`] once it has ended.
pub(crate) fn kernel_flush(card: u32) -> Option<(u64, u64)> {
    let shared = window(card)?;
    settle_window(&shared);
    let window = shared.lock();
    let table = window.table.as_ref()?;
    (window.changed > window.flushed).then(|| (table.address(0), window.changed))
}

/// System memory of the driver's own, with a range of a card's GART for as long
/// as it lives (`amdgpu_bo_create_kernel` in the GTT domain). Its address stays
/// the same when the card's queues start again.
#[derive(Debug)]
pub(crate) struct Range {
    card: u32,
    entry: u64,
    address: u64,
    bytes: u64,
    /// `None` in its drop alone.
    memory: Option<Box<DmaBuffer>>,
}
impl Range {
    /// `bytes` of memory, in whole pages, with entries in `card`'s window.
    /// ENOSPC when no range of the GART is long enough.
    pub(crate) fn new(card: u32, bytes: u64) -> Result<Self, FsError> {
        if bytes == 0 || bytes % GPU_PAGE_SIZE != 0 {
            return Err(FsError::InvalidData);
        }
        let shared = window(card).ok_or(FsError::NoDevice)?;
        let memory =
            alloc_coherent(bytes as usize, DomainId::DRIVER_2).map_err(|_| FsError::OutOfMemory)?;
        let mut memory = Some(Box::try_new(memory).map_err(|_| FsError::OutOfMemory)?);
        let (address, entry) =
            mapping_room(&shared, false)?.map(&mut memory, bytes / GPU_PAGE_SIZE)?;
        Ok(Self {
            card,
            entry,
            address,
            bytes,
            memory,
        })
    }
    /// The address in VMID 0. A job that uses it carries [`kernel_flush`].
    pub(crate) fn address(&self) -> u64 {
        self.address
    }
    /// What was asked for. The memory behind it can be longer, but the GPU has
    /// no entries for the rest.
    pub(crate) fn size(&self) -> u64 {
        self.bytes
    }
    /// The CPU's mapping of [`Range::size`] bytes.
    pub(crate) fn cpu(&self) -> *mut u8 {
        self.memory
            .as_ref()
            .map_or(core::ptr::null_mut(), |memory| {
                memory.cpu_mut_ptr_at::<u8>(0)
            })
    }
}
impl Drop for Range {
    fn drop(&mut self) {
        // A range has a window, and windows stay.
        if let (Some(memory), Some(window)) = (self.memory.take(), window(self.card)) {
            let freed = window.lock().unmap(self.entry, memory);
            drop(freed);
        }
    }
}

/// What buffer moves go through: memory in the GART, which the CPU caches, or a
/// part of VRAM that the CPU reaches, where the GART has no such range.
#[derive(Debug)]
pub(crate) enum Stage {
    Gart(Range),
    Vram(crate::amdgpu_vram::Reservation),
}
impl Stage {
    const BYTES: u64 = 1 << 20;
    /// Card `card`'s stage; `window` reserves the part of VRAM.
    pub(crate) fn new(
        card: u32,
        window: impl FnOnce() -> Option<crate::amdgpu_vram::Reservation>,
    ) -> Option<Self> {
        match Range::new(card, Self::BYTES) {
            Ok(range) => Some(Self::Gart(range)),
            Err(_) => window().map(Self::vram),
        }
    }
    pub(crate) fn vram(mut window: crate::amdgpu_vram::Reservation) -> Self {
        // Published for good: SDMA may reach it after any waiter is dropped.
        window.publish();
        Self::Vram(window)
    }
    /// The address in VMID 0.
    pub(crate) fn address(&self) -> u64 {
        match self {
            Self::Gart(range) => range.address(),
            Self::Vram(window) => window.address(),
        }
    }
    pub(crate) fn size(&self) -> u64 {
        match self {
            Self::Gart(range) => range.size(),
            Self::Vram(window) => window.mapping().len.min(window.size()),
        }
    }
    /// The CPU's mapping of [`Stage::size`] bytes.
    pub(crate) fn cpu(&self) -> *mut u8 {
        match self {
            Self::Gart(range) => range.cpu(),
            Self::Vram(window) => window.mapping().virt as *mut u8,
        }
    }
}

/// The entry of a one-page backing, if it had one.
#[derive(Debug)]
pub(crate) struct Entry(IrqSafeSpinLock<Option<Bound>>);

pub(crate) struct Bound {
    binding: Arc<Binding>,
    retire: Box<Option<crate::amdgpu_gem::Unbound>>,
}
impl core::fmt::Debug for Bound {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.binding.fmt(f)
    }
}
impl Bound {
    fn new(card: u32) -> Result<Self, FsError> {
        let binding = Arc::try_new(Binding {
            card,
            entry: 0,
            live: AtomicBool::new(false),
            changed: AtomicU64::new(0),
            users: AtomicU32::new(0),
            last_use: AtomicU64::new(0),
        })
        .map_err(|_| FsError::OutOfMemory)?;
        let retire = Box::try_new(None).map_err(|_| FsError::OutOfMemory)?;
        Ok(Self { binding, retire })
    }
}

impl Default for Entry {
    fn default() -> Self {
        Self(IrqSafeSpinLock::new(None))
    }
}
impl Entry {
    /// The page had an entry. The caller then frees it with [`release`].
    pub(crate) fn take(&self) -> Option<Bound> {
        self.0.lock().take()
    }
}

/// Drop `page`, which `binding` maps, once no translation of it is left.
pub(crate) fn release(mut bound: Bound, page: crate::amdgpu_gem::Unbound) {
    let binding = &bound.binding;
    *bound.retire = Some(page);
    // A binding has a window, and windows stay.
    if let Some(window) = window(binding.card) {
        let freed = window.lock().unbind(binding, bound.retire);
        drop(freed);
    }
}

/// `p->uf_bo` and the offset of the fence in it. Holds the buffer where it is,
/// and the entry it is written through.
#[derive(Debug)]
pub struct FenceBuffer {
    /// Before `mapping`: the page outlives its use.
    used: IrqSafeSpinLock<Option<Use>>,
    mapping: narf_lib::tcb_arena::TcbArc<GemMapping>,
    offset: u64,
}
impl PartialEq for FenceBuffer {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self, other)
    }
}
impl Eq for FenceBuffer {}
impl FenceBuffer {
    /// The caller has checked that the 8 bytes at `offset` lie in the buffer's
    /// one page and are aligned.
    pub(crate) fn new(mapping: narf_lib::tcb_arena::TcbArc<GemMapping>, offset: u64) -> Arc<Self> {
        Arc::new(Self {
            used: IrqSafeSpinLock::new(None),
            mapping,
            offset,
        })
    }
    /// `amdgpu_ttm_alloc_gart`, then `amdgpu_bo_gpu_offset` plus the offset.
    /// Also the change of the window that made the buffer's entry.
    fn address(&self, card: u32) -> Result<(u64, Option<u64>), FsError> {
        if let Some(vram) = self.mapping.vram_address() {
            return Ok((vram + self.offset, None));
        }
        let page = self.mapping.gpu_at(0).ok_or(FsError::InvalidData)?;
        let window = window(card).ok_or(FsError::NoDevice)?;
        let entry = self.mapping.gart_entry();
        // Window before entry throughout. A live cache hit does not
        // allocate. Recheck after dropping both locks for a miss.
        let cached = {
            let mut w = window.lock();
            let mut bound = entry.0.lock();
            if bound.as_ref().is_some_and(|b| b.binding.is_live()) {
                Some(w.bind(card, page, &mut bound, None)?)
            } else {
                None
            }
        };
        let (address, used) = match cached {
            Some(hit) => hit,
            None => {
                let fresh = Bound::new(card)?;
                let mut w = mapping_room(&window, true)?;
                let mut bound = entry.0.lock();
                w.bind(card, page, &mut bound, Some(fresh))?
            }
        };
        let changed = used.0.changed.load(Ordering::Acquire);
        let earlier = self.used.lock().replace(used);
        drop(earlier);
        Ok((address + self.offset, Some(changed)))
    }
}

/// What the frame of job `ticket` of card `card` writes in VMID 0, asked
/// directly before the frame is made. `buffer` is where the job's user fence
/// goes. With a flush in it, call [`settle_after`] once the frame is out.
pub(crate) fn writes(
    card: u32,
    buffer: Option<&Arc<FenceBuffer>>,
    ticket: u64,
) -> Result<RingWrites, FsError> {
    let mut writes = RingWrites::default();
    let mut used = None;
    if let Some(buffer) = buffer {
        let (address, changed) = buffer.address(card)?;
        writes.user_fence = Some((address, ticket));
        used = changed;
    }
    if let Some(window) = window(card) {
        settle_window(&window);
        writes.flush = window.lock().flush(used);
    }
    Ok(writes)
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_gart_tests.rs"]
pub(crate) mod tests;
