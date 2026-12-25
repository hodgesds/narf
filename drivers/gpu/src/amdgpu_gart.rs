// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a job's ring packets write in VMID 0 besides the driver's own fences:
//! the job's user fence, at the GPU address its buffer has in the kernel's
//! address space (`job->uf_addr`, `amdgpu_bo_gpu_offset`).
//!
//! A buffer in VRAM is reached at its frame-buffer address. A buffer in system
//! memory gets an entry in the card's VMID 0 page table
//! (`amdgpu_ttm_alloc_gart`, `amdgpu_gart_map`/`amdgpu_gart_unbind`). Those
//! entries form the card's window. Only this module writes them, and a client
//! chooses neither the entry nor the address. A client's jobs run in another
//! VMID, whose page tables do not hold the window.
//!
//! - An entry is made when a job is put on its ring, and the job holds the
//!   buffer where it is until [`Submitter::gone`] says that no hardware can
//!   write for it. The rings hold far fewer jobs than the window has entries;
//!   on Navi 48, where only the ring's space limits them, a job that finds
//!   every entry in use waits for one.
//! - An entry stays with its page for the next job. It is cleared when the
//!   page is freed or moved, or given to another page when all are taken.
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
//! at most a window's worth, wait for it.
//! Linux also flushes every hub. Here it is the GFX hub alone, so no engine
//! of the MMHUB may ever be given an address of the window.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_bus::MmioRegion;
use narf_driver_runtime::{alloc_coherent, DmaBuffer, DomainId};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::amdgpu_gem::GemMapping;
use crate::amdgpu_vm::{self as vm, HdpFlush, PteFormat, GPU_PAGE_SIZE};

/// Entries of a card's window: what a 2 MiB flat table has left after the
/// driver's two test pages.
pub(crate) const PAGES: u64 = 510;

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
    /// The CPU's mapping of the first entry.
    entries: MmioRegion,
    /// The GPU address that entry translates.
    start: u64,
    flags: u64,
    hdp: Arc<dyn HdpFlush>,
}
impl Table {
    /// The [`PAGES`] entries of `table`, a flat VMID 0 table, from entry
    /// `first` on, which translates GPU address `start`. `None` if the table
    /// is too short.
    ///
    /// # Safety
    /// `table` stays mapped and allocated until [`detach`] or the next
    /// [`attach`], no one else writes these entries, and only VMID 0 uses it.
    pub(crate) unsafe fn new(
        table: MmioRegion,
        first: u64,
        start: u64,
        format: PteFormat,
        hdp: Arc<dyn HdpFlush>,
    ) -> Option<Self> {
        Some(Self {
            entries: table.subregion(first * 8, PAGES * 8)?,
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
        // `entry` is one of its `PAGES`.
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

#[derive(Debug)]
struct Window {
    /// `None` while the card's queues are withdrawn.
    table: Option<Table>,
    /// The page whose first word the rings report their flushes in. Entry 0
    /// maps it.
    report: DmaBuffer,
    /// By entry, from entry 1 on.
    bindings: Vec<Option<Arc<Binding>>>,
    /// Counts the changes of entries.
    changed: u64,
    /// A flush ran after this many of them.
    flushed: u64,
    uses: u64,
    /// Pages that had an entry, each with the change that cleared it.
    held: Vec<(u64, Held)>,
}
impl Window {
    /// Adopt what the rings reported. Returns the pages that may go now, to be
    /// dropped without the lock.
    fn settle(&mut self) -> Vec<Held> {
        // SAFETY: the report page is this window's own, and its first word is
        // aligned.
        let seen = unsafe { core::ptr::read_volatile(self.report.cpu_ptr_at::<u64>(0)) };
        fence(Ordering::Acquire);
        if seen <= self.changed {
            self.flushed = self.flushed.max(seen);
        }
        let mut freed = Vec::new();
        let mut at = 0;
        while at < self.held.len() {
            if self.held[at].0 <= self.flushed {
                freed.push(self.held.swap_remove(at).1);
            } else {
                at += 1;
            }
        }
        freed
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
        bound: &mut Option<Arc<Binding>>,
    ) -> Result<(u64, Use), FsError> {
        if bound.as_ref().is_some_and(|binding| binding.card != card) {
            return Err(FsError::InvalidData);
        }
        let table = self.table.as_ref().ok_or(FsError::NoDevice)?;
        self.uses += 1;
        if bound.as_ref().is_none_or(|binding| !binding.is_live()) {
            let pte = vm::make_pte(page, table.flags)?;
            // An entry that is free, or the one unused for longest.
            let at = (0..self.bindings.len())
                .filter(|&at| {
                    let binding = self.bindings[at].as_ref();
                    binding.is_none_or(|b| b.users.load(Ordering::Acquire) == 0)
                })
                .min_by_key(|&at| {
                    let binding = self.bindings[at].as_ref().filter(|b| b.is_live());
                    binding.map_or(0, |b| b.last_use.load(Ordering::Relaxed))
                })
                .ok_or(FsError::OutOfMemory)?;
            self.changed += 1;
            if let Some(evicted) = self.bindings[at].take() {
                evicted.end(self.changed);
            }
            let binding = Arc::new(Binding {
                card,
                entry: at as u64 + 1,
                live: AtomicBool::new(true),
                changed: AtomicU64::new(self.changed),
                users: AtomicU32::new(0),
                last_use: AtomicU64::new(0),
            });
            table.write(binding.entry, pte);
            self.bindings[at] = Some(binding.clone());
            *bound = Some(binding);
            table.hdp.flush()?;
        }
        let binding = bound.as_ref().ok_or(FsError::InvalidData)?;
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
            self.bindings[binding.entry as usize - 1] = None;
            if let Some(table) = &self.table {
                table.write(binding.entry, 0);
                // It fails for a lost device alone: the page then stays held.
                let _ = table.hdp.flush();
            }
        }
        let changed = binding.changed.load(Ordering::Acquire);
        if changed <= self.flushed {
            return Some(page);
        }
        self.held.push((changed, page));
        None
    }
    /// Start on `table`, whose card runs no job of its earlier queues.
    fn attach(&mut self, table: Table) -> Result<(), FsError> {
        self.table = None;
        self.changed += 1;
        for binding in self.bindings.iter().flatten() {
            if binding.is_live() {
                binding.end(self.changed);
            }
        }
        for entry in 1..PAGES {
            table.write(entry, 0);
        }
        table.write(0, vm::make_pte(self.report.dma_addr().raw(), table.flags)?);
        table.hdp.flush()?;
        self.table = Some(table);
        Ok(())
    }
}

type Shared = Arc<IrqSafeSpinLock<Window>>;
static WINDOWS: IrqSafeSpinLock<Vec<(u32, Shared)>> = IrqSafeSpinLock::new(Vec::new());

fn window(card: u32) -> Option<Shared> {
    WINDOWS
        .lock()
        .iter()
        .find(|(c, _)| *c == card)
        .map(|(_, window)| window.clone())
}

/// Give card `card`'s window its entries. Call it before the card's queues
/// take jobs, each time they start: entries of an earlier start are gone, and
/// a page that had one is given another at its next use.
pub(crate) fn attach(card: u32, table: Option<Table>) {
    let result = table
        .ok_or(FsError::Unsupported)
        .and_then(|table| shared(card)?.lock().attach(table));
    if let Err(error) = result {
        use core::fmt::Write;
        detach(card);
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: card {card} no GART window: {error:?}"
        );
    }
}

/// `card`'s window, made on its first use.
fn shared(card: u32) -> Result<Shared, FsError> {
    if let Some(window) = window(card) {
        return Ok(window);
    }
    let report = alloc_coherent(GPU_PAGE_SIZE as usize, DomainId::DRIVER_0)
        .map_err(|_| FsError::OutOfMemory)?;
    // SAFETY: the new page is this window's alone; its first word is aligned.
    unsafe { core::ptr::write_volatile(report.cpu_mut_ptr_at::<u64>(0), 0) };
    let mut bindings = Vec::new();
    bindings
        .try_reserve_exact(PAGES as usize - 1)
        .map_err(|_| FsError::OutOfMemory)?;
    bindings.resize_with(PAGES as usize - 1, || None);
    let new = Arc::new(IrqSafeSpinLock::new(Window {
        table: None,
        report,
        bindings,
        changed: 0,
        flushed: 0,
        uses: 0,
        held: Vec::new(),
    }));
    let mut windows = WINDOWS.lock();
    if let Some((_, window)) = windows.iter().find(|(c, _)| *c == card) {
        return Ok(window.clone());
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

/// Free what a flush let go that ran before job `ticket` of card `card` ended.
pub(crate) fn settle_after(card: u32, ticket: u64) {
    struct Settle(u32);
    impl Drop for Settle {
        fn drop(&mut self) {
            if let Some(window) = window(self.0) {
                let freed = window.lock().settle();
                drop(freed);
            }
        }
    }
    crate::amdgpu_cs::defer_until(card, alloc::vec![ticket], Box::new(Settle(card)));
}

/// The entry of a one-page backing, if it had one.
#[derive(Debug)]
pub(crate) struct Entry(IrqSafeSpinLock<Option<Arc<Binding>>>);
impl Default for Entry {
    fn default() -> Self {
        Self(IrqSafeSpinLock::new(None))
    }
}
impl Entry {
    /// The page had an entry. The caller then frees it with [`release`].
    pub(crate) fn take(&self) -> Option<Arc<Binding>> {
        self.0.lock().take()
    }
}

/// Drop `page`, which `binding` maps, once no translation of it is left.
pub(crate) fn release(binding: &Binding, page: Held) {
    // A binding has a window, and windows stay.
    if let Some(window) = window(binding.card) {
        let freed = window.lock().unbind(binding, page);
        drop(freed);
    }
}

/// `p->uf_bo` and the offset of the fence in it. Holds the buffer where it is,
/// and the entry it is written through.
#[derive(Debug)]
pub struct FenceBuffer {
    /// Before `mapping`: the page outlives its use.
    used: IrqSafeSpinLock<Option<Use>>,
    mapping: Arc<GemMapping>,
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
    pub(crate) fn new(mapping: Arc<GemMapping>, offset: u64) -> Arc<Self> {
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
        let mut bound = self.mapping.gart_entry().0.lock();
        let result = window.lock().bind(card, page, &mut bound);
        drop(bound);
        let (address, used) = result?;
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
        let (flush, freed) = {
            let mut window = window.lock();
            let freed = window.settle();
            (window.flush(used), freed)
        };
        drop(freed);
        writes.flush = flush;
    }
    Ok(writes)
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_gart_tests.rs"]
pub(crate) mod tests;
