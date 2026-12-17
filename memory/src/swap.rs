// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Swap: anonymous pages that leave memory for a backing store and come back.
//!
//! # Shape
//!
//! This follows Linux (`mm/swapfile.c`, `mm/swap_state.c`, `mm/vmscan.c`,
//! `do_swap_page` in `mm/memory.c`, v7.1-rc5):
//!
//!   * A page that goes gets a **slot**. Its leaves become swap entries that
//!     name the slot, which counts them (`swap_map`). Fork copies an entry
//!     and counts one more (`swap_dup_entry_direct`); unmap gives one up
//!     (`swap_put_entries_direct`); the last one frees the slot.
//!   * While a page has a slot and is in memory too it is in the **swap
//!     cache**, which holds a reference to its frame (`folio->swap`, kept in
//!     `crate::page_flags`). Reclaim unmaps every leaf of a page through the
//!     reverse map, flushes, writes the page and frees the frame once nobody
//!     else has it. A fault finds the page in the cache, also while it is
//!     being written; two processes that shared it since fork get one frame
//!     back. Nothing that unmaps, protects or locks a range has to wait for
//!     swap or fail because of it.
//!   * The memory cgroup that a page is charged to is charged for its slot
//!     (`memory.swap.current`, limited by `memory.swap.max`), and the page
//!     is charged to that cgroup again when it comes back
//!     (`mem_cgroup_swapin_charge_folio`).
//!
//! Where NARF differs is the unit of work: reclaim hands a **run** of pages
//! to one `write_batch` of the backend, in a contiguous run of slots, so a
//! batch costs one submission and not one per page.
//!
//! # Memory-hierarchy tiers
//!
//! Swap areas are **tier-labelled and capacity-bounded**
//! ([`SwapTier`], [`add_swap_area_tiered`]): compressed RAM, fast
//! block, block, slow block, remote memory. Priority (Linux `swapon -p`)
//! decides the fill order; a bounded area reports full at its size.
//! `/proc/swaps` reads [`swap_area_descs`].
//!
//! The bulk unit is a **folio** ([`SwapFolio`]): an order-aligned run of
//! pages that goes to swap ([`swap_out_folio`]), comes back
//! ([`swap_in_folio`]) or moves to another area ([`move_swap_folio`]) as one,
//! in requests of up to the batch knob's pages, through the same swap cache as
//! reclaim and the fault. A fault still brings back the page it is for. A
//! move ([`move_swap_batch`]) takes pages that are in their slots only to a run
//! of slots in another area without bringing them back, which Linux does not
//! do: see `begin_tier_move`.
//!
//! # Backend choice: compressed-RAM
//!
//! v1 targets a **compressed-RAM** backend (`ZramBackend`) built on the
//! existing `crate::zpool::Zpool` (LZ4 via `crate::compress`), *not* a
//! VFS swap-file. Rationale:
//!
//!   * `memory/` already owns `Zpool` + the LZ4 codec; a compressed-RAM
//!     backend keeps the whole feature inside this crate with zero new
//!     cross-crate coupling (a swap-*file* would pull the VFS + a block
//!     device into the memory crate's dependency surface).
//!   * `Zpool::store`/`load`/`free` already give us the exact
//!     put-bytes / get-bytes / release-slot primitives a backend needs.
//!   * It exercises the *interesting* half of the design (batched slot
//!     allocation + batched write + fault-in round-trip) without a
//!     disk. A real swap-*file* `SwapBackend` is a drop-in later: the
//!     trait is written so a block-backed impl slots in behind the same
//!     `SwapSlot` run interface.
//!
//! The `SwapBackend` trait is the seam; `ZramBackend` is the concrete
//! v1. A future `SwapFileBackend` implements the same trait.
//!
//! # Provenance
//!
//! The slots and their owner counts, the swap cache, and what fork, mremap,
//! unmap, reclaim and the fault do with a swap entry follow Linux
//! (`mm/swapfile.c`, `mm/swap_state.c`, `shrink_folio_list` in `mm/vmscan.c`,
//! `do_swap_page` and `copy_nonpresent_pte` in `mm/memory.c`, `move_ptes` in
//! `mm/mremap.c`, v7.1-rc5). The batched backend has these references:
//!
//!   - Tanenbaum, A. S. & Bos, H. (2014). *Modern Operating Systems*
//!     (4th ed.), §3.6 — paging to a backing store, the page-fault
//!     round-trip. Pearson.
//!   - Gorman, M. (2004). *Understanding the Linux Virtual Memory
//!     Manager*, ch. 11 (swap management) — read for the *shape* of
//!     swap-slot allocation and swap-PTE encoding, implemented here
//!     independently.

extern crate alloc as alloc_crate;

use alloc_crate::sync::Arc;
use alloc_crate::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

#[cfg(feature = "cgroup")]
pub(crate) use crate::cgroup_charge::MemcgId;
/// A memory cgroup's id; 0 for none, the only one without memory cgroups.
#[cfg(not(feature = "cgroup"))]
pub(crate) type MemcgId = u32;
use crate::zpool::{Zpool, ZpoolError, ZpoolHandle, ZPAGE_COMPRESSED_MAX, ZPAGE_SIZE};
use crate::PhysAddr;

/// A single swap slot — one 4 KiB page's worth of backing store.
///
/// The wire format is an opaque `u64`; callers must not assume any
/// structure beyond `Copy + Eq`. Internally it is a monotonic index
/// into the slot allocator's table, but that is an implementation
/// detail the PTE encoder and the backend agree on privately.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct SwapSlot(pub u64);

impl SwapSlot {
    /// Sentinel meaning "no slot".
    pub const NONE: SwapSlot = SwapSlot(u64::MAX);

    /// Raw index, for the PTE encoder and diagnostics.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Errors from swap operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SwapError {
    /// The slot allocator has no free run of the requested length.
    NoSlots,
    /// The backing store refused (out of memory / compression failure).
    BackendFull,
    /// `swap_in` / `discard` given a slot that was never allocated (or
    /// was already freed). Callers may legitimately race a stale slot.
    SlotNotFound,
    /// A page-table walk / frame alloc failed while faulting a page in.
    MapFailed,
    /// Swap-in frame allocation was refused at the protected userspace
    /// reserve. The fault path may park on this exact reclaim request and
    /// retry without relabeling recoverable pressure as a mapping failure.
    ReclaimPressure(crate::reclaim::ReclaimTicket),
    /// The cgroup `memory.swap.max` limit would be exceeded by this
    /// page-out. The batch is rolled back and the caller keeps the
    /// frames resident.
    SwapLimit,
    /// A batch mixed address-space roots, repeated a virtual address, exceeded
    /// the configured maximum, or otherwise could not be committed atomically.
    InvalidBatch,
}

// ── Batch-size knob (the headline tunable) ─────────────────────────

/// Default number of pages coalesced into one batched swap-out. The
/// pageout path selects up to this many cold victims and writes them
/// to a contiguous slot run in a single backend `write_batch` call.
///
/// 16 pages = 64 KiB per submission: large enough that the per-batch
/// bookkeeping (slot-run alloc, one backend call, one TLB range
/// shootdown) amortises well against the per-page work, small enough
/// that a batch's transient double-residency (frames still live +
/// their compressed copies) is bounded. Tunable at runtime via
/// `set_swap_batch_pages`.
pub const SWAP_BATCH_PAGES_DEFAULT: usize = 16;

/// Hard ceiling on the batch knob — bounds the on-stack `Vec`s the
/// pageout path builds per batch and keeps a slot run addressable.
pub const SWAP_BATCH_PAGES_MAX: usize = 512;

/// Runtime-tunable batch size (the "sysctl-ish knob"). Stored as an
/// atomic so it can be adjusted without the swap lock; reads are
/// `Relaxed` because a torn read merely picks last-or-next batch size,
/// never a wrong one.
static SWAP_BATCH_PAGES: AtomicUsize = AtomicUsize::new(SWAP_BATCH_PAGES_DEFAULT);

/// Current batch size. Clamped to `[1, SWAP_BATCH_PAGES_MAX]`.
#[inline]
pub fn swap_batch_pages() -> usize {
    SWAP_BATCH_PAGES
        .load(Ordering::Relaxed)
        .clamp(1, SWAP_BATCH_PAGES_MAX)
}

/// Set the batch size knob. Clamped to `[1, SWAP_BATCH_PAGES_MAX]`.
/// Returns the value actually stored after clamping.
pub fn set_swap_batch_pages(n: usize) -> usize {
    let clamped = n.clamp(1, SWAP_BATCH_PAGES_MAX);
    SWAP_BATCH_PAGES.store(clamped, Ordering::Relaxed);
    clamped
}

// ── Swap-entry PTE encoding ────────────────────────────────────────

/// A swapped-out page's leaf, decoded: which area, and which slot in it.
///
/// # Bit layout
///
/// The valid / present bit 0 is clear, so the MMU faults on a touch, and the
/// rest is the kernel's. Neither layout ever encodes as 0, the empty leaf: the
/// x86_64 one has a marker bit, and on aarch64 slot 0 of an area is never
/// handed out, as Linux keeps it for the swap header.
///
/// ```text
///   x86_64                              aarch64 (Linux arch/arm64 pgtable.h)
///   bit  0      PRESENT = 0             bits 0-1    valid, table = 0
///   bit  1      SWAP_MARKER = 1         bits 6-10   swap type (5 bits)
///   bits 2-6    swap type (5 bits)      bit  11     PTE_PRESENT_INVALID = 0
///   bits 7-57   offset (51 bits)        bits 12-61  offset (50 bits)
/// ```
///
/// Five type bits give 32 areas, Linux's `MAX_SWAPFILES` budget.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SwapPte {
    /// Which swap area (0..=31).
    pub swap_type: u8,
    /// Slot index within the area.
    pub offset: u64,
}

#[cfg(not(target_arch = "aarch64"))]
mod layout {
    /// PRESENT; the low two bits are also never 0b10 in a present leaf.
    pub(super) const MUST_BE_CLEAR: u64 = 1 << 0;
    /// Set in a swap entry, clear in an empty leaf.
    pub(super) const MARKER: u64 = 1 << 1;
    pub(super) const TYPE_SHIFT: u64 = 2;
    pub(super) const OFFSET_SHIFT: u64 = 7;
    pub(super) const OFFSET_BITS: u64 = 51;

    /// Whether the leaf `raw` is a swap entry.
    pub(super) const fn is_entry(raw: u64) -> bool {
        raw & MUST_BE_CLEAR == 0 && raw & MARKER != 0
    }
}

#[cfg(target_arch = "aarch64")]
mod layout {
    /// Valid and table bits, and `PTE_PRESENT_INVALID`, which Linux uses for
    /// a `PROT_NONE` leaf.
    pub(super) const MUST_BE_CLEAR: u64 = 0b11 | 1 << 11;
    /// No marker: the offset is never 0.
    pub(super) const MARKER: u64 = 0;
    pub(super) const TYPE_SHIFT: u64 = 6;
    pub(super) const OFFSET_SHIFT: u64 = 12;
    pub(super) const OFFSET_BITS: u64 = 50;

    /// Whether the leaf `raw` is a swap entry: neither valid nor `PROT_NONE`,
    /// and not empty.
    pub(super) const fn is_entry(raw: u64) -> bool {
        raw != 0 && raw & MUST_BE_CLEAR == 0
    }
}

const SWAP_TYPE_BITS: u64 = 5;
const SWAP_TYPE_MASK: u64 = (1 << SWAP_TYPE_BITS) - 1;
const SWAP_OFFSET_MASK: u64 = (1 << layout::OFFSET_BITS) - 1;

impl SwapPte {
    /// Largest offset representable in the PTE encoding.
    pub const MAX_OFFSET: u64 = SWAP_OFFSET_MASK;
    /// Largest swap-type representable in the PTE encoding.
    pub const MAX_TYPE: u8 = SWAP_TYPE_MASK as u8;
    /// Slot 0 of area 0, which no page has: a filler for arrays.
    pub(crate) const ZERO: Self = Self {
        swap_type: 0,
        offset: 0,
    };

    /// Encode into a raw non-present leaf. A field wider than the layout is
    /// cut to it: the slot allocator stays below [`Self::MAX_OFFSET`].
    #[inline]
    pub const fn encode(self) -> u64 {
        let ty = (self.swap_type as u64 & SWAP_TYPE_MASK) << layout::TYPE_SHIFT;
        let off = (self.offset & SWAP_OFFSET_MASK) << layout::OFFSET_SHIFT;
        layout::MARKER | ty | off
    }

    /// Decode a raw leaf: `Some` if it is a swap entry, `None` for a present
    /// one or an empty one.
    #[inline]
    pub const fn decode(raw: u64) -> Option<SwapPte> {
        if !Self::is_swap_pte(raw) {
            return None;
        }
        let swap_type = ((raw >> layout::TYPE_SHIFT) & SWAP_TYPE_MASK) as u8;
        let offset = (raw >> layout::OFFSET_SHIFT) & SWAP_OFFSET_MASK;
        Some(SwapPte { swap_type, offset })
    }

    /// True iff `raw` decodes as a swap entry.
    #[inline]
    pub const fn is_swap_pte(raw: u64) -> bool {
        layout::is_entry(raw)
    }
}

// ── Backend abstraction ────────────────────────────────────────────

/// A swap backing store.
///
/// The backend owns *bytes*: it stashes the contents of one or more
/// 4 KiB pages and answers reads by slot. The primary write path is
/// **batched** (`write_batch`) — the whole design pushes N pages
/// through one call. Scalar `read`/`discard` are compatibility primitives;
/// `read_batch_into`/`discard_batch` let zram or block backends lock/submit
/// once for the vector.
///
/// The kernel (this module) owns *frames* and *page tables*; the
/// backend never touches a PTE or a `PhysFrame`.
pub trait SwapBackend: Send + Sync + 'static {
    /// Backend name (`"zram"`, `"swapfile"`, …) for diagnostics/tests.
    fn name(&self) -> &'static str;

    /// Write a batch of pages to a **contiguous run of slots** in one
    /// operation. `slots` and `pages` are parallel and equal-length;
    /// `slots` is guaranteed contiguous and ascending by the slot
    /// allocator. Each `pages[i]` is the physical frame whose 4 KiB
    /// contents must be preserved under `slots[i]`. The kernel calls this
    /// only after it has unmapped every page and completed the TLB
    /// shootdown, so no CPU stores to them through a user mapping during the
    /// call; the frames stay allocated until it returns.
    ///
    /// On `Err`, the backend must leave *no* slot populated (all-or-
    /// nothing) so the caller can roll the run back cleanly.
    fn write_batch(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError>;

    /// Read one page back into `out`. Used on the fault-in fast path.
    fn read(&self, slot: SwapSlot, out: &mut [u8; ZPAGE_SIZE]) -> Result<(), SwapError>;

    /// Read a contiguous run back in one call. Default = per-slot
    /// `read`; a block-backed impl overrides with one coalesced I/O.
    /// `outs[i]` receives `slots[i]`.
    fn read_batch(
        &self,
        slots: &[SwapSlot],
        outs: &mut [[u8; ZPAGE_SIZE]],
    ) -> Result<(), SwapError> {
        debug_assert_eq!(slots.len(), outs.len());
        for (s, o) in slots.iter().zip(outs.iter_mut()) {
            self.read(*s, o)?;
        }
        Ok(())
    }

    /// Read a slot run directly into a scatter list of physical frames. This
    /// is the primary page-in interface: a block backend can issue one vectored
    /// request and zram can take its index lock once for the complete batch.
    /// The default preserves compatibility for simple backends while keeping
    /// publication transactional: callers do not install any PTE until this
    /// method has returned `Ok(())` for the complete run.
    fn read_batch_into(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
        if slots.len() != pages.len() {
            return Err(SwapError::InvalidBatch);
        }
        for (slot, phys) in slots.iter().zip(pages.iter()) {
            // SAFETY: the batch caller supplies fresh, exclusively-owned
            // frames and does not publish them until the complete read wins.
            let out = unsafe { &mut *phys.kernel_mut_ptr::<[u8; ZPAGE_SIZE]>() };
            self.read(*slot, out)?;
        }
        Ok(())
    }

    /// Release a slot's backing (the page was faulted in or the mapping
    /// was torn down). Idempotent on already-freed slots.
    fn discard(&self, slot: SwapSlot);

    /// Release a complete slot run. Backends should override this when a
    /// single lock acquisition or one storage discard command can cover it.
    fn discard_batch(&self, slots: &[SwapSlot]) {
        for slot in slots {
            self.discard(*slot);
        }
    }

    /// Pages this backend holds in RAM that reclaim can demote to a
    /// slower tier (Linux zswap's shrinker `count_objects`). Zero for a
    /// plain block/zram backend: its pages are already where they belong.
    fn reclaimable_pages(&self) -> usize {
        0
    }

    /// Demote up to `max_pages` RAM-held pages to the slower tier
    /// (Linux zswap's shrinker `scan_objects`); returns pages demoted,
    /// never more than `max_pages`. Slot identity must not change.
    fn shrink(&self, _max_pages: usize) -> usize {
        0
    }
}

/// Compressed-RAM swap backend (zram-like): LZ4 into a global
/// `Zpool`, keyed by slot index.
///
/// `write_batch` compresses + stores each page and records the
/// resulting `ZpoolHandle` under the slot's index; `read` decompresses
/// back into the caller's buffer; `discard` frees the zpool entry. The
/// batch is all-or-nothing: a mid-batch store failure rolls back the
/// zpool handles committed so far before returning `BackendFull`.
#[derive(Debug)]
pub struct ZramBackend {
    inner: IrqSafeSpinLock<ZramInner>,
}

#[derive(Debug)]
struct ZramInner {
    pool: Zpool,
    /// Reused by every page encoded while `inner` is locked. Keeping the
    /// worst-case LZ4 output here avoids an order-1 heap allocation per page.
    encode_scratch: [u8; ZPAGE_COMPRESSED_MAX],
    /// `slot index → live zpool handle`. `None` = slot unpopulated. Page-sized
    /// chunks avoid a multi-megabyte contiguous Vec growth under pressure.
    /// Indices still match `SwapSlot::raw()` exactly.
    handle_chunks: Vec<Vec<Option<ZpoolHandle>>>,
}

const ZRAM_HANDLES_PER_CHUNK: usize = ZPAGE_SIZE / core::mem::size_of::<Option<ZpoolHandle>>();
const _: () = assert!(ZRAM_HANDLES_PER_CHUNK > 0);

impl ZramBackend {
    /// A fresh, empty compressed-RAM backend.
    pub const fn new() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(ZramInner {
                pool: Zpool::new(),
                encode_scratch: [0; ZPAGE_COMPRESSED_MAX],
                handle_chunks: Vec::new(),
            }),
        }
    }
}

impl Default for ZramBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl ZramInner {
    fn store_page(&mut self, page: &[u8; ZPAGE_SIZE]) -> Result<ZpoolHandle, ZpoolError> {
        self.pool.store_with_scratch(page, &mut self.encode_scratch)
    }

    /// Ensure the chunk containing `slot` exists without a large contiguous
    /// allocation. This runs before page compression, so failure leaves the
    /// batch and every existing handle unchanged.
    fn ensure_slot(&mut self, slot: usize) -> Result<(), ZpoolError> {
        let needed = slot / ZRAM_HANDLES_PER_CHUNK + 1;
        if needed <= self.handle_chunks.len() {
            return Ok(());
        }
        self.handle_chunks
            .try_reserve(needed - self.handle_chunks.len())
            .map_err(|_| ZpoolError::OutOfMemory)?;
        while self.handle_chunks.len() < needed {
            let mut chunk = Vec::new();
            chunk
                .try_reserve_exact(ZRAM_HANDLES_PER_CHUNK)
                .map_err(|_| ZpoolError::OutOfMemory)?;
            chunk.resize(ZRAM_HANDLES_PER_CHUNK, None);
            self.handle_chunks.push(chunk);
        }
        Ok(())
    }

    #[inline]
    fn handle(&self, slot: usize) -> Option<ZpoolHandle> {
        self.handle_chunks
            .get(slot / ZRAM_HANDLES_PER_CHUNK)?
            .get(slot % ZRAM_HANDLES_PER_CHUNK)
            .copied()
            .flatten()
    }

    #[inline]
    fn handle_mut(&mut self, slot: usize) -> Option<&mut Option<ZpoolHandle>> {
        self.handle_chunks
            .get_mut(slot / ZRAM_HANDLES_PER_CHUNK)?
            .get_mut(slot % ZRAM_HANDLES_PER_CHUNK)
    }
}

impl SwapBackend for ZramBackend {
    fn name(&self) -> &'static str {
        "zram"
    }

    fn write_batch(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
        debug_assert_eq!(slots.len(), pages.len());
        let mut inner = self.inner.lock();

        if let Some(max_slot) = slots.iter().map(|slot| slot.raw() as usize).max() {
            inner
                .ensure_slot(max_slot)
                .map_err(|_| SwapError::BackendFull)?;
        }

        // Commit each page; on any failure roll back what we stored so
        // the run is all-or-nothing (the SwapBackend contract).
        let mut committed: Vec<(usize, ZpoolHandle)> = Vec::new();
        committed
            .try_reserve_exact(slots.len())
            .map_err(|_| SwapError::BackendFull)?;
        for (slot, phys) in slots.iter().zip(pages.iter()) {
            let idx = slot.raw() as usize;
            // Read the 4 KiB frame contents through the kernel's RAM
            // window (identity on x86_64; direct-map offset for high
            // frames). The caller has already unmapped the frame and
            // retired its translations, and frees it only after this
            // write returns.
            let src = phys.kernel_ptr::<u8>();
            // SAFETY: `phys` is a live, exclusively-borrowed 4 KiB frame
            // for the duration of this batched write; `kernel_ptr`
            // yields a mapping valid for a 4 KiB read.
            let page: &[u8; ZPAGE_SIZE] = unsafe { &*(src as *const [u8; ZPAGE_SIZE]) };
            match inner.store_page(page) {
                Ok(h) => committed.push((idx, h)),
                Err(_) => {
                    // Roll back: free every handle stored this batch.
                    for (_, h) in committed.drain(..) {
                        inner.pool.free(h);
                    }
                    return Err(SwapError::BackendFull);
                }
            }
        }
        // All stores succeeded — publish the handles.
        for (idx, h) in committed {
            // A live handle already here would be a double-write to the
            // same slot — free it first to avoid leaking the old copy.
            let old = inner
                .handle_mut(idx)
                .expect("preallocated zram handle slot disappeared")
                .replace(h);
            if let Some(old) = old {
                inner.pool.free(old);
            }
        }
        Ok(())
    }

    fn read(&self, slot: SwapSlot, out: &mut [u8; ZPAGE_SIZE]) -> Result<(), SwapError> {
        let inner = self.inner.lock();
        let idx = slot.raw() as usize;
        let handle = inner.handle(idx).ok_or(SwapError::SlotNotFound)?;
        inner
            .pool
            .load(handle, out)
            .map_err(|_| SwapError::SlotNotFound)
    }

    fn read_batch_into(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
        if slots.len() != pages.len() {
            return Err(SwapError::InvalidBatch);
        }
        let inner = self.inner.lock();
        for (slot, phys) in slots.iter().zip(pages.iter()) {
            let handle = inner
                .handle(slot.raw() as usize)
                .ok_or(SwapError::SlotNotFound)?;
            // SAFETY: the swap-in batch owns each fresh destination frame
            // exclusively until every backend read succeeds.
            let out = unsafe { &mut *phys.kernel_mut_ptr::<[u8; ZPAGE_SIZE]>() };
            inner
                .pool
                .load(handle, out)
                .map_err(|_| SwapError::SlotNotFound)?;
        }
        Ok(())
    }

    fn discard(&self, slot: SwapSlot) {
        let mut inner = self.inner.lock();
        let idx = slot.raw() as usize;
        if let Some(slot_mut) = inner.handle_mut(idx) {
            if let Some(h) = slot_mut.take() {
                inner.pool.free(h);
            }
        }
    }

    fn discard_batch(&self, slots: &[SwapSlot]) {
        let mut inner = self.inner.lock();
        for slot in slots {
            if let Some(slot_mut) = inner.handle_mut(slot.raw() as usize) {
                if let Some(handle) = slot_mut.take() {
                    inner.pool.free(handle);
                }
            }
        }
    }
}

// ── Swap slots ─────────────────────────────────────────────────────

/// What is known of one slot: the count of the swap map, the folio of the swap
/// table and the id of `swap_cgroup` in Linux.
///
/// A slot is taken up for a page that is about to leave memory and given up
/// when no leaf names it any more. While the page is in memory too, the record
/// has its frame and a reference to it: the swap cache. A slot that nothing
/// names has a page only while that is being read or written.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct SlotRecord {
    /// Leaves that name the slot, one when the page goes and one more for each
    /// address space that fork copies the leaf to (`swap_dup_entry_direct`).
    owners: u32,
    /// The memory cgroup that is charged for the slot (`lookup_swap_cgroup_id`).
    memcg: MemcgId,
    /// The frame of the page in memory, 0 without, and the bits below.
    page: u64,
}

impl SlotRecord {
    const FREE: Self = Self {
        owners: 0,
        memcg: 0,
        page: 0,
    };
    /// The slot is somebody's.
    const IN_USE: u64 = 1 << 0;
    /// The page is being read. Who set this has the page to itself: Linux has
    /// the folio locked and not up to date.
    const READING: u64 = 1 << 1;
    /// The page is being written (`folio_test_writeback`).
    const WRITING: u64 = 1 << 2;
    /// The slot does not have the page's contents yet (`folio_test_dirty`).
    const DIRTY: u64 = 1 << 3;
    const STATE: u64 = ZPAGE_SIZE as u64 - 1;

    const fn is(self, state: u64) -> bool {
        self.page & state != 0
    }

    const fn frame(self) -> Option<PhysAddr> {
        match self.page & !Self::STATE {
            0 => None,
            frame => Some(PhysAddr::new(frame)),
        }
    }

    /// The page is in memory and neither read nor written, so it can go.
    const fn idle_frame(self) -> Option<PhysAddr> {
        if self.is(Self::READING | Self::WRITING) {
            None
        } else {
            self.frame()
        }
    }
}

/// The first slot of an area that a page can have. Linux keeps slot 0 for the
/// swap header, and the aarch64 layout of a swap entry needs it never to be
/// used.
const FIRST_SLOT: u64 = 1;

/// Slots in one [`SlotChunk`], whose records take up one page.
const SLOTS_PER_CHUNK: usize = ZPAGE_SIZE / core::mem::size_of::<SlotRecord>();
const _: () = assert!(core::mem::size_of::<SlotRecord>() == 16);

/// The records of neighbouring slots (Linux `swap_cluster_info`).
#[derive(Debug)]
struct SlotChunk {
    records: Vec<SlotRecord>,
    /// Slots in use.
    used: usize,
    /// Slots whose page is in memory.
    cached: usize,
}

/// Hands out **contiguous runs** of slots and keeps their records.
///
/// Slots are a linear index space `[FIRST_SLOT, high_water)`; those above are
/// free and have no record yet. A run is found by a first-fit scan that passes over full
/// chunks. The records are there before a slot is handed out, so that fork and
/// teardown allocate nothing.
#[derive(Debug)]
struct SlotAllocator {
    /// Hard capacity in slots (`None` = unbounded legacy area). A
    /// bounded area reports full exactly like a Linux swap area of
    /// that size, so priority fill and OOM see a real limit.
    capacity: Option<u64>,
    high_water: u64,
    /// No slot below is free.
    hint: u64,
    used: u64,
    cached: u64,
    chunks: Vec<SlotChunk>,
}

impl SlotAllocator {
    const fn new() -> Self {
        Self {
            capacity: None,
            high_water: FIRST_SLOT,
            hint: FIRST_SLOT,
            used: 0,
            cached: 0,
            chunks: Vec::new(),
        }
    }

    const fn with_capacity(capacity_pages: u64) -> Self {
        Self {
            capacity: Some(capacity_pages),
            high_water: FIRST_SLOT,
            hint: FIRST_SLOT,
            used: 0,
            cached: 0,
            chunks: Vec::new(),
        }
    }

    fn chunk_mut(&mut self, slot: u64) -> Option<(&mut SlotChunk, usize)> {
        let slot = usize::try_from(slot).ok()?;
        self.chunks
            .get_mut(slot / SLOTS_PER_CHUNK)
            .map(|chunk| (chunk, slot % SLOTS_PER_CHUNK))
    }

    /// The record of `slot`, if it is in use.
    fn record(&self, slot: u64) -> Option<SlotRecord> {
        let slot = usize::try_from(slot).ok()?;
        self.chunks
            .get(slot / SLOTS_PER_CHUNK)
            .map(|chunk| chunk.records[slot % SLOTS_PER_CHUNK])
            .filter(|record| record.is(SlotRecord::IN_USE))
    }

    /// Change the record of `slot`, which is in use before and after.
    fn set_record(&mut self, slot: u64, record: SlotRecord) {
        debug_assert!(record.is(SlotRecord::IN_USE));
        let Some((chunk, index)) = self.chunk_mut(slot) else {
            return;
        };
        let was = chunk.records[index].frame().is_some();
        let is = record.frame().is_some();
        chunk.records[index] = record;
        if is && !was {
            chunk.cached += 1;
            self.cached += 1;
        } else if was && !is {
            chunk.cached -= 1;
            self.cached -= 1;
        }
    }

    /// Have records for the slots below `top`.
    fn reserve(&mut self, top: u64) -> Result<(), SwapError> {
        let needed = usize::try_from(top)
            .map_err(|_| SwapError::NoSlots)?
            .div_ceil(SLOTS_PER_CHUNK);
        if needed <= self.chunks.len() {
            return Ok(());
        }
        self.chunks
            .try_reserve(needed - self.chunks.len())
            .map_err(|_| SwapError::NoSlots)?;
        while self.chunks.len() < needed {
            let mut records = Vec::new();
            records
                .try_reserve_exact(SLOTS_PER_CHUNK)
                .map_err(|_| SwapError::NoSlots)?;
            records.resize(SLOTS_PER_CHUNK, SlotRecord::FREE);
            self.chunks.push(SlotChunk {
                records,
                used: 0,
                cached: 0,
            });
        }
        Ok(())
    }

    /// Take a contiguous run of `n` free slots up and return the first.
    fn alloc_run(&mut self, n: usize) -> Result<u64, SwapError> {
        let mut run = 0u64;
        let mut slot = self.hint;
        while slot < self.high_water && run < n as u64 {
            let chunk = &self.chunks[slot as usize / SLOTS_PER_CHUNK];
            let index = slot as usize % SLOTS_PER_CHUNK;
            if index == 0 && chunk.used == SLOTS_PER_CHUNK {
                run = 0;
                slot += SLOTS_PER_CHUNK as u64;
                continue;
            }
            run = if chunk.records[index].is(SlotRecord::IN_USE) {
                0
            } else {
                run + 1
            };
            slot += 1;
        }
        // A run at the end goes on into the slots without a record.
        let slot = slot.min(self.high_water);
        let base = slot - run;
        let top = base.checked_add(n as u64).ok_or(SwapError::NoSlots)?;
        if top > SwapPte::MAX_OFFSET
            || self
                .capacity
                .is_some_and(|capacity| top - FIRST_SLOT > capacity)
        {
            return Err(SwapError::NoSlots);
        }
        self.reserve(top)?;
        self.high_water = self.high_water.max(top);
        if base == self.hint {
            self.hint = top;
        }
        for slot in base..top {
            if let Some((chunk, index)) = self.chunk_mut(slot) {
                chunk.records[index].page = SlotRecord::IN_USE;
                chunk.used += 1;
            }
        }
        self.used += n as u64;
        Ok(base)
    }

    /// Give a slot up that nothing names and whose page is not in memory.
    /// Returns the memory cgroup charged for it. Nothing happens to a free one.
    fn free_slot(&mut self, slot: u64) -> Option<MemcgId> {
        let record = self.record(slot)?;
        debug_assert!(record.owners == 0 && record.frame().is_none());
        let (chunk, index) = self.chunk_mut(slot)?;
        chunk.records[index] = SlotRecord::FREE;
        chunk.used -= 1;
        self.used -= 1;
        self.hint = self.hint.min(slot);
        Some(record.memcg)
    }

    /// The slots ever handed out, and how many of them are free.
    fn stats(&self) -> (u64, usize) {
        (
            self.high_water - FIRST_SLOT,
            (self.high_water - FIRST_SLOT - self.used) as usize,
        )
    }
}

// ── Global swap state ──────────────────────────────────────────────

/// Maximum number of swap areas, bounded by the 5-bit `swap_type` PTE field
/// (mirrors Linux's `MAX_SWAPFILES`-class budget).
pub const MAX_SWAP_AREAS: usize = SwapPte::MAX_TYPE as usize + 1;

/// Memory-hierarchy tier of a swap area, fastest first. Priority
/// (Linux `swapon -p`) still decides fill order; the tier names
/// *what kind* of storage it is so demotion/promotion policy and
/// diagnostics can reason about the hierarchy (DRAM-compressed,
/// NVMe, SATA, remote/CXL memory) instead of guessing from priority.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SwapTier {
    /// Compressed RAM (zram/zswap front tier).
    CompressedRam,
    /// Fast block storage (NVMe-class).
    FastBlock,
    /// Ordinary block storage.
    Block,
    /// Slow block storage (SATA/HDD-class).
    SlowBlock,
    /// Remote memory (CXL / far NUMA) used as swap.
    RemoteMemory,
}

impl SwapTier {
    /// Hierarchy rank: lower is faster/closer.
    pub const fn rank(self) -> u8 {
        match self {
            SwapTier::CompressedRam => 0,
            SwapTier::FastBlock => 1,
            SwapTier::Block => 2,
            SwapTier::SlowBlock => 3,
            SwapTier::RemoteMemory => 4,
        }
    }

    /// Stable name for `/proc/swaps`-style diagnostics.
    pub const fn name(self) -> &'static str {
        match self {
            SwapTier::CompressedRam => "compressed-ram",
            SwapTier::FastBlock => "fast-block",
            SwapTier::Block => "block",
            SwapTier::SlowBlock => "slow-block",
            SwapTier::RemoteMemory => "remote-memory",
        }
    }
}

/// Snapshot of one swap area: the `/proc/swaps` row shape plus tier.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SwapAreaDesc {
    pub swap_type: u8,
    pub tier: SwapTier,
    pub priority: i32,
    /// `None` = unbounded legacy area.
    pub capacity_pages: Option<u64>,
    pub resident: u64,
    pub pages_out: u64,
    pub pages_in: u64,
    /// Pages that tier moves ([`move_swap_batch`]) brought into this area.
    pub pages_moved_in: u64,
}

/// One swap area: a backing store, its own slot allocator, a priority, and
/// per-area counters. Higher `priority` is preferred by the swap-out allocator
/// (Linux `swapon -p`); an area's index is the `swap_type` stamped into its
/// pages' PTEs.
struct SwapArea {
    backend: Arc<dyn SwapBackend>,
    tier: SwapTier,
    slots: SlotAllocator,
    priority: i32,
    /// Total pages ever written, for `swap_stats`.
    pages_out: u64,
    /// Total pages ever read back, for `swap_stats`.
    pages_in: u64,
    /// Total pages tier moves brought in, for `swap_stats`.
    pages_moved_in: u64,
}

impl SwapArea {
    fn new(backend: Arc<dyn SwapBackend>, priority: i32) -> Self {
        Self::tiered(backend, priority, SwapTier::CompressedRam, None)
    }

    fn tiered(
        backend: Arc<dyn SwapBackend>,
        priority: i32,
        tier: SwapTier,
        capacity_pages: Option<u64>,
    ) -> Self {
        Self {
            backend,
            tier,
            slots: match capacity_pages {
                Some(capacity) => SlotAllocator::with_capacity(capacity),
                None => SlotAllocator::new(),
            },
            priority,
            pages_out: 0,
            pages_in: 0,
            pages_moved_in: 0,
        }
    }
}

/// The kernel-wide swap configuration: up to [`MAX_SWAP_AREAS`] prioritized
/// areas indexed by `swap_type`.
struct SwapAreas {
    areas: [Option<SwapArea>; MAX_SWAP_AREAS],
    /// Where [`shrink_swap_cache`] goes on.
    shrink_at: SwapPte,
}

impl SwapAreas {
    const fn new() -> Self {
        Self {
            areas: [const { None }; MAX_SWAP_AREAS],
            shrink_at: SwapPte {
                swap_type: 0,
                offset: 0,
            },
        }
    }

    /// True once any area has a backend.
    fn any_installed(&self) -> bool {
        self.areas.iter().any(|a| a.is_some())
    }

    /// Allocate a run of `n` slots from the highest-priority area that can
    /// satisfy it (ties broken by lowest index — Linux fills equal-priority
    /// areas low-index first), and return the first.
    fn alloc_run_by_priority(&mut self, n: usize) -> Result<SwapPte, SwapError> {
        let mut tried = [false; MAX_SWAP_AREAS];
        loop {
            // Pick the highest-priority not-yet-tried installed area.
            let mut best: Option<(usize, i32)> = None;
            for (i, slot) in self.areas.iter().enumerate() {
                let Some(area) = slot.as_ref().filter(|_| !tried[i]) else {
                    continue;
                };
                // Lower index already wins ties, so only a strictly higher
                // priority replaces the incumbent.
                if best.is_none_or(|(_, priority)| area.priority > priority) {
                    best = Some((i, area.priority));
                }
            }
            let Some((i, _)) = best else {
                // No installed area (or every one is full).
                return Err(SwapError::NoSlots);
            };
            tried[i] = true;
            let area = self.areas[i].as_mut();
            if let Some(Ok(base)) = area.map(|area| area.slots.alloc_run(n)) {
                return Ok(SwapPte {
                    swap_type: i as u8,
                    offset: base,
                });
            }
        }
    }

    fn area_mut(&mut self, ty: u8) -> Option<&mut SwapArea> {
        self.areas.get_mut(ty as usize).and_then(|a| a.as_mut())
    }

    fn record(&self, entry: SwapPte) -> Option<SlotRecord> {
        self.areas
            .get(entry.swap_type as usize)?
            .as_ref()?
            .slots
            .record(entry.offset)
    }

    fn set_record(&mut self, entry: SwapPte, record: SlotRecord) {
        if let Some(area) = self.area_mut(entry.swap_type) {
            area.slots.set_record(entry.offset, record);
        }
    }

    /// Take the page out of the swap cache, with the cache's reference to it
    /// (`swap_cache_del_folio`). `record` is the slot's without the page.
    fn forget_page(&mut self, entry: SwapPte, mut record: SlotRecord) -> Option<PhysAddr> {
        let frame = record.frame()?;
        crate::page_flags::set_swap_entry(frame, None);
        record.page = SlotRecord::IN_USE;
        self.set_record(entry, record);
        Some(frame)
    }
}

static SWAP: IrqSafeSpinLock<SwapAreas> = IrqSafeSpinLock::new(SwapAreas::new());

/// Snapshot of swap counters for `/proc`-style diagnostics + tests.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SwapStats {
    /// Slots in use, whether their page is in memory too or not.
    pub resident: u64,
    /// Pages that are in memory and have a slot (`SwapCached`).
    pub cached: u64,
    /// Slots ever handed out (high-water mark of the allocator).
    pub slots_high_water: u64,
    /// Slots below that mark that are free.
    pub slots_free: usize,
    /// Total pages written since boot.
    pub pages_out: u64,
    /// Total pages read back since boot.
    pub pages_in: u64,
    /// Total pages moved between areas since boot, without being read back.
    pub pages_moved: u64,
    /// Sum of bounded areas' capacities; `None` if any area is
    /// unbounded (total swap size is then not a finite number).
    pub capacity_pages: Option<u64>,
    /// Configured batch size at snapshot time.
    pub batch_pages: usize,
}

/// Snapshot installed backends without allocating (fixed array of `Arc`
/// clones), so the shrinker callbacks stay usable under memory pressure.
fn backend_snapshot() -> [Option<Arc<dyn SwapBackend>>; MAX_SWAP_AREAS] {
    let swap = SWAP.lock();
    let mut out: [Option<Arc<dyn SwapBackend>>; MAX_SWAP_AREAS] = [const { None }; MAX_SWAP_AREAS];
    for (dst, area) in out.iter_mut().zip(swap.areas.iter()) {
        if let Some(area) = area {
            *dst = Some(area.backend.clone());
        }
    }
    out
}

fn swap_shrinker_count(_ctx: &crate::reclaim::ReclaimCtx) -> usize {
    backend_snapshot()
        .iter()
        .flatten()
        .map(|b| b.reclaimable_pages())
        .fold(0usize, usize::saturating_add)
}

fn swap_shrinker_scan(_ctx: &crate::reclaim::ReclaimCtx, max_pages: usize) -> usize {
    let mut demoted = 0usize;
    for backend in backend_snapshot().iter().flatten() {
        if demoted >= max_pages {
            break;
        }
        demoted = demoted.saturating_add(backend.shrink(max_pages - demoted));
    }
    demoted.min(max_pages)
}

/// Register the swap-cache shrinker with reclaim (Linux registers
/// zswap's shrinker at init). Idempotent by name in the registry, so
/// every area-install path may call it. This is what lets kswapd /
/// direct reclaim demote zswap's compressed pool to the block tier
/// under pressure instead of only at the accept threshold.
fn ensure_swap_shrinker() {
    crate::reclaim::register_shrinker(crate::reclaim::Shrinker {
        name: "zswap",
        count: swap_shrinker_count,
        scan: swap_shrinker_scan,
    });
}

/// Install the primary swap area (`swap_type` 0) at priority 0, replacing any
/// prior area 0 (whose live slots become unrecoverable, so only swap at
/// well-defined boundaries — boot / test setup). Additional prioritized areas
/// are added with [`add_swap_area`].
pub fn install_backend<B: SwapBackend>(backend: B) {
    let area = SwapArea::new(Arc::new(backend), 0);
    let old = SWAP.lock().areas[0].replace(area);
    drop(old);
    ensure_swap_shrinker();
}

/// Register an additional prioritized swap area, returning its `swap_type` id,
/// or `None` if all [`MAX_SWAP_AREAS`] slots are occupied. Higher `priority` is
/// preferred by the swap-out allocator (Linux `swapon -p`), so a fast area fills
/// before a slower one.
pub fn add_swap_area<B: SwapBackend>(backend: B, priority: i32) -> Option<u8> {
    let area = SwapArea::new(Arc::new(backend), priority);
    let installed = {
        let mut swap = SWAP.lock();
        let free = swap.areas.iter().position(|area| area.is_none());
        if let Some(free) = free {
            swap.areas[free] = Some(area);
        }
        free.map(|free| free as u8)
    };
    if installed.is_some() {
        ensure_swap_shrinker();
    }
    installed
}

/// Register a tier-labelled, capacity-bounded swap area. This is the
/// form `swapon(2)` will use: the area fills by priority and reports
/// full at `capacity_pages`.
pub fn add_swap_area_tiered<B: SwapBackend>(
    backend: B,
    priority: i32,
    tier: SwapTier,
    capacity_pages: u64,
) -> Option<u8> {
    let area = SwapArea::tiered(Arc::new(backend), priority, tier, Some(capacity_pages));
    let installed = {
        let mut swap = SWAP.lock();
        let free = swap.areas.iter().position(|area| area.is_none());
        if let Some(free) = free {
            swap.areas[free] = Some(area);
        }
        free.map(|free| free as u8)
    };
    if installed.is_some() {
        ensure_swap_shrinker();
    }
    installed
}

/// Snapshot every installed area, lowest `swap_type` first.
pub fn swap_area_descs() -> Vec<SwapAreaDesc> {
    let swap = SWAP.lock();
    let mut descs = Vec::new();
    for (i, area) in swap.areas.iter().enumerate() {
        if let Some(area) = area {
            descs.push(SwapAreaDesc {
                swap_type: i as u8,
                tier: area.tier,
                priority: area.priority,
                capacity_pages: area.slots.capacity,
                resident: area.slots.used,
                pages_out: area.pages_out,
                pages_in: area.pages_in,
                pages_moved_in: area.pages_moved_in,
            });
        }
    }
    descs
}

/// Explicitly install the default compressed-RAM backend as the primary area
/// if no area is set yet. The pageout path does not call this implicitly:
/// matching Linux, a boot with no configured swap area remains swapless and
/// sustained pressure proceeds to the OOM policy. Idempotent.
pub fn install_default_if_unset() {
    let area = SwapArea::new(Arc::new(ZramBackend::new()), 0);
    {
        let mut swap = SWAP.lock();
        if !swap.any_installed() {
            swap.areas[0] = Some(area);
        }
    }
    ensure_swap_shrinker();
}

/// Name of the lowest-indexed installed area's backend, or `None` if no area is
/// installed.
pub fn backend_name() -> Option<&'static str> {
    SWAP.lock()
        .areas
        .iter()
        .flatten()
        .next()
        .map(|a| a.backend.name())
}

/// Swap counter snapshot, aggregated across every installed area.
pub fn swap_stats() -> SwapStats {
    let swap = SWAP.lock();
    let mut stats = SwapStats {
        batch_pages: swap_batch_pages(),
        ..SwapStats::default()
    };
    let mut capacity: Option<u64> = Some(0);
    for area in swap.areas.iter().flatten() {
        let (high_water, free) = area.slots.stats();
        stats.resident += area.slots.used;
        stats.cached += area.slots.cached;
        stats.slots_high_water += high_water;
        stats.slots_free += free;
        stats.pages_out += area.pages_out;
        stats.pages_in += area.pages_in;
        stats.pages_moved += area.pages_moved_in;
        capacity = match (capacity, area.slots.capacity) {
            (Some(total), Some(area_capacity)) => Some(total + area_capacity),
            _ => None,
        };
    }
    stats.capacity_pages = capacity;
    stats
}

// ── Slots and their owners ─────────────────────────────────────────

/// Entries that one step of the loops below handles. They need no more memory
/// than this much stack, for they run when there is none left.
const ENTRY_WINDOW: usize = 64;

/// Take a slot up for each of as many pages as there are `memcgs`, which are
/// the memory cgroups that the pages are charged to and the slots will be
/// (`folio_alloc_swap`, `__mem_cgroup_try_charge_swap`). A page whose cgroup is
/// at its `memory.swap.max` gets none. The slots are one run.
pub(crate) fn alloc_slots(memcgs: &[MemcgId]) -> Result<Vec<Option<SwapPte>>, SwapError> {
    let mut charged: Vec<Option<MemcgId>> = Vec::new();
    let mut entries = Vec::new();
    if charged.try_reserve_exact(memcgs.len()).is_err()
        || entries.try_reserve_exact(memcgs.len()).is_err()
    {
        return Err(SwapError::NoSlots);
    }
    charged.extend(memcgs.iter().map(|&memcg| charge_swap(memcg)));
    let wanted = charged.iter().flatten().count();
    if wanted == 0 {
        return Err(SwapError::SwapLimit);
    }
    let mut swap = SWAP.lock();
    let mut next = match swap.alloc_run_by_priority(wanted) {
        Ok(first) => first,
        Err(error) => {
            drop(swap);
            for &memcg in charged.iter().flatten() {
                uncharge_swap(memcg);
            }
            return Err(error);
        }
    };
    for memcg in charged {
        entries.push(memcg.map(|memcg| {
            let entry = next;
            next.offset += 1;
            swap.set_record(
                entry,
                SlotRecord {
                    memcg,
                    page: SlotRecord::IN_USE,
                    ..SlotRecord::FREE
                },
            );
            entry
        }));
    }
    Ok(entries)
}

/// Charge a slot for a page charged to `memcg`: `Some` with the cgroup that the
/// slot records, or `None` if a `memory.swap.max` refuses.
fn charge_swap(memcg: MemcgId) -> Option<MemcgId> {
    #[cfg(feature = "cgroup")]
    {
        crate::cgroup_charge::charge_swap(memcg, ZPAGE_SIZE as u64)
    }
    #[cfg(not(feature = "cgroup"))]
    {
        let _ = memcg;
        Some(0)
    }
}

/// Return the charge of a slot that is given up.
fn uncharge_swap(memcg: MemcgId) {
    #[cfg(feature = "cgroup")]
    crate::cgroup_charge::uncharge_swap(memcg, ZPAGE_SIZE as u64);
    #[cfg(not(feature = "cgroup"))]
    let _ = memcg;
}

/// Give slots up that no leaf names and whose page is not in memory, with what
/// the backend has for them. Sorts `entries` and allocates nothing.
pub(crate) fn free_slots(entries: &mut [SwapPte]) {
    release_slots(entries, true);
}

/// [`free_slots`], and `uncharge` says whether the memory cgroups of the slots
/// get their charges back. Not so for a slot that a tier move gave its charge
/// away from ([`end_tier_move`]), or one that never had one.
fn release_slots(entries: &mut [SwapPte], uncharge: bool) {
    entries.sort_unstable_by_key(|entry| (entry.swap_type, entry.offset));
    for area in entries.chunk_by(|a, b| a.swap_type == b.swap_type) {
        let ty = area[0].swap_type;
        for window in area.chunks(ENTRY_WINDOW) {
            let mut slots = [SwapSlot::NONE; ENTRY_WINDOW];
            let slots = &mut slots[..window.len()];
            for (slot, entry) in slots.iter_mut().zip(window) {
                *slot = SwapSlot(entry.offset);
            }
            let Some(backend) = backend_of(ty) else {
                continue;
            };
            // Nobody can take a slot up before it is free below, so the
            // backend needs no lock.
            backend.discard_batch(slots);
            let mut memcgs = [0; ENTRY_WINDOW];
            {
                let mut swap = SWAP.lock();
                let Some(area) = swap.area_mut(ty) else {
                    continue;
                };
                for (memcg, slot) in memcgs.iter_mut().zip(slots.iter()) {
                    *memcg = area.slots.free_slot(slot.raw()).unwrap_or(0);
                }
            }
            if uncharge {
                for memcg in &memcgs[..window.len()] {
                    uncharge_swap(*memcg);
                }
            }
        }
    }
}

fn backend_of(ty: u8) -> Option<Arc<dyn SwapBackend>> {
    SWAP.lock().area_mut(ty).map(|area| area.backend.clone())
}

/// How many leaves name the slot of `entry` (Linux `swp_swapcount`).
pub(crate) fn swap_owners(entry: SwapPte) -> u32 {
    SWAP.lock().record(entry).map_or(0, |record| record.owners)
}

/// Give the slot of each entry one more owner, for a copy of the leaf in
/// another address space (Linux `swap_dup_entry_direct`). All or none.
pub(crate) fn swap_duplicate(entries: &[SwapPte]) -> Result<(), SwapError> {
    let mut swap = SWAP.lock();
    for (index, &entry) in entries.iter().enumerate() {
        let more = swap
            .record(entry)
            .filter(|record| record.owners != 0 && record.owners != u32::MAX);
        let Some(mut record) = more else {
            for &entry in &entries[..index] {
                if let Some(mut record) = swap.record(entry) {
                    record.owners -= 1;
                    swap.set_record(entry, record);
                }
            }
            return Err(SwapError::SlotNotFound);
        };
        record.owners += 1;
        swap.set_record(entry, record);
    }
    Ok(())
}

/// The leaves that held `entries` are gone (`swap_put_entries_direct`). A slot
/// without any left is given up, and so is its page in memory, as far as the
/// swap cache has it. One that is being read or written goes when that is over.
///
/// Changes the order of `entries` and allocates nothing. No lock may be held
/// that is not above the frame allocator's.
pub(crate) fn swap_put_entries(entries: &mut [SwapPte]) {
    for window in entries.chunks_mut(ENTRY_WINDOW) {
        let mut pages = [None; ENTRY_WINDOW];
        let mut unused = 0;
        {
            let mut swap = SWAP.lock();
            for index in 0..window.len() {
                let entry = window[index];
                let Some(mut record) = swap.record(entry).filter(|record| record.owners != 0)
                else {
                    continue;
                };
                record.owners -= 1;
                swap.set_record(entry, record);
                if record.owners != 0 {
                    continue;
                }
                if record.frame().is_some() {
                    if record.idle_frame().is_none() {
                        continue;
                    }
                    pages[unused] = swap.forget_page(entry, record);
                }
                window[unused] = entry;
                unused += 1;
            }
        }
        free_slots(&mut window[..unused]);
        for page in pages.into_iter().flatten() {
            crate::frame::free_frame(crate::frame::PhysFrame::new(page));
        }
    }
}

// ── The swap cache ─────────────────────────────────────────────────
//
// A page is in the swap cache while it has a slot and a frame: from the moment
// its first leaf becomes a swap entry until it is written and nobody maps it,
// and again from the read that brings it back until no swap entry is left. All
// leaves of the page meet here. A fault finds the page while it is on its way
// out, two processes that share it since fork get the same frame back, and
// reclaim can take the leaves of a shared page one after the other.

/// The slot of `frame`, whose leaf is about to become a swap entry, with one
/// more owner for that entry (`try_to_unmap_one`). A frame that is in the swap
/// cache already has its slot there. Else it goes into the cache with `fresh`,
/// a slot of [`alloc_slots`], and with a reference of the cache's own
/// (`swap_cache_add_folio`); the second value says so. `None` if neither.
///
/// The mapping drops its own reference once no CPU has a translation of its
/// leaf any more, so the page cannot go before that. `dirty` says that the leaf
/// let a store through which the slot may not have (`folio_mark_dirty`); a
/// fresh slot has nothing yet. Called with the region lock of the mapping held.
pub(crate) fn add_to_swap_cache(
    frame: PhysAddr,
    fresh: Option<SwapPte>,
    dirty: bool,
) -> Option<(SwapPte, bool)> {
    let mut swap = SWAP.lock();
    if let Some(entry) = crate::page_flags::swap_entry(frame) {
        let mut record = swap
            .record(entry)
            .filter(|record| record.frame() == Some(frame) && record.owners != u32::MAX)?;
        record.owners += 1;
        if dirty {
            record.page |= SlotRecord::DIRTY;
        }
        swap.set_record(entry, record);
        return Some((entry, false));
    }
    let entry = fresh?;
    let mut record = swap.record(entry)?;
    debug_assert!(record.owners == 0 && record.frame().is_none());
    record.owners = 1;
    // `folio_alloc_swap` is followed by `folio_mark_dirty`.
    record.page = frame.raw() | SlotRecord::IN_USE | SlotRecord::DIRTY;
    swap.set_record(entry, record);
    crate::page_flags::set_swap_entry(frame, Some(entry));
    crate::frame::cow::inc_ref(frame);
    Some((entry, true))
}

/// Take back an [`add_to_swap_cache`] whose leaf could not be stored. With
/// `fresh` the frame leaves the cache again, and the slot is the caller's to
/// free; else the slot has the owner fewer that it got.
pub(crate) fn undo_add_to_swap_cache(entry: SwapPte, fresh: bool) {
    if !fresh {
        swap_put_entries(&mut [entry]);
        return;
    }
    let page = {
        let mut swap = SWAP.lock();
        let Some(mut record) = swap.record(entry) else {
            return;
        };
        record.owners = 0;
        swap.forget_page(entry, record)
    };
    if let Some(page) = page {
        crate::frame::free_frame(crate::frame::PhysFrame::new(page));
    }
}

/// Whether `frame` has a slot, and with it a reference that is no mapping's.
pub(crate) fn in_swap_cache(frame: PhysAddr) -> bool {
    crate::page_flags::swap_entry(frame).is_some()
}

/// What a fault on a swap entry finds (`swap_cache_get_folio`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum SwapLookup {
    /// The page is in memory, in this frame.
    Cached(PhysAddr),
    /// The page is being read. [`wait_for_read`] waits for it.
    Reading,
    /// The page is in its slot only. It is charged to this memory cgroup when it
    /// comes back.
    Absent(MemcgId),
    /// The slot is not in use: the leaf has changed.
    Gone,
}

pub(crate) fn lookup(entry: SwapPte) -> SwapLookup {
    let Some(record) = SWAP.lock().record(entry) else {
        return SwapLookup::Gone;
    };
    match record.frame() {
        _ if record.owners == 0 => SwapLookup::Gone,
        Some(_) if record.is(SlotRecord::READING) => SwapLookup::Reading,
        Some(frame) => SwapLookup::Cached(frame),
        None => SwapLookup::Absent(record.memcg),
    }
}

/// Make `frame` the page of `entry`, to be read into by the caller, unless it
/// has one by now (`swap_cache_alloc_folio`). The reference to it is the
/// cache's then, and the caller owes an [`end_read`].
pub(crate) fn begin_read(entry: SwapPte, frame: PhysAddr) -> bool {
    let mut swap = SWAP.lock();
    let Some(mut record) = swap
        .record(entry)
        .filter(|record| record.owners != 0 && record.frame().is_none())
    else {
        return false;
    };
    record.page = frame.raw() | SlotRecord::IN_USE | SlotRecord::READING;
    swap.set_record(entry, record);
    crate::page_flags::set_swap_entry(frame, Some(entry));
    true
}

/// Read the pages of `reads`, for which [`begin_read`] was true, in one request
/// for each area. All or none.
pub(crate) fn read_pages(reads: &[(SwapPte, PhysAddr)]) -> Result<(), SwapError> {
    read_by_area(reads, true)
}

/// [`read_pages`]; `count` says whether the pages count as read back
/// (`pages_in`), which those that a tier move reads do not.
fn read_by_area(reads: &[(SwapPte, PhysAddr)], count: bool) -> Result<(), SwapError> {
    let mut handled = [false; MAX_SWAP_AREAS];
    for (first, _) in reads {
        let ty = first.swap_type;
        if core::mem::replace(&mut handled[ty as usize], true) {
            continue;
        }
        let of_area = || reads.iter().filter(|(entry, _)| entry.swap_type == ty);
        let slots: Vec<SwapSlot> = of_area().map(|(entry, _)| SwapSlot(entry.offset)).collect();
        let pages: Vec<PhysAddr> = of_area().map(|(_, page)| *page).collect();
        backend_of(ty)
            .ok_or(SwapError::SlotNotFound)?
            .read_batch_into(&slots, &pages)?;
        if let Some(area) = SWAP.lock().area_mut(ty).filter(|_| count) {
            area.pages_in += slots.len() as u64;
        }
    }
    Ok(())
}

/// The read of `reads` is over, and the caller has mapped what it wanted to
/// (`folio_unlock`). A page that could not be read, or whose slot nothing names
/// any more, leaves the cache.
pub(crate) fn end_read(reads: &[(SwapPte, PhysAddr)], read: bool) {
    for window in reads.chunks(ENTRY_WINDOW) {
        let mut pages = [None; ENTRY_WINDOW];
        let mut unused = [SwapPte::ZERO; ENTRY_WINDOW];
        let mut count = 0;
        {
            let mut swap = SWAP.lock();
            for (index, &(entry, frame)) in window.iter().enumerate() {
                // Whoever mapped the page as the last one took it along.
                let Some(mut record) = swap
                    .record(entry)
                    .filter(|record| record.frame() == Some(frame))
                else {
                    continue;
                };
                record.page &= !SlotRecord::READING;
                swap.set_record(entry, record);
                if !read || record.owners == 0 {
                    pages[index] = swap.forget_page(entry, record);
                }
                if record.owners == 0 {
                    unused[count] = entry;
                    count += 1;
                }
            }
        }
        for &(entry, _) in window {
            crate::address_space::notify_swap_read(entry);
        }
        free_slots(&mut unused[..count]);
        for page in pages.into_iter().flatten() {
            crate::frame::free_frame(crate::frame::PhysFrame::new(page));
        }
    }
}

/// Whether the page of `entry` is being read. The answer holds while `register`
/// runs, so [`end_read`] comes after it.
pub(crate) fn while_reading(entry: SwapPte, register: impl FnOnce()) -> bool {
    let swap = SWAP.lock();
    let reading = swap
        .record(entry)
        .is_some_and(|record| record.is(SlotRecord::READING));
    if reading {
        register();
    }
    reading
}

/// A page that a leaf takes from the swap cache.
#[derive(Copy, Clone, Debug)]
pub(crate) struct TakenPage {
    /// The frame, with a reference for the leaf.
    pub(crate) frame: PhysAddr,
    /// No swap entry is left: the slot is to go, and the page is dirty for the
    /// mapping that has it now (`folio_free_swap` sets it dirty).
    pub(crate) last: bool,
    /// The page left the cache, and the slot is the caller's to give up
    /// ([`free_slots`]) once the region lock is dropped. Not so while the page
    /// is written: the write gives the slot up when it ends.
    pub(crate) free_slot: bool,
}

/// Map the page of `entry`: the leaf that names the slot becomes one that maps
/// the returned frame (`do_swap_page`, after it has the folio). `reading` says
/// that it is the caller who reads the page ([`begin_read`]). Called with the
/// region lock of the mapping held.
///
/// The last one has the page to itself, unless others map it: then the cache
/// lets go of it at once, as `folio_free_swap` does when it can. While the page
/// is being written it cannot.
pub(crate) fn take_page(entry: SwapPte, reading: bool) -> Option<TakenPage> {
    let mut swap = SWAP.lock();
    let mut record = swap.record(entry).filter(|record| record.owners != 0)?;
    let frame = record.frame()?;
    if record.is(SlotRecord::READING) && !reading {
        return None;
    }
    record.owners -= 1;
    let last = record.owners == 0;
    if last && !record.is(SlotRecord::WRITING) {
        swap.forget_page(entry, record);
        return Some(TakenPage {
            frame,
            last,
            free_slot: true,
        });
    }
    swap.set_record(entry, record);
    crate::frame::cow::inc_ref(frame);
    Some(TakenPage {
        frame,
        last,
        free_slot: false,
    })
}

/// Let go of every page of `entries` that is in the swap cache and that nobody
/// maps: write it to its slot first if the slot does not have it yet
/// (`pageout`, `__remove_mapping`). Sorts `entries` and returns how many frames
/// were freed, or the error of a write, after which its pages stay in the
/// cache. A later call writes them again.
///
/// The caller has retired every translation that a leaf of these pages had, so
/// nothing stores to one that is being written. A fault that maps one meanwhile
/// gets it write-protected, as [`take_page`] does not let go of it.
pub(crate) fn reclaim_pages(entries: &mut [SwapPte]) -> Result<usize, SwapError> {
    let mut freed = 0;
    let mut result = Ok(());
    entries.sort_unstable_by_key(|entry| (entry.swap_type, entry.offset));
    for window in entries.chunks(ENTRY_WINDOW) {
        let mut clean = [None; ENTRY_WINDOW];
        let mut dirty = [(SwapPte::ZERO, PhysAddr::new(0)); ENTRY_WINDOW];
        let mut count = 0;
        {
            let mut swap = SWAP.lock();
            for (index, &entry) in window.iter().enumerate() {
                let Some(mut record) = swap.record(entry) else {
                    continue;
                };
                // Only the cache has it: nobody else can get at it but by way
                // of this lock.
                let Some(frame) = record
                    .idle_frame()
                    .filter(|&frame| crate::frame::cow::count(frame) <= 1)
                else {
                    continue;
                };
                if record.is(SlotRecord::DIRTY) {
                    record.page = (record.page & !SlotRecord::DIRTY) | SlotRecord::WRITING;
                    swap.set_record(entry, record);
                    dirty[count] = (entry, frame);
                    count += 1;
                } else {
                    clean[index] = swap.forget_page(entry, record);
                }
            }
        }
        for page in clean.into_iter().flatten() {
            crate::frame::free_frame(crate::frame::PhysFrame::new(page));
            freed += 1;
        }
        for run in dirty[..count]
            .chunk_by(|(a, _), (b, _)| a.swap_type == b.swap_type && a.offset + 1 == b.offset)
        {
            match write_run(run) {
                Ok(pages) => freed += pages,
                Err(error) => result = Err(error),
            }
        }
    }
    if freed == 0 {
        result?;
    }
    Ok(freed)
}

/// Write one contiguous run of pages that are marked [`SlotRecord::WRITING`],
/// and end that (`folio_end_writeback`).
fn write_run(run: &[(SwapPte, PhysAddr)]) -> Result<usize, SwapError> {
    let ty = run[0].0.swap_type;
    let mut slots = [SwapSlot::NONE; ENTRY_WINDOW];
    let mut frames = [PhysAddr::new(0); ENTRY_WINDOW];
    for (index, (entry, frame)) in run.iter().enumerate() {
        slots[index] = SwapSlot(entry.offset);
        frames[index] = *frame;
    }
    let written = match backend_of(ty) {
        Some(backend) => backend.write_batch(&slots[..run.len()], &frames[..run.len()]),
        None => Err(SwapError::SlotNotFound),
    };
    let mut pages = [None; ENTRY_WINDOW];
    let mut unused = [SwapPte::ZERO; ENTRY_WINDOW];
    let mut count = 0;
    let mut freed = 0;
    {
        let mut swap = SWAP.lock();
        if let Some(area) = swap.area_mut(ty).filter(|_| written.is_ok()) {
            area.pages_out += run.len() as u64;
        }
        for (index, &(entry, frame)) in run.iter().enumerate() {
            let Some(mut record) = swap.record(entry) else {
                continue;
            };
            record.page &= !SlotRecord::WRITING;
            if written.is_err() {
                record.page |= SlotRecord::DIRTY;
            }
            swap.set_record(entry, record);
            let alone = crate::frame::cow::count(frame) <= 1;
            if record.owners == 0 {
                unused[count] = entry;
                count += 1;
            } else if written.is_err() || !alone {
                continue;
            }
            pages[index] = swap.forget_page(entry, record);
            freed += usize::from(alone);
        }
    }
    free_slots(&mut unused[..count]);
    for page in pages.into_iter().flatten() {
        crate::frame::free_frame(crate::frame::PhysFrame::new(page));
    }
    written.map(|()| freed)
}

/// Free up to `target` pages that are in the swap cache and that nobody maps,
/// writing those that are not in their slot yet. This is what the anonymous LRU
/// lists do for them in Linux: the page of a process that went before its
/// sibling read it, one whose write failed, or one that the last process that
/// had it mapped gave up. Returns how many it freed.
pub fn shrink_swap_cache(target: usize) -> usize {
    let mut freed = 0;
    let mut passed = 0;
    while freed < target {
        let mut window = [SwapPte::ZERO; ENTRY_WINDOW];
        let mut count = 0;
        {
            let mut swap = SWAP.lock();
            let SwapPte {
                swap_type: mut ty,
                offset: mut chunk,
            } = swap.shrink_at;
            let total: usize = swap
                .areas
                .iter()
                .flatten()
                .map(|area| area.slots.chunks.len() + 1)
                .sum();
            while count == 0 && passed <= total + MAX_SWAP_AREAS {
                passed += 1;
                let chunks = swap
                    .areas
                    .get(ty as usize)
                    .and_then(|area| area.as_ref())
                    .map_or(&[][..], |area| &area.slots.chunks[..]);
                let Some(records) = chunks.get(chunk as usize) else {
                    ty = (ty + 1) % MAX_SWAP_AREAS as u8;
                    chunk = 0;
                    continue;
                };
                if records.cached != 0 {
                    let first = chunk * SLOTS_PER_CHUNK as u64;
                    for (index, record) in records.records.iter().enumerate() {
                        if count == ENTRY_WINDOW {
                            break;
                        }
                        let alone = record
                            .idle_frame()
                            .is_some_and(|frame| crate::frame::cow::count(frame) <= 1);
                        if alone {
                            window[count] = SwapPte {
                                swap_type: ty,
                                offset: first + index as u64,
                            };
                            count += 1;
                        }
                    }
                }
                // A chunk with more than fit is looked at again.
                if count != ENTRY_WINDOW {
                    chunk += 1;
                }
            }
            swap.shrink_at = SwapPte {
                swap_type: ty,
                offset: chunk,
            };
        }
        if count == 0 {
            break;
        }
        match reclaim_pages(&mut window[..count]) {
            Ok(pages) if pages != 0 => freed += pages,
            // The area is full or broken, or the pages were taken.
            _ => break,
        }
    }
    freed
}

/// The page that moves from `old` to `new` is in the swap cache: `new` takes its
/// place there, and the cache's reference goes from `old` to `new`
/// (`__folio_migrate_mapping` for a folio with `folio_test_swapcache`). False,
/// with nothing changed, if `old` is not in the cache or is being read or
/// written. The caller has a reference to `old` besides.
pub(crate) fn replace_cached_page(old: PhysAddr, new: PhysAddr) -> bool {
    {
        let Some(entry) = crate::page_flags::swap_entry(old) else {
            return false;
        };
        let mut swap = SWAP.lock();
        let Some(mut record) = swap
            .record(entry)
            .filter(|record| record.idle_frame() == Some(old))
        else {
            return false;
        };
        record.page = new.raw() | record.page & SlotRecord::STATE;
        swap.set_record(entry, record);
        crate::page_flags::set_swap_entry(old, None);
        crate::page_flags::set_swap_entry(new, Some(entry));
        crate::frame::cow::inc_ref(new);
    }
    crate::frame::free_frame(crate::frame::PhysFrame::new(old));
    true
}

/// The references to `frame` that are no mapping's or pin's: the swap
/// cache's, if it has the page. `None` while the page is being written, when it
/// cannot move (`folio_test_writeback` makes `migrate_folio` busy). A page that
/// somebody maps cannot start to be written or read, so the answer holds while
/// the caller keeps a mapping of it.
pub(crate) fn cache_refs(frame: PhysAddr) -> Option<u32> {
    let Some(entry) = crate::page_flags::swap_entry(frame) else {
        return Some(0);
    };
    let swap = SWAP.lock();
    match swap.record(entry) {
        Some(record) if record.frame() == Some(frame) => record.idle_frame().map(|_| 1),
        // It left the cache meanwhile.
        _ => Some(0),
    }
}

// ── Moves between areas ────────────────────────────────────────────
//
// A page that is in its slot only moves to a slot of another area without
// coming back into memory. Linux has no such move: zswap writeback
// (`zswap_writeback_entry`) and zram writeback keep the swap entry and move
// what is behind it, and swapoff (`try_to_unuse`, `unuse_pte`) brings every
// page back. The move here takes from them what keeps a fault right: the
// source slot is held by a read into the swap cache, as
// `zswap_writeback_entry` holds the folio that `swap_cache_alloc_folio` gave
// it, so a fault on it waits; a slot that is in the swap cache already is
// left, as `zswap_writeback_entry` leaves one that a fault brought in; and a
// leaf changes only under the lock of its address space, after checking that
// it still names the slot, as `unuse_pte` does with `pte_same_as_swp`. A slot
// moves only if every leaf that names it is one of the move's, for NARF has
// no list of the address spaces that have swap entries (`init_mm.mmlist`).

/// A move of slots to another area, under way ([`begin_tier_move`]).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[must_use = "a tier move holds its slots until end_tier_move"]
pub(crate) struct TierMove {
    /// The area that the slots move to.
    target: u8,
    /// The first slot of the run there that takes them, in order.
    base: u64,
    /// The slots held, and the frames that their contents are read into.
    sources: Vec<(SwapPte, PhysAddr)>,
    /// Which sources gave their leaves to their slots in the target.
    committed: Vec<bool>,
    /// Room for what [`end_tier_move`] gives up, so that it allocates nothing.
    release: Vec<SwapPte>,
    free: Vec<SwapPte>,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl TierMove {
    /// The slot in the target area of the `index`th source.
    fn target_of(&self, index: usize) -> SwapPte {
        SwapPte {
            swap_type: self.target,
            offset: self.base + index as u64,
        }
    }
}

/// Hold each of `sources`, which are sorted, for a move to area `target`: its
/// page is read into the frame of `frames` beside it, and it is in the swap
/// cache, being read, till [`end_tier_move`]. A slot that is in `target`
/// already, whose page is in the swap cache, being read or written, or that
/// nothing names any more is left where it is. A run of slots in `target` is
/// taken up for those held. The frames are the move's; those not used are
/// freed.
///
/// `SlotNotFound` if there is no area `target`, `NoSlots` if it has no run for
/// them; nothing is held then, and every frame is freed.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn begin_tier_move(
    sources: &[SwapPte],
    frames: &[PhysAddr],
    target: u8,
) -> Result<TierMove, SwapError> {
    debug_assert_eq!(sources.len(), frames.len());
    let n = sources.len();
    let mut mv = TierMove {
        target,
        base: 0,
        sources: Vec::new(),
        committed: Vec::new(),
        release: Vec::new(),
        free: Vec::new(),
    };
    let mut spare = Vec::new();
    let reserved = mv.sources.try_reserve_exact(n).is_ok()
        && mv.committed.try_reserve_exact(n).is_ok()
        && mv.release.try_reserve_exact(2 * n).is_ok()
        && mv.free.try_reserve_exact(n).is_ok()
        && spare.try_reserve_exact(n).is_ok();
    if !reserved {
        free_frames(frames);
        return Err(SwapError::InvalidBatch);
    }
    let run = {
        let mut swap = SWAP.lock();
        if swap.area_mut(target).is_some() {
            for (&entry, &frame) in sources.iter().zip(frames) {
                let Some(mut record) = swap.record(entry).filter(|record| {
                    entry.swap_type != target && record.owners != 0 && record.frame().is_none()
                }) else {
                    spare.push(frame);
                    continue;
                };
                // `swap_cache_alloc_folio`: the frame is the page's, locked and
                // not up to date.
                record.page = frame.raw() | SlotRecord::IN_USE | SlotRecord::READING;
                swap.set_record(entry, record);
                crate::page_flags::set_swap_entry(frame, Some(entry));
                mv.sources.push((entry, frame));
                mv.committed.push(false);
            }
        } else {
            spare.extend_from_slice(frames);
        }
        let run = match swap.area_mut(target) {
            None => Err(SwapError::SlotNotFound),
            Some(_) if mv.sources.is_empty() => Ok(0),
            Some(area) => area.slots.alloc_run(mv.sources.len()),
        };
        if run.is_err() {
            // Nobody saw them held: the lock was not let go meanwhile.
            for &(entry, frame) in &mv.sources {
                if let Some(record) = swap.record(entry) {
                    swap.forget_page(entry, record);
                }
                spare.push(frame);
            }
            mv.sources.clear();
        }
        run
    };
    free_frames(&spare);
    mv.base = run?;
    Ok(mv)
}

/// Read the pages of the sources of `mv` and write them to their slots in the
/// target area: one request for each area read from, and one write.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn copy_tier_move(mv: &TierMove) -> Result<(), SwapError> {
    if mv.sources.is_empty() {
        return Ok(());
    }
    read_by_area(&mv.sources, false)?;
    let slots: Vec<SwapSlot> = (0..mv.sources.len())
        .map(|index| SwapSlot(mv.target_of(index).offset))
        .collect();
    let frames: Vec<PhysAddr> = mv.sources.iter().map(|&(_, frame)| frame).collect();
    backend_of(mv.target)
        .ok_or(SwapError::SlotNotFound)?
        .write_batch(&slots, &frames)
}

/// The leaves of `pages` that name a source of `mv` name its slot in the target
/// area from now on, if no other leaf names the source: it gives its owners to
/// that slot, and the charge of its memory cgroup too. A source that another
/// leaf names as well, one that fork copied or one that is on its way with
/// mremap, stays where it is. `in_swap` says which pages the address space has
/// in swap. No CPU caches a translation of a leaf that maps nothing, so nothing
/// is flushed.
///
/// # Safety
/// `root` is the live root of an address space whose region lock is held, and
/// `in_swap` reads its region table.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) unsafe fn commit_tier_move(
    root: PhysAddr,
    pages: &[crate::VirtAddr],
    in_swap: impl Fn(crate::VirtAddr) -> bool,
    mv: &mut TierMove,
) {
    if mv.sources.is_empty() {
        return;
    }
    // The source that the leaf of each page names, if any, and how many of
    // these leaves name each source.
    let mut named: Vec<Option<usize>> = Vec::new();
    let mut leaves: Vec<u32> = Vec::new();
    if named.try_reserve_exact(pages.len()).is_err()
        || leaves.try_reserve_exact(mv.sources.len()).is_err()
    {
        return;
    }
    leaves.resize(mv.sources.len(), 0);
    {
        let _guard = crate::paging::pt_lock_for(root).lock();
        for &page in pages {
            let source = swap_entry_at(root, page)
                .filter(|_| in_swap(page))
                .and_then(|entry| {
                    mv.sources
                        .binary_search_by_key(&(entry.swap_type, entry.offset), |(source, _)| {
                            (source.swap_type, source.offset)
                        })
                        .ok()
                });
            if let Some(index) = source {
                leaves[index] += 1;
            }
            named.push(source);
        }
    }
    {
        let mut swap = SWAP.lock();
        for (index, &(source, frame)) in mv.sources.iter().enumerate() {
            let Some(mut record) = swap.record(source).filter(|record| {
                record.frame() == Some(frame)
                    && leaves[index] != 0
                    && record.owners == leaves[index]
            }) else {
                continue;
            };
            let target = mv.target_of(index);
            let Some(mut moved) = swap.record(target) else {
                continue;
            };
            moved.owners = record.owners;
            moved.memcg = record.memcg;
            swap.set_record(target, moved);
            record.owners = 0;
            swap.set_record(source, record);
            mv.committed[index] = true;
        }
    }
    // The region lock kept every leaf as it was read above.
    let _guard = crate::paging::pt_lock_for(root).lock();
    for (&page, &source) in pages.iter().zip(&named) {
        let Some(index) = source.filter(|&index| mv.committed[index]) else {
            continue;
        };
        // SAFETY: forwarded; the leaf of a live table of `root`, under its lock.
        let Some(leaf) = (unsafe { crate::paging::leaf_slot(root, page) }) else {
            continue;
        };
        // SAFETY: an aligned u64 of a live table, under the root lock.
        unsafe {
            debug_assert_eq!(core::ptr::read_volatile(leaf), mv.sources[index].0.encode());
            core::ptr::write_volatile(leaf, mv.target_of(index).encode());
        }
    }
}

/// End `mv`: each source leaves the swap cache with the frame that it was read
/// into, and the faults that waited for it go on. A source that gave its leaves
/// away is given up with what its area has of it, without its charge, which
/// its slot in the target has now; so is a slot in the target that took no
/// leaf. Returns how many slots moved.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn end_tier_move(mut mv: TierMove) -> usize {
    let mut moved = 0;
    {
        let mut swap = SWAP.lock();
        for (index, &(source, frame)) in mv.sources.iter().enumerate() {
            if let Some(mut record) = swap
                .record(source)
                .filter(|record| record.frame() == Some(frame))
            {
                record.page &= !SlotRecord::READING;
                swap.forget_page(source, record);
                // Its last leaf went while it was held, or to the target.
                if record.owners == 0 {
                    if mv.committed[index] {
                        mv.release.push(source);
                    } else {
                        mv.free.push(source);
                    }
                }
            }
            let target = mv.target_of(index);
            if mv.committed[index] {
                moved += 1;
            } else {
                mv.release.push(target);
            }
        }
        if let Some(area) = swap.area_mut(mv.target) {
            area.pages_moved_in += moved as u64;
        }
    }
    for &(source, _) in &mv.sources {
        crate::address_space::notify_swap_read(source);
    }
    release_slots(&mut mv.release, false);
    free_slots(&mut mv.free);
    for &(_, frame) in &mv.sources {
        crate::frame::free_frame(crate::frame::PhysFrame::new(frame));
    }
    moved
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn free_frames(frames: &[PhysAddr]) {
    for &frame in frames {
        crate::frame::free_frame(crate::frame::PhysFrame::new(frame));
    }
}

/// Give area `ty` another backend and keep its slots, for a test whose backend
/// failed and that wants the pages it kept written now.
#[cfg(feature = "kernel-test")]
pub(crate) fn __replace_backend_for_test(ty: u8, backend: Arc<dyn SwapBackend>) {
    let old = SWAP
        .lock()
        .area_mut(ty)
        .map(|area| core::mem::replace(&mut area.backend, backend));
    drop(old);
}

/// One-shot callback between the unmap of a batch, whose TLB shootdown is over,
/// and its write, with no lock held, so that a test can land a pin, a store or a
/// fault in that window.
#[cfg(feature = "kernel-test")]
static AFTER_SWAP_COMMIT: IrqSafeSpinLock<Option<fn()>> = IrqSafeSpinLock::new(None);

#[cfg(feature = "kernel-test")]
pub(crate) fn __test_after_swap_commit(hook: Option<fn()>) {
    *AFTER_SWAP_COMMIT.lock() = hook;
}

#[cfg(feature = "kernel-test")]
pub(crate) fn __run_after_swap_commit() {
    let hook = AFTER_SWAP_COMMIT.lock().take();
    if let Some(hook) = hook {
        hook();
    }
}

/// Progress from executing a PSS-sized reclaim plan.
///
/// If a submission fails, earlier ones remain validly swapped out and `error`
/// reports why execution stopped; callers never lose partial-progress data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwapBatchReport {
    /// Pages present in the policy plan.
    pub planned_pages: usize,
    /// Pages handed to the swap layer before it stopped.
    pub attempted_pages: usize,
    /// Frames that were freed.
    pub swapped_pages: usize,
    /// Batches submitted.
    pub submissions: usize,
    /// First terminal error, if execution stopped early.
    pub error: Option<SwapError>,
}

// ── Folios and moves between tiers ─────────────────────────────────

/// A folio of swap: the order-aligned run of `2^order` pages at `base` in the
/// address space whose page tables `pml4_phys` roots (the PML4 on x86_64, the
/// TTBR0 table on aarch64). It goes to swap, comes back, or moves to another
/// area as one unit, in requests of up to the batch knob's pages. A fault still
/// brings back the page it is for, and the pages that its read-ahead reads.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SwapFolio {
    pub pml4_phys: PhysAddr,
    /// Order-aligned base virtual address.
    pub base: crate::VirtAddr,
    pub order: u8,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl SwapFolio {
    /// A PMD's worth, 2 MiB: Linux swaps a folio out whole up to a cluster of
    /// `SWAPFILE_CLUSTER` (`HPAGE_PMD_NR`) slots (`folio_alloc_swap`).
    pub const MAX_ORDER: u8 = 9;

    /// `None` if `order` is above [`Self::MAX_ORDER`] or `base` is not aligned
    /// to the folio's size.
    pub fn new(pml4_phys: PhysAddr, base: crate::VirtAddr, order: u8) -> Option<Self> {
        if order > Self::MAX_ORDER {
            return None;
        }
        let folio = Self {
            pml4_phys,
            base,
            order,
        };
        let bytes = (folio.pages() as u64).checked_mul(ZPAGE_SIZE as u64)?;
        if base.as_u64() % bytes != 0 {
            return None;
        }
        base.as_u64().checked_add(bytes)?;
        Some(folio)
    }

    pub const fn pages(self) -> usize {
        1usize << self.order
    }

    /// The address of the `index`th page.
    pub(crate) fn virt_at(self, index: usize) -> crate::VirtAddr {
        crate::VirtAddr::new(self.base.as_u64() + index as u64 * ZPAGE_SIZE as u64)
    }
}

/// A page in swap named for a move to another area ([`move_swap_batch`]).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SwapMoveRequest {
    pub pml4_phys: PhysAddr,
    pub virt: crate::VirtAddr,
}

/// The address space whose page tables `root` roots, as the reverse map finds
/// it.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn space_of(root: PhysAddr) -> Result<Arc<crate::AddressSpace>, SwapError> {
    crate::migrate::resolve_address_space(root).ok_or(SwapError::InvalidBatch)
}

/// Swap the pages of `folio` that are in memory out, in requests of up to the
/// batch knob's pages, each one run of slots and one write
/// ([`crate::AddressSpace::swap_out_private_batch`]). Partial progress is
/// reported, never lost.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn swap_out_folio(folio: SwapFolio) -> SwapBatchReport {
    match space_of(folio.pml4_phys) {
        // SAFETY: the address space keeps its root while the `Arc` lives.
        Ok(space) => unsafe { space.swap_out_folio(folio) },
        Err(error) => SwapBatchReport {
            planned_pages: folio.pages(),
            error: Some(error),
            ..SwapBatchReport::default()
        },
    }
}

/// Bring the pages of `folio` that are in swap back, as faults for `access`
/// would, and return how many came back. The first fault of a run reads ahead
/// the rest of it in one request for each area.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn swap_in_folio(folio: SwapFolio, access: crate::PageAccess) -> Result<usize, SwapError> {
    let space = space_of(folio.pml4_phys)?;
    // SAFETY: as in `swap_out_folio`.
    unsafe { space.swap_in_folio(folio, access) }
}

/// Move the pages of `requests`, of one address space, that are in swap to area
/// `target_type`, without bringing them back: one read for each area that they
/// are in, one write to a run of slots there, and their leaves name the new
/// slots. A page whose slot is in the swap cache, or is named by a leaf that is
/// not one of these, stays. Returns how many slots moved.
///
/// This is NARF's own. Linux keeps the swap entry of a slot and moves what is
/// behind it (zswap and zram writeback), or brings every page back (swapoff).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn move_swap_batch(requests: &[SwapMoveRequest], target_type: u8) -> Result<usize, SwapError> {
    let Some(first) = requests.first() else {
        return Ok(0);
    };
    if requests
        .iter()
        .any(|request| request.pml4_phys != first.pml4_phys)
    {
        return Err(SwapError::InvalidBatch);
    }
    let mut pages = Vec::new();
    pages
        .try_reserve_exact(requests.len())
        .map_err(|_| SwapError::InvalidBatch)?;
    pages.extend(requests.iter().map(|request| request.virt));
    let space = space_of(first.pml4_phys)?;
    // SAFETY: as in `swap_out_folio`.
    unsafe { space.move_swap_pages(&pages, target_type) }
}

/// [`move_swap_batch`] for the pages of `folio`, in requests of up to the batch
/// knob's pages.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn move_swap_folio(folio: SwapFolio, target_type: u8) -> SwapBatchReport {
    match space_of(folio.pml4_phys) {
        // SAFETY: as in `swap_out_folio`.
        Ok(space) => unsafe { space.move_swap_folio(folio, target_type) },
        Err(error) => SwapBatchReport {
            planned_pages: folio.pages(),
            error: Some(error),
            ..SwapBatchReport::default()
        },
    }
}

// ── Swap entries in the page tables ────────────────────────────────
//
// `map_4kb`, `unmap_4kb` and `translate` know leaves that map a page. These
// read and write the ones that do not.

/// The swap entry in the leaf at `virt`, if it holds one. The caller keeps the
/// tables under `root` in place.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn swap_entry_at(root: PhysAddr, virt: crate::VirtAddr) -> Option<SwapPte> {
    // SAFETY: forwarded; the slot is read while its table is there.
    let leaf = unsafe { crate::paging::leaf_slot(root, virt) }?;
    // SAFETY: a leaf slot is an aligned u64 in a live table.
    SwapPte::decode(unsafe { core::ptr::read_volatile(leaf) })
}

/// The entries in the leaves of `pages`, each of which has one.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn read_swap_entries(
    root: PhysAddr,
    pages: &[crate::VirtAddr],
) -> Result<Vec<SwapPte>, SwapError> {
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(pages.len())
        .map_err(|_| SwapError::MapFailed)?;
    let _guard = crate::paging::pt_lock_for(root).lock();
    for page in pages {
        entries.push(swap_entry_at(root, *page).ok_or(SwapError::SlotNotFound)?);
    }
    Ok(entries)
}

/// Store each of `entries` in the empty leaf of its page, making tables where
/// there are none. All or none.
///
/// # Safety
/// `root` is the live root of an address space whose region lock is held, and
/// `pages` are user pages that no CPU has a translation of. The entries' slots
/// have an owner for these leaves.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) unsafe fn store_swap_entries(
    root: PhysAddr,
    pages: &[crate::VirtAddr],
    entries: &[SwapPte],
) -> Result<(), SwapError> {
    debug_assert_eq!(pages.len(), entries.len());
    let guard = crate::paging::pt_lock_for(root).lock();
    for (index, (page, entry)) in pages.iter().zip(entries).enumerate() {
        // SAFETY: forwarded, and the root lock is held.
        let stored = unsafe { crate::paging::store_swap_leaf_locked(root, *page, entry.encode()) };
        if stored.is_err() {
            drop(guard);
            // SAFETY: the leaves stored above.
            unsafe { clear_swap_entries(root, &pages[..index]) };
            return Err(SwapError::MapFailed);
        }
    }
    Ok(())
}

/// Empty the leaves of `pages` that hold a swap entry. Their slots keep their
/// owners: the caller has another leaf for them, or gives them up.
///
/// # Safety
/// `root` is the live root of an address space whose region lock is held.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) unsafe fn clear_swap_entries(root: PhysAddr, pages: &[crate::VirtAddr]) {
    let _guard = crate::paging::pt_lock_for(root).lock();
    for page in pages {
        // SAFETY: forwarded.
        let Some(leaf) = (unsafe { crate::paging::leaf_slot(root, *page) }) else {
            continue;
        };
        // SAFETY: a leaf of the live root, under its lock. No CPU caches a
        // translation from an entry that maps nothing.
        unsafe {
            if SwapPte::is_swap_pte(core::ptr::read_volatile(leaf)) {
                core::ptr::write_volatile(leaf, 0);
            }
        }
    }
}

/// Take the swap entries out of the leaves of `pages`, and write them to
/// `entries`, which has room for them, in the same order. Every page has one, or
/// nothing is changed. Allocates nothing.
///
/// # Safety
/// `root` is the live root of an address space whose region lock is held.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) unsafe fn take_swap_entries_into(
    root: PhysAddr,
    pages: &[crate::VirtAddr],
    entries: &mut [SwapPte],
) -> Result<(), SwapError> {
    if entries.len() < pages.len() {
        return Err(SwapError::InvalidBatch);
    }
    // In order, so that a page named twice, whose slot would lose two owners,
    // is next to itself.
    if !pages.is_sorted_by(|a, b| a < b) && !pages.is_sorted_by(|a, b| a > b) {
        return Err(SwapError::InvalidBatch);
    }
    {
        let _guard = crate::paging::pt_lock_for(root).lock();
        for (entry, page) in entries.iter_mut().zip(pages) {
            *entry = swap_entry_at(root, *page).ok_or(SwapError::SlotNotFound)?;
        }
    }
    // SAFETY: forwarded; the region lock kept the entries where they are.
    unsafe { clear_swap_entries(root, pages) };
    Ok(())
}

/// [`take_swap_entries_into`], into a new vector.
///
/// # Safety
/// As there.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) unsafe fn take_swap_entries(
    root: PhysAddr,
    pages: &[crate::VirtAddr],
) -> Result<Vec<SwapPte>, SwapError> {
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(pages.len())
        .map_err(|_| SwapError::MapFailed)?;
    entries.resize(pages.len(), SwapPte::ZERO);
    // SAFETY: forwarded.
    unsafe { take_swap_entries_into(root, pages, &mut entries)? };
    Ok(entries)
}

// Test-only: reset all global swap state so each test starts clean.
// Not `#[cfg(test)]` — the kernel-test suite compiles the tests below
// into the boot image (they register into the `narf.tests` ELF
// section), so this reset helper must be present in that build too.
// Prefixed `__` + `#[doc(hidden)]` to signal "internal / test-only".
#[doc(hidden)]
pub fn __reset_for_test() {
    let old = core::mem::replace(&mut *SWAP.lock(), SwapAreas::new());
    drop(old);
    set_swap_batch_pages(SWAP_BATCH_PAGES_DEFAULT);
}

// In-kernel smoke tests. Registered unconditionally (matching
// `memory/src/tests.rs`) so `cargo narf test test` runs them from the boot
// image; a plain `cargo test` on the host also picks them up.
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_swap_backend_requires_explicit_install() -> TestResult {
        __reset_for_test();
        if backend_name().is_some() {
            return TestResult::Fail("swap backend existed before explicit installation");
        }
        install_default_if_unset();
        let installed = backend_name() == Some("zram");
        __reset_for_test();
        if installed {
            TestResult::Pass
        } else {
            TestResult::Fail("explicit default swap installation did not install zram")
        }
    }

    kernel_test_in!("memory/swap", smoke_swap_backend_requires_explicit_install);

    // ── 1. swap-entry PTE encode/decode round-trip ───────────────

    fn smoke_swap_pte_roundtrip() -> TestResult {
        // A spread of (type, offset) pairs including the field edges.
        // Slot 0 is never handed out (FIRST_SLOT), so (0, 0) is no case.
        let cases = [
            (0u8, FIRST_SLOT),
            (1, 1),
            (7, 0x1234),
            (31, SwapPte::MAX_OFFSET),
            (0, SwapPte::MAX_OFFSET),
            (31, FIRST_SLOT),
        ];
        for (ty, off) in cases {
            let e = SwapPte {
                swap_type: ty,
                offset: off,
            };
            let raw = e.encode();
            // Must be non-present (PRESENT bit clear).
            if raw & 1 != 0 {
                return TestResult::Fail("encoded swap PTE has PRESENT set");
            }
            // Must be recognised as a swap PTE.
            if !SwapPte::is_swap_pte(raw) {
                return TestResult::Fail("is_swap_pte false on an encoded swap entry");
            }
            match SwapPte::decode(raw) {
                Some(d) if d == e => {}
                Some(_) => return TestResult::Fail("decode returned wrong fields"),
                None => return TestResult::Fail("decode returned None on a swap entry"),
            }
        }
        // An all-zero PTE is NOT a swap entry (demand-zero / unmapped).
        if SwapPte::decode(0).is_some() {
            return TestResult::Fail("empty PTE decoded as a swap entry");
        }
        if SwapPte::is_swap_pte(0) {
            return TestResult::Fail("is_swap_pte true on empty PTE");
        }
        // A present PTE is NOT a swap entry, even with marker bits set.
        let present = 0x1234_0000u64 | 0b11 /* valid / present */ | layout::MARKER;
        if SwapPte::decode(present).is_some() {
            return TestResult::Fail("present PTE decoded as swap entry");
        }
        // arm64 `pte_present`: an invalid leaf with PTE_PRESENT_INVALID is a
        // PROT_NONE page, never a swap entry; the fields sit where
        // `__SWP_TYPE_SHIFT` and `__SWP_OFFSET_SHIFT` put them.
        #[cfg(target_arch = "aarch64")]
        {
            if SwapPte::is_swap_pte(1 << 11 | 1 << 12) {
                return TestResult::Fail("a PROT_NONE leaf decoded as a swap entry");
            }
            let entry = SwapPte {
                swap_type: 3,
                offset: 5,
            };
            if entry.encode() != (3 << 6 | 5 << 12) {
                return TestResult::Fail("the arm64 swap entry layout moved");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_swap_pte_roundtrip);

    // ── 2. slot-run batch allocation / free ──────────────────────

    fn smoke_swap_slot_run_alloc_free() -> TestResult {
        let mut a = SlotAllocator::new();
        let take = |a: &mut SlotAllocator, n| a.alloc_run(n).ok();
        // Slot 0 is the header's: the first run starts after it.
        if take(&mut a, 4) != Some(FIRST_SLOT) {
            return TestResult::Fail("first run didn't start at the first slot");
        }
        if take(&mut a, 3) != Some(FIRST_SLOT + 4) {
            return TestResult::Fail("second run didn't start at the high-water mark");
        }
        if a.stats() != (7, 0) {
            return TestResult::Fail("high-water/free wrong after two runs");
        }
        for slot in FIRST_SLOT..FIRST_SLOT + 4 {
            a.free_slot(slot);
        }
        if a.stats().1 != 4 {
            return TestResult::Fail("freeing a run did not free its slots");
        }
        // A run of 4 reuses the freed run, not the high-water mark.
        if take(&mut a, 4) != Some(FIRST_SLOT) || a.stats() != (7, 0) {
            return TestResult::Fail("a freed run was not reused");
        }
        for slot in FIRST_SLOT..FIRST_SLOT + 4 {
            a.free_slot(slot);
        }
        // Five do not fit in the hole of four.
        if take(&mut a, 5) != Some(FIRST_SLOT + 7) {
            return TestResult::Fail("an oversized run did not go past the hole");
        }
        // A run across a whole chunk of records, and one that fills the hole.
        let big = SLOTS_PER_CHUNK + 3;
        let Some(base) = take(&mut a, big) else {
            return TestResult::Fail("a run longer than a chunk failed");
        };
        if take(&mut a, 4) != Some(FIRST_SLOT) {
            return TestResult::Fail("the hole was not filled first");
        }
        // Freeing a slot twice frees it once.
        a.free_slot(base);
        a.free_slot(base);
        if a.stats().1 != 1 {
            return TestResult::Fail("a slot freed twice counted twice");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_swap_slot_run_alloc_free);

    // ── 3. ZramBackend batched write + read round-trip ───────────

    fn smoke_zram_backend_batch_roundtrip() -> TestResult {
        let backend = ZramBackend::new();

        // Allocate a few frames, fill each with a distinct pattern,
        // write the whole run in one batch, then read each back and
        // compare. This is the backend-level analogue of the full
        // end-to-end test but without page tables.
        const N: usize = 4;
        let mut frames = alloc_crate::vec::Vec::with_capacity(N);
        for _ in 0..N {
            match crate::alloc_frame() {
                Ok(f) => frames.push(f),
                Err(_) => {
                    for f in frames.drain(..) {
                        crate::free_frame(f);
                    }
                    return TestResult::Skip("frame allocator not initialised");
                }
            }
        }
        // Fill each frame with byte = (index+1) repeated.
        for (i, f) in frames.iter().enumerate() {
            let p = f.start_address().kernel_mut_ptr::<u8>();
            // SAFETY: fresh exclusive frame, 4 KiB writable.
            unsafe {
                core::ptr::write_bytes(p, (i as u8) + 1, ZPAGE_SIZE);
            }
        }
        let slots: alloc_crate::vec::Vec<SwapSlot> = (0..N as u64).map(SwapSlot).collect();
        let phys: alloc_crate::vec::Vec<PhysAddr> =
            frames.iter().map(|f| f.start_address()).collect();

        let result = (|| {
            if backend.write_batch(&slots, &phys).is_err() {
                return TestResult::Fail("write_batch failed");
            }
            // Read each slot back and verify contents.
            for (i, slot) in slots.iter().enumerate() {
                let mut out = [0u8; ZPAGE_SIZE];
                if backend.read(*slot, &mut out).is_err() {
                    return TestResult::Fail("read failed");
                }
                let want = (i as u8) + 1;
                if out.iter().any(|&b| b != want) {
                    return TestResult::Fail("read-back bytes don't match written page");
                }
            }
            // read_batch (default impl) should agree.
            let mut outs = alloc_crate::vec![[0u8; ZPAGE_SIZE]; N];
            if backend.read_batch(&slots, &mut outs).is_err() {
                return TestResult::Fail("read_batch failed");
            }
            for (i, o) in outs.iter().enumerate() {
                if o.iter().any(|&b| b != (i as u8) + 1) {
                    return TestResult::Fail("read_batch bytes don't match");
                }
            }
            // Discard frees the backing; a subsequent read must fail.
            backend.discard(slots[0]);
            let mut out = [0u8; ZPAGE_SIZE];
            if backend.read(slots[0], &mut out).is_ok() {
                return TestResult::Fail("read succeeded after discard");
            }
            TestResult::Pass
        })();

        for f in frames.drain(..) {
            crate::free_frame(f);
        }
        result
    }
    kernel_test_in!("memory/swap", smoke_zram_backend_batch_roundtrip);

    fn smoke_zram_handle_index_crosses_page_chunks() -> TestResult {
        let backend = ZramBackend::new();
        let mut inner = backend.inner.lock();
        let last = ZRAM_HANDLES_PER_CHUNK * 2;
        if inner.ensure_slot(last).is_err() {
            return TestResult::Fail("chunked zram handle growth failed");
        }
        if inner.handle_chunks.len() != 3
            || inner
                .handle_chunks
                .iter()
                .any(|chunk| chunk.len() != ZRAM_HANDLES_PER_CHUNK)
            || inner.handle(last).is_some()
        {
            return TestResult::Fail("chunked zram handle index has the wrong shape");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_zram_handle_index_crosses_page_chunks);

    // ── 4c. Tiered, capacity-bounded areas, and folios ───────────

    fn smoke_swap_tier_capacity_and_folio() -> TestResult {
        // Capacity-bounded allocator reports full at its size.
        let mut a = SlotAllocator::with_capacity(4);
        if a.alloc_run(4) != Ok(FIRST_SLOT) || a.alloc_run(1).is_ok() {
            return TestResult::Fail("capacity allocator did not bound at 4");
        }
        let _ = a.free_slot(FIRST_SLOT + 2);
        if a.alloc_run(1) != Ok(FIRST_SLOT + 2) {
            return TestResult::Fail("capacity allocator did not reuse freed slot");
        }
        if SwapTier::CompressedRam.rank() >= SwapTier::FastBlock.rank()
            || SwapTier::FastBlock.rank() >= SwapTier::RemoteMemory.rank()
        {
            return TestResult::Fail("tier ranks not ordered fast to slow");
        }
        // A folio is order-aligned and at most a PMD's worth.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let root = PhysAddr::new(0x1000);
            let at = crate::VirtAddr::new;
            let folio = SwapFolio::new(root, at(0x20_0000), 4);
            if folio.map(SwapFolio::pages) != Some(16)
                || folio.map(|folio| folio.virt_at(15)) != Some(at(0x20_f000))
                || SwapFolio::new(root, at(0x20_1000), 4).is_some()
                || SwapFolio::new(root, at(0), SwapFolio::MAX_ORDER + 1).is_some()
                || SwapFolio::new(root, at(0x20_0000), SwapFolio::MAX_ORDER).map(SwapFolio::pages)
                    != Some(512)
            {
                return TestResult::Fail("folio alignment/order validation wrong");
            }
        }
        __reset_for_test();
        install_backend(ZramBackend::new());
        let Some(fast) = add_swap_area_tiered(ZramBackend::new(), 100, SwapTier::CompressedRam, 64)
        else {
            __reset_for_test();
            return TestResult::Fail("add_swap_area_tiered failed");
        };
        let descs = swap_area_descs();
        let ok = descs.len() == 2
            && descs[fast as usize].capacity_pages == Some(64)
            && descs[fast as usize].tier == SwapTier::CompressedRam
            && swap_stats().capacity_pages.is_none();
        __reset_for_test();
        if !ok {
            return TestResult::Fail("area descriptors/capacity wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_swap_tier_capacity_and_folio);

    // ── 5. Batch knob clamps + round-trips ───────────────────────

    fn smoke_swap_batch_knob() -> TestResult {
        let saved = swap_batch_pages();
        if set_swap_batch_pages(8) != 8 {
            return TestResult::Fail("set_swap_batch_pages(8) didn't stick");
        }
        if swap_batch_pages() != 8 {
            return TestResult::Fail("swap_batch_pages didn't read back 8");
        }
        // Clamp to [1, MAX].
        if set_swap_batch_pages(0) != 1 {
            return TestResult::Fail("0 didn't clamp to 1");
        }
        if set_swap_batch_pages(usize::MAX) != SWAP_BATCH_PAGES_MAX {
            return TestResult::Fail("huge didn't clamp to MAX");
        }
        set_swap_batch_pages(saved);
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_swap_batch_knob);
}
