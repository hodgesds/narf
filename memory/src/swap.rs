// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: mm/swapfile.c (slot reference counts, areas).

//! Batched swap / page-out subsystem.
//!
//! # Why this exists (and what makes it NARF-shaped)
//!
//! Wave C landed the `Pager` *seam* (`crate::pager`): a trait that can
//! say "stash these 4 KiB somewhere and hand me a token back", plus a
//! `ReclaimOutcome::DeferToPager` variant. What it did *not* ship was a
//! live swap: the reclaim loop logged the page-out result and left the
//! frame in place (see the Wave-C scope notes in `reclaim.rs` /
//! `pager.rs`). This module is that live swap — and it is built around
//! a deliberate departure from the classic Linux design.
//!
//! Linux's historical reclaim/writeback unit is essentially per-folio:
//! `shrink_folio_list` walks the LRU one folio at a time and each
//! victim is written to its own swap slot with its own submission.
//! Large-folio support widened the folio, but the *scheduling* unit is
//! still one folio per pageout call. NARF instead reclaims a **run of N
//! victim pages in a single batched operation**: the pageout entry
//! point (`swap_out_batch`) selects up to `swap_batch_pages()` cold
//! victims, allocates a **contiguous run of swap slots** for them, and
//! writes the whole run to the backing store in one `write_batch` call
//! (one submission for the batch, not N). Fault-in is symmetric:
//! `swap_in_batch` restores a same-address-space run with one backend read
//! and one page-table transaction; `swap_in_pte` is only its compatibility
//! wrapper for a single fault.
//!
//! Designing around the batch from the start is the point: the slot
//! allocator hands out contiguous runs, the backend's primary write
//! path is `write_batch`, and the swap-entry PTE encoding records
//! enough to find the neighbouring slots for readahead.
//!
//! # Folios and memory-hierarchy tiers
//!
//! The bulk unit is a **folio**: [`SwapFolio`] names an order-aligned
//! run of `2^order` pages swapped out, faulted in, or moved as one
//! logical unit (chunked only by the batch knob). A single-page fault
//! still faults in exactly one page ([`swap_in_pte`]); bulk is the
//! default for reclaim and readahead, never a fault-latency tax.
//!
//! Swap areas are **tier-labelled and capacity-bounded**
//! ([`SwapTier`], [`add_swap_area_tiered`]): compressed RAM, fast
//! block, block, slow block, remote memory. [`move_swap_batch`] /
//! [`move_swap_folio`] migrate already-swapped folios between tiers
//! in bulk — demotion (zram writeback to NVMe) and promotion —
//! without faulting them in: one backend read vector, one write
//! vector, one PTE transaction, then the old slots retire. Linux ABI
//! parity (swapon priorities, swap PTEs, `/proc/swaps` shape via
//! [`swap_area_descs`]) is preserved regardless of these internals.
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
//! # PTE swap-entry encoding
//!
//! A swapped-out page's PTE is **non-present** (bit 0 = 0, so the MMU
//! faults on touch) but carries a `SWAP_MARKER` bit plus a packed
//! `(swap_type, offset)` in the software-available bits. The
//! page-fault handler distinguishes "swapped out" (marker set) from
//! "never mapped" (all-zero PTE). The AddressSpace fault path maps the one page
//! that is needed and has those around it read into the swap cache; swapoff takes a
//! vector of pages through `swap_in_batch_owned`.
//! See `SwapPte` for the exact bit layout and its round-trip unit test.
//!
//! `fork` copies swap entries like any other, so a slot counts the entries
//! naming it (Linux `swap_map`): `swap_duplicate_batch` adds one, and faulting the
//! page in or tearing the mapping down drops one. A page that is read back goes into the
//! swap cache ([`crate::swap_cache`]) and all who have an entry for it share it. The slot
//! and its backend copy go when no entry names the slot and the cache has no page of it.
//!
//! # cgroup swap accounting
//!
//! Page-out charges each page to `memory.swap.current` of the memory cgroup its
//! frame was charged to, and the slot records that cgroup (Linux
//! `swap_cgroup`). Freeing the slot gives the charge back, whoever frees it, and
//! a page read back is charged to the recorded cgroup again. See
//! [`crate::memcg`]; without the `cgroup` feature nothing is charged.
//!
//! # Provenance
//!
//! The slot reference counts follow the behaviour of Linux `mm/swapfile.c`
//! (`swap_duplicate`, `swap_free`, clusters), implemented here independently.
//! The rest was designed from:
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
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::region_backing::AnonPlace;
use crate::swap_cache::Put;

#[cfg(target_arch = "x86_64")]
use crate::frame::node_for_phys;
#[cfg(target_arch = "x86_64")]
use crate::vmstat::{count_event, count_node_event, VmEvent};
use crate::zpool::{Zpool, ZpoolError, ZpoolHandle, ZPAGE_COMPRESSED_MAX, ZPAGE_SIZE};
use crate::zspages::Spare;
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
    /// The page could not be read from its area. Whoever needs it gets `SIGBUS`.
    Io,
    /// Somebody else reads or writes the page, and the caller, which cannot sleep, has
    /// waited for as long as it may.
    Busy,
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

/// A swapped-out page's PTE, decoded.
///
/// # Bit layout (x86_64 non-present PTE, software-available bits)
///
/// When bit 0 (PRESENT) is clear the CPU ignores every other bit —
/// the whole 63-bit remainder is software-defined. We use:
///
/// ```text
///   bit  0        : PRESENT = 0            (always — non-present)
///   bit  1        : SWAP_MARKER = 1        (distinguishes swap from a
///                                           genuinely-empty PTE=0)
///   bits 2..=6    : swap_type (5 bits)     (which swap area, 0..=31)
///   bits 7..=57   : offset   (51 bits)     (slot index within the area)
///   bits 58..=63  : reserved (0)
/// ```
///
/// A PTE of all zeroes has `SWAP_MARKER = 0`, so `decode` returns
/// `None` and the fault handler treats it as a normal not-present
/// fault (demand-zero / SIGSEGV), exactly as before. The 51-bit offset
/// dwarfs any plausible swap-area size; 5 type bits leaves room for 32
/// swap areas, mirroring Linux's classic `MAX_SWAPFILES`-class budget.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SwapPte {
    /// Which swap area (0..=31). v1 uses a single area (type 0), but the
    /// field is carried so a multi-area allocator drops in unchanged.
    pub swap_type: u8,
    /// Slot index within the area.
    pub offset: u64,
}

/// The entry of a page that could not be read when its area went away (Linux
/// `make_poisoned_swp_entry`). It names no slot, and is copied and dropped like others.
/// Whoever needs the page gets [`SwapError::Io`]. No area has this type
/// ([`MAX_SWAP_AREAS`]).
pub(crate) const POISONED: SwapPte = SwapPte {
    swap_type: SwapPte::MAX_TYPE,
    offset: 0,
};

/// PRESENT bit — clear in a swap PTE (the CPU faults on touch).
const PTE_PRESENT: u64 = 1 << 0;
/// SWAP_MARKER — set in a swap PTE, clear in an empty PTE.
const SWAP_MARKER: u64 = 1 << 1;
const SWAP_TYPE_SHIFT: u64 = 2;
const SWAP_TYPE_BITS: u64 = 5;
const SWAP_TYPE_MASK: u64 = (1 << SWAP_TYPE_BITS) - 1;
const SWAP_OFFSET_SHIFT: u64 = 7;
const SWAP_OFFSET_BITS: u64 = 51;
const SWAP_OFFSET_MASK: u64 = (1 << SWAP_OFFSET_BITS) - 1;

impl SwapPte {
    /// Largest offset representable in the PTE encoding.
    pub const MAX_OFFSET: u64 = SWAP_OFFSET_MASK;
    /// Largest swap-type representable in the PTE encoding.
    pub const MAX_TYPE: u8 = SWAP_TYPE_MASK as u8;
    /// Filler for fixed batch buffers; not an entry any page holds.
    #[cfg(target_arch = "x86_64")]
    pub(crate) const NONE: SwapPte = SwapPte {
        swap_type: 0,
        offset: 0,
    };

    /// Encode into a raw non-present PTE value. Bits outside the
    /// documented fields are zero; PRESENT is guaranteed clear.
    ///
    /// `swap_type` above `MAX_TYPE` and `offset` above `MAX_OFFSET` are
    /// masked to their field width — callers that could overflow must
    /// check `MAX_OFFSET` first (the slot allocator does).
    #[inline]
    pub const fn encode(self) -> u64 {
        let ty = (self.swap_type as u64 & SWAP_TYPE_MASK) << SWAP_TYPE_SHIFT;
        let off = (self.offset & SWAP_OFFSET_MASK) << SWAP_OFFSET_SHIFT;
        SWAP_MARKER | ty | off
    }

    /// Decode a raw PTE. Returns `Some` iff the PTE is a swap entry
    /// (non-present with `SWAP_MARKER` set); `None` for a present PTE
    /// or an empty (all-zero-ish) non-present PTE.
    #[inline]
    pub const fn decode(raw: u64) -> Option<SwapPte> {
        if raw & PTE_PRESENT != 0 {
            return None; // present — a normal mapping, not swapped out
        }
        if raw & SWAP_MARKER == 0 {
            return None; // empty PTE — never-mapped / demand-zero
        }
        let swap_type = ((raw >> SWAP_TYPE_SHIFT) & SWAP_TYPE_MASK) as u8;
        let offset = (raw >> SWAP_OFFSET_SHIFT) & SWAP_OFFSET_MASK;
        Some(SwapPte { swap_type, offset })
    }

    /// True iff `raw` decodes as a swap entry. Cheap predicate for the
    /// fault dispatcher's hot path.
    #[inline]
    pub const fn is_swap_pte(raw: u64) -> bool {
        (raw & PTE_PRESENT == 0) && (raw & SWAP_MARKER != 0)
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
    ///
    /// Teardown calls this with interrupts off and under memory pressure, so
    /// it must neither allocate nor start I/O. Telling the storage that whole
    /// clusters are unused is [`SwapBackend::discard_range`]'s job.
    fn discard_batch(&self, slots: &[SwapSlot]) {
        for slot in slots {
            self.discard(*slot);
        }
    }

    /// Tell the storage that the slots `[base, base + slots)`, none of them
    /// in use, hold nothing (Linux `discard_swap_cluster`). May block; called
    /// with no lock held, and only for areas activated with
    /// [`SwapAreaSpec::discard_clusters`].
    fn discard_range(&self, _base: SwapSlot, _slots: u64) {}

    /// Its pages come from memory, so that reading one again costs next to nothing
    /// (`SWP_SYNCHRONOUS_IO`). Nothing is read ahead then, and a slot is freed as soon as
    /// no swap entry names it, though its page is still as it is there.
    fn synchronous(&self) -> bool {
        false
    }

    /// The backend holds the page of `slot` in memory, and would rather not once it is
    /// mapped (`zswap_load`, which gives the compressed copy up). A page that only one
    /// mapping needs is then its own as soon as it is back. Called with no lock held.
    fn gives_up_on_load(&self, _slot: SwapSlot) -> bool {
        false
    }

    /// It may lie on a disk that turns (not `SWP_SOLIDSTATE`): reading ahead goes by the
    /// slots then, and not by the addresses.
    fn rotational(&self) -> bool {
        false
    }

    /// Pages this backend holds in RAM that reclaim can demote to a
    /// slower tier (Linux zswap's shrinker `count_objects`). Zero for a
    /// plain block/zram backend: its pages are already where they belong.
    fn reclaimable_pages(&self) -> usize {
        0
    }

    /// Demote up to `max_pages` RAM-held pages to the slower tier
    /// (Linux zswap's shrinker `scan_objects`), with a node in `ctx` those whose
    /// compressed copy lies there; returns pages demoted,
    /// never more than `max_pages`. Slot identity must not change.
    fn shrink(&self, _ctx: &crate::reclaim::ReclaimCtx, _max_pages: usize) -> usize {
        0
    }

    /// Pages that moving the compressed pages together could free (Linux zsmalloc's
    /// shrinker `count_objects`).
    fn compactable_pages(&self) -> usize {
        0
    }

    /// Move compressed pages together until up to `max_pages` pages are free
    /// (`zs_compact`). Returns how many are. Takes no lock that sleeps, and does no I/O.
    fn compact(&self, _max_pages: usize) -> usize {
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
    handle_chunks: TcbVec<TcbVec<Option<ZpoolHandle>>>,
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
                handle_chunks: TcbVec::new(),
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
    fn store_page(
        &mut self,
        page: &[u8; ZPAGE_SIZE],
        spare: &mut Spare,
    ) -> Result<ZpoolHandle, ZpoolError> {
        self.pool
            .store_with_scratch(page, &mut self.encode_scratch, spare)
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
            .reserve(needed - self.handle_chunks.len());
        while self.handle_chunks.len() < needed {
            let mut chunk = TcbVec::new();
            chunk.reserve(ZRAM_HANDLES_PER_CHUNK);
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

    fn compactable_pages(&self) -> usize {
        self.inner.lock().pool.pages().compactable() as usize
    }

    fn compact(&self, max_pages: usize) -> usize {
        crate::zspages::compact(|f| f(self.inner.lock().pool.pages()), max_pages as u64) as usize
    }

    fn write_batch(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
        debug_assert_eq!(slots.len(), pages.len());
        // Before the lock is taken, and what is left goes after it.
        let mut spare = Spare::new(slots.len()).ok_or(SwapError::BackendFull)?;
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
            match inner.store_page(page, &mut spare) {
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

    fn synchronous(&self) -> bool {
        true
    }
}

// ── Swap slot allocator (reference-counted, contiguous runs) ───────

/// Slots in one [`SlotCluster`] (Linux `SWAPFILE_CLUSTER`). A run never
/// crosses a cluster, so this is also the longest run one allocation can
/// return; it equals [`SWAP_BATCH_PAGES_MAX`], the largest batch a caller
/// may ask for.
const SLOTS_PER_CLUSTER: usize = SWAP_BATCH_PAGES_MAX;

/// A slot whose last reference is gone and whose backend copy is still being
/// released. It is neither allocatable nor referable until
/// [`SlotAllocator::free_slot`] returns it.
const SLOT_RETIRING: u32 = u32::MAX;
/// A slot on a bad block, never handed out (Linux `SWAP_MAP_BAD`).
const SLOT_BAD: u32 = SLOT_RETIRING - 1;
/// No swap entry names the slot, but the swap cache has its page, so it is in use
/// (`swap_only_has_cache`).
const SLOT_ONLY_CACHED: u32 = SLOT_BAD - 1;
/// Largest reference count one slot can carry.
const SLOT_REFS_MAX: u32 = SLOT_ONLY_CACHED - 1;

/// Partly used clusters [`SlotAllocator::alloc_extent`] examines for a full
/// run before it settles for the longest shorter one it has seen.
const EXTENT_SCAN_CLUSTERS: usize = 32;

/// Reference counts of [`SLOTS_PER_CLUSTER`] neighbouring slots — Linux's
/// `swap_map` for one `swap_cluster_info`. 0 is free, `1..=SLOT_REFS_MAX`
/// counts the swap PTEs naming the slot, and [`SLOT_ONLY_CACHED`] is one that the swap
/// cache alone still needs.
#[derive(Debug)]
struct SlotCluster {
    refs: TcbVec<u32>,
    /// The memory cgroup charged for each slot, 0 for none (Linux
    /// `swap_cgroup`). Ids fit: they stop at 65535.
    memcgs: TcbVec<u16>,
    /// What each page left behind when reclaim took it ([`crate::workingset`]), 0 for
    /// nothing.
    shadows: TcbVec<u32>,
    /// What the swap cache has for each slot: a word of [`crate::swap_cache`], 0 for
    /// nothing.
    pages: TcbVec<u64>,
    /// For a slot that a page went to which KSM had merged: where the page of it that is in
    /// memory belongs ([`crate::ksm`]). Empty while the cluster has no such slot.
    homes: TcbVec<AnonPlace>,
    /// How many of these are a page.
    cached: u32,
    /// Slots of this cluster whose count is 0.
    free: usize,
    /// Slots of this cluster that are [`SLOT_BAD`].
    bad: usize,
    discard: ClusterDiscard,
}

/// The slot has no page of KSM.
const NOT_MERGED: AnonPlace = AnonPlace { area: 0, page: 0 };
/// It has, and nobody has it mapped since it was read.
const NO_HOME: AnonPlace = AnonPlace {
    area: u64::MAX,
    page: 0,
};

/// Where an unused cluster is on its way to being discarded.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ClusterDiscard {
    /// Nothing to discard; the cluster's free slots can be handed out.
    None,
    /// The last slot in use was freed and the storage has not been told.
    Pending,
    /// The discard is being issued.
    Issuing,
}

impl SlotCluster {
    /// A cluster whose first `usable` slots exist; the rest lie beyond the
    /// area's capacity and are absent from `refs`.
    fn try_new(usable: usize) -> Result<Self, SwapError> {
        // TcbVec reserve is infallible (panics on OOM).
        let mut refs = TcbVec::new();
        refs.reserve(usable);
        refs.resize(usable, 0);
        let mut memcgs = TcbVec::new();
        memcgs.reserve(usable);
        memcgs.resize(usable, 0);
        let mut shadows = TcbVec::new();
        shadows.reserve(usable);
        shadows.resize(usable, 0);
        let mut pages = TcbVec::new();
        pages.reserve(usable);
        pages.resize(usable, 0);
        Ok(Self {
            refs,
            memcgs,
            shadows,
            pages,
            homes: TcbVec::new(),
            cached: 0,
            free: usable,
            bad: 0,
            discard: ClusterDiscard::None,
        })
    }

    /// No slot of the cluster is in use.
    fn is_unused(&self) -> bool {
        self.free + self.bad == self.refs.len()
    }

    /// The first run of `n` free slots, or the longest shorter one, as
    /// `(start, length)`. A length of 0 means the cluster is full.
    fn find_run(&self, n: usize) -> (usize, usize) {
        let mut best = (0, 0);
        let mut start = 0;
        while start < self.refs.len() {
            if self.refs[start] != 0 {
                start += 1;
                continue;
            }
            let mut len = 1;
            while len < n && self.refs.get(start + len) == Some(&0) {
                len += 1;
            }
            if len > best.1 {
                best = (start, len);
                if len == n {
                    break;
                }
            }
            start += len;
        }
        best
    }
}

/// What dropping one reference to a slot did.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum SlotPut {
    /// The slot was free or already retiring; nothing changed.
    Stale,
    /// Other swap PTEs still name the slot.
    Shared,
    /// That was the last reference, but the swap cache has the page, which keeps the slot.
    Cached,
    /// That was the last reference. The slot is now retiring: the caller
    /// discards its backend copy, then returns it with
    /// [`SlotAllocator::free_slot`].
    Last,
}

/// Allocates **contiguous runs** of swap slots for batched write-out and
/// counts the references to each slot.
///
/// Slots are a linear index space `[0, high_water)`, divided into clusters.
/// A run of `n` slots is `[base, base+n)` with all `n` free and inside one
/// cluster; the search is first-fit, so freed space is reused before the
/// high-water mark moves. A slot is handed out with one reference, the swap
/// PTE about to be written. `fork` copies swap PTEs, each copy taking
/// another reference (Linux `swap_duplicate`), and the slot is reusable once
/// the last of them is dropped (Linux `swap_free`).
#[derive(Debug)]
pub(crate) struct SlotAllocator {
    /// Hard capacity in pages (`None` = unbounded legacy area). A
    /// bounded area reports full exactly like a Linux swap area of
    /// that size, so priority fill and OOM see a real limit.
    capacity: Option<u64>,
    /// One past the highest slot in use. Slots `>= high_water` are free.
    high_water: u64,
    /// Slots in use: referenced, retiring, or the swap cache's.
    used: u64,
    /// Those that are [`SLOT_ONLY_CACHED`].
    only_cached: u64,
    /// Slots that are [`SLOT_BAD`].
    bad: u64,
    /// Every cluster below this index is full.
    first_free: usize,
    /// Discard a cluster before its slots are reused once they all were
    /// freed (Linux `SWP_PAGE_DISCARD`).
    discard_clusters: bool,
    /// Clusters that are [`ClusterDiscard::Pending`].
    pending_discards: usize,
    clusters: TcbVec<SlotCluster>,
}

impl SlotAllocator {
    const fn new() -> Self {
        Self {
            capacity: None,
            high_water: 0,
            used: 0,
            only_cached: 0,
            bad: 0,
            first_free: 0,
            discard_clusters: false,
            pending_discards: 0,
            clusters: TcbVec::new(),
        }
    }

    /// An area of `capacity_pages`, with the reference counts of every slot
    /// allocated now: a bounded area is filled under memory pressure, where
    /// growing them could fail.
    fn try_with_capacity(capacity_pages: u64) -> Result<Self, SwapError> {
        let capacity = capacity_pages.min(SwapPte::MAX_OFFSET);
        let mut slots = Self {
            capacity: Some(capacity),
            ..Self::new()
        };
        let count = usize::try_from(capacity.div_ceil(SLOTS_PER_CLUSTER as u64))
            .map_err(|_| SwapError::NoSlots)?;
        slots.clusters.reserve(count);
        for _ in 0..count {
            slots.push_cluster()?;
        }
        Ok(slots)
    }

    /// Take a free slot out of use for good.
    fn mark_bad(&mut self, slot: u64) {
        let Some(count) = self.count_mut(slot) else {
            return;
        };
        if *count != 0 {
            return;
        }
        *count = SLOT_BAD;
        let cluster = &mut self.clusters[(slot / SLOTS_PER_CLUSTER as u64) as usize];
        cluster.free -= 1;
        cluster.bad += 1;
        self.bad += 1;
    }

    /// Slots that can hold a page; `None` for an unbounded area.
    fn usable(&self) -> Option<u64> {
        self.capacity.map(|capacity| capacity - self.bad)
    }

    /// Take one cluster off the pending list to be discarded, as
    /// `(first slot, length)`. It stays out of use until
    /// [`Self::finish_discard`].
    fn start_discard(&mut self) -> Option<(u64, u64)> {
        if self.pending_discards == 0 {
            return None;
        }
        let index = self
            .clusters
            .iter()
            .position(|cluster| cluster.discard == ClusterDiscard::Pending)?;
        self.pending_discards -= 1;
        self.clusters[index].discard = ClusterDiscard::Issuing;
        Some((
            index as u64 * SLOTS_PER_CLUSTER as u64,
            self.clusters[index].refs.len() as u64,
        ))
    }

    /// The discard of the cluster starting at `base` is done.
    fn finish_discard(&mut self, base: u64) {
        let index = (base / SLOTS_PER_CLUSTER as u64) as usize;
        if let Some(cluster) = self.clusters.get_mut(index) {
            cluster.discard = ClusterDiscard::None;
        }
    }

    /// Append the next cluster, clipped to the capacity.
    fn push_cluster(&mut self) -> Result<(), SwapError> {
        let base = self.clusters.len() as u64 * SLOTS_PER_CLUSTER as u64;
        let limit = self.capacity.unwrap_or(SwapPte::MAX_OFFSET);
        let usable = limit.saturating_sub(base).min(SLOTS_PER_CLUSTER as u64) as usize;
        if usable == 0 {
            return Err(SwapError::NoSlots);
        }
        let cluster = SlotCluster::try_new(usable)?;
        self.clusters.reserve(1);
        self.clusters.push(cluster);
        Ok(())
    }

    /// Allocate exactly `n` contiguous slots and return the first.
    fn alloc_run(&mut self, n: usize) -> Result<u64, SwapError> {
        if n == 0 {
            return Ok(self.high_water); // empty run — degenerate but valid
        }
        match self.find_extent(n, usize::MAX)? {
            (base, len) if len == n => {
                self.claim(base, len);
                Ok(base)
            }
            _ => Err(SwapError::NoSlots),
        }
    }

    /// Allocate a run of up to `max` contiguous slots, as `(base, length)`.
    /// A fragmented area returns a shorter run instead of failing while it
    /// still has free slots, as Linux falls back to smaller folios.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    fn alloc_extent(&mut self, max: usize) -> Result<(u64, usize), SwapError> {
        let (base, len) = self.find_extent(max, EXTENT_SCAN_CLUSTERS)?;
        self.claim(base, len);
        Ok((base, len))
    }

    /// The first run of `n` free slots; or, once `patience` partly used
    /// clusters could not supply one, the longest shorter run among them.
    fn find_extent(&mut self, n: usize, patience: usize) -> Result<(u64, usize), SwapError> {
        if n == 0 || n > SLOTS_PER_CLUSTER {
            return Err(SwapError::NoSlots);
        }
        let mut best = (0u64, 0usize);
        let mut examined = 0usize;
        let mut index = self.first_free;
        loop {
            if index == self.clusters.len() {
                // Everything there is has been examined. Growing gives an
                // empty cluster; when that is impossible (a bounded area,
                // or no memory) the shorter run found so far still serves.
                if self.push_cluster().is_err() {
                    break;
                }
            }
            let cluster = &self.clusters[index];
            if cluster.free == 0 {
                if index == self.first_free {
                    self.first_free += 1;
                }
                index += 1;
                continue;
            }
            if cluster.discard != ClusterDiscard::None {
                index += 1;
                continue;
            }
            let (start, len) = cluster.find_run(n);
            if len > best.1 {
                best = (index as u64 * SLOTS_PER_CLUSTER as u64 + start as u64, len);
            }
            examined += 1;
            if best.1 == n || examined >= patience {
                break;
            }
            index += 1;
        }
        if best.1 == 0 {
            return Err(SwapError::NoSlots);
        }
        Ok(best)
    }

    /// Give every slot of a free run its first reference.
    fn claim(&mut self, base: u64, len: usize) {
        let index = (base / SLOTS_PER_CLUSTER as u64) as usize;
        let start = (base % SLOTS_PER_CLUSTER as u64) as usize;
        let cluster = &mut self.clusters[index];
        for count in &mut cluster.refs[start..start + len] {
            debug_assert_eq!(*count, 0, "claimed a swap slot in use");
            *count = 1;
        }
        cluster.shadows[start..start + len].fill(0);
        // Until [`Self::written`].
        cluster.pages[start..start + len].fill(crate::swap_cache::BUSY);
        cluster.free -= len;
        self.used += len as u64;
        self.high_water = self.high_water.max(base + len as u64);
    }

    fn count_mut(&mut self, slot: u64) -> Option<&mut u32> {
        let index = usize::try_from(slot / SLOTS_PER_CLUSTER as u64).ok()?;
        self.clusters
            .get_mut(index)?
            .refs
            .get_mut((slot % SLOTS_PER_CLUSTER as u64) as usize)
    }

    /// What the page of `slot` left behind ([`SlotCluster::shadows`]).
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    fn shadow_mut(&mut self, slot: u64) -> Option<&mut u32> {
        let index = usize::try_from(slot / SLOTS_PER_CLUSTER as u64).ok()?;
        self.clusters
            .get_mut(index)?
            .shadows
            .get_mut((slot % SLOTS_PER_CLUSTER as u64) as usize)
    }

    /// The memory cgroup charged for `slot`; 0 for none.
    fn memcg_mut(&mut self, slot: u64) -> Option<&mut u16> {
        let index = usize::try_from(slot / SLOTS_PER_CLUSTER as u64).ok()?;
        self.clusters
            .get_mut(index)?
            .memcgs
            .get_mut((slot % SLOTS_PER_CLUSTER as u64) as usize)
    }

    /// Record that `memcg` is charged for `slot`, and return which cgroup was.
    /// The charge goes with the slot: whoever frees it uncharges.
    fn set_memcg(&mut self, slot: u64, memcg: u32) -> u32 {
        self.memcg_mut(slot)
            .map_or(0, |at| u32::from(core::mem::replace(at, memcg as u16)))
    }

    /// What the swap cache has for `slot`.
    pub(crate) fn page_mut(&mut self, slot: u64) -> Option<&mut u64> {
        let index = usize::try_from(slot / SLOTS_PER_CLUSTER as u64).ok()?;
        self.clusters
            .get_mut(index)?
            .pages
            .get_mut((slot % SLOTS_PER_CLUSTER as u64) as usize)
    }

    /// Have memory for what [`Self::set_merged`] notes of `slot`, which is in use. `false` if
    /// there is none.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    fn reserve_homes(&mut self, slot: u64) -> bool {
        let index = (slot / SLOTS_PER_CLUSTER as u64) as usize;
        let Some(cluster) = self.clusters.get_mut(index) else {
            return false;
        };
        if cluster.homes.is_empty() {
            let slots = cluster.refs.len();
            if cluster.homes.try_reserve_exact(slots).is_err() {
                return false;
            }
            cluster.homes.resize(slots, NOT_MERGED);
        }
        true
    }

    /// A page that KSM merged went to `slot`: the entries that name it can be of areas that
    /// have nothing to do with each other. [`Self::reserve_homes`] was called for it.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    fn set_merged(&mut self, slot: u64) {
        let index = (slot / SLOTS_PER_CLUSTER as u64) as usize;
        let homes = self
            .clusters
            .get_mut(index)
            .map(|cluster| &mut cluster.homes);
        let at = (slot % SLOTS_PER_CLUSTER as u64) as usize;
        if let Some(home) = homes.and_then(|homes| homes.get_mut(at)) {
            *home = NO_HOME;
        }
    }

    /// Whether the page of `slot` belongs to `place`. That of a slot which no merged page
    /// went to belongs to all who name it, which are forks of each other. Any other belongs
    /// to who has it mapped first.
    pub(crate) fn is_at_home(&mut self, slot: u64, place: AnonPlace) -> bool {
        match self.home_mut(slot) {
            Some(home) if *home == NO_HOME => {
                *home = place;
                true
            }
            Some(home) => *home == place,
            None => true,
        }
    }

    /// The page of `slot` left memory, or its cache. The next one that is read from there is
    /// a new page.
    pub(crate) fn forget_home(&mut self, slot: u64) {
        if let Some(home) = self.home_mut(slot) {
            *home = NO_HOME;
        }
    }

    /// Whether a merged page went to `slot`.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn is_merged(&mut self, slot: u64) -> bool {
        self.home_mut(slot).is_some()
    }

    /// `None` if no merged page went to `slot`.
    fn home_mut(&mut self, slot: u64) -> Option<&mut AnonPlace> {
        let index = usize::try_from(slot / SLOTS_PER_CLUSTER as u64).ok()?;
        self.clusters
            .get_mut(index)?
            .homes
            .get_mut((slot % SLOTS_PER_CLUSTER as u64) as usize)
            .filter(|home| **home != NOT_MERGED)
    }

    /// The page of `slot` came into the cache, or left it.
    pub(crate) fn count_cached(&mut self, slot: u64, more: bool) {
        let index = (slot / SLOTS_PER_CLUSTER as u64) as usize;
        if let Some(cluster) = self.clusters.get_mut(index) {
            if more {
                cluster.cached += 1;
            } else {
                cluster.cached -= 1;
            }
        }
    }

    /// How many pages the cache has of the cluster that `slot` lies in, and the first slot of
    /// the next cluster. `None` behind the last one.
    pub(crate) fn cached_near(&self, slot: u64) -> Option<(u32, u64)> {
        let index = slot / SLOTS_PER_CLUSTER as u64;
        let cluster = self.clusters.get(usize::try_from(index).ok()?)?;
        Some((cluster.cached, (index + 1) * SLOTS_PER_CLUSTER as u64))
    }

    /// One past the highest slot in use.
    pub(crate) fn end(&self) -> u64 {
        self.high_water
    }

    /// The slots `[base, base + len)`, which were allocated together, hold what they are
    /// to: they may be read now.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    fn written(&mut self, base: u64, len: usize) {
        for slot in base..base + len as u64 {
            if let Some(page) = self.page_mut(slot) {
                debug_assert_eq!(*page, crate::swap_cache::BUSY);
                *page = 0;
            }
        }
    }

    /// Have a slot of a page of the cache named by `entries` more swap entries
    /// (`folio_dup_swap`). `false`, and nothing changed, if it cannot be.
    pub(crate) fn dup_cached(&mut self, slot: u64, entries: u32) -> bool {
        match self.count_mut(slot) {
            Some(count) if *count == SLOT_ONLY_CACHED => {
                *count = entries;
                self.only_cached -= 1;
                true
            }
            Some(count) if (1..SLOT_REFS_MAX - entries).contains(&*count) => {
                *count += entries;
                true
            }
            _ => false,
        }
    }

    /// The page of `slot` has left the cache. Whether nothing else had the slot; it is
    /// retiring then, as after [`SlotPut::Last`].
    pub(crate) fn retire_cached(&mut self, slot: u64) -> bool {
        match self.count_mut(slot) {
            Some(count) if *count == SLOT_ONLY_CACHED => {
                *count = SLOT_RETIRING;
                self.only_cached -= 1;
                true
            }
            _ => false,
        }
    }

    /// References to `slot`; 0 for a free or retiring slot, and one that only the swap
    /// cache has.
    pub(crate) fn refs(&mut self, slot: u64) -> u32 {
        match self.count_mut(slot) {
            Some(count) if *count <= SLOT_REFS_MAX => *count,
            _ => 0,
        }
    }

    /// Take another reference to a slot in use (Linux `swap_duplicate`).
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    fn dup(&mut self, slot: u64) -> Result<(), SwapError> {
        match self.count_mut(slot) {
            Some(count) if (1..SLOT_REFS_MAX).contains(&*count) => {
                *count += 1;
                Ok(())
            }
            _ => Err(SwapError::SlotNotFound),
        }
    }

    /// Drop one reference (Linux `swap_entry_free`). See [`SlotPut`].
    fn put(&mut self, slot: u64) -> SlotPut {
        let cached = self
            .page_mut(slot)
            .is_some_and(|word| crate::swap_cache::has_page(*word));
        match self.count_mut(slot) {
            Some(count) if *count == 1 && cached => {
                *count = SLOT_ONLY_CACHED;
                self.only_cached += 1;
                SlotPut::Cached
            }
            Some(count) if *count == 1 => {
                *count = SLOT_RETIRING;
                SlotPut::Last
            }
            Some(count) if (2..=SLOT_REFS_MAX).contains(&*count) => {
                *count -= 1;
                SlotPut::Shared
            }
            _ => SlotPut::Stale,
        }
    }

    /// Make a slot free: one that is retiring, or one a caller allocated and
    /// never published. A free slot is left alone.
    fn free_slot(&mut self, slot: u64) {
        let Some(count) = self.count_mut(slot) else {
            return;
        };
        if *count == 0 || *count == SLOT_BAD {
            return;
        }
        *count = 0;
        let index = (slot / SLOTS_PER_CLUSTER as u64) as usize;
        let cluster = &mut self.clusters[index];
        let page = &mut cluster.pages[(slot % SLOTS_PER_CLUSTER as u64) as usize];
        debug_assert!(!crate::swap_cache::has_page(*page), "freed a cached slot");
        *page = 0;
        cluster.free += 1;
        if let Some(home) = (cluster.homes).get_mut((slot % SLOTS_PER_CLUSTER as u64) as usize) {
            *home = NOT_MERGED;
        }
        if cluster.is_unused() {
            cluster.homes = TcbVec::new();
        }
        if self.discard_clusters && cluster.is_unused() {
            cluster.discard = ClusterDiscard::Pending;
            self.pending_discards += 1;
        }
        self.first_free = self.first_free.min(index);
        self.used -= 1;
        self.lower_high_water();
    }

    fn free_slots(&mut self, slots: &[SwapSlot]) {
        // Highest first, so that a run at the tail lowers the high-water
        // mark step by step instead of being skipped over at the end.
        for slot in slots.iter().rev() {
            self.free_slot(slot.raw());
        }
    }

    /// Move the high-water mark down to just past the highest slot in use.
    fn lower_high_water(&mut self) {
        if self.used == 0 {
            self.high_water = 0;
            return;
        }
        while self.high_water != 0 {
            let top = self.high_water - 1;
            let index = (top / SLOTS_PER_CLUSTER as u64) as usize;
            let cluster = &self.clusters[index];
            if cluster.is_unused() {
                self.high_water = index as u64 * SLOTS_PER_CLUSTER as u64;
                continue;
            }
            if !matches!(
                cluster.refs[(top % SLOTS_PER_CLUSTER as u64) as usize],
                0 | SLOT_BAD
            ) {
                break;
            }
            self.high_water = top;
        }
    }

    /// The high-water mark and the free slots below it.
    fn stats(&self) -> (u64, usize) {
        (self.high_water, (self.high_water - self.used) as usize)
    }
}

// ── Global swap state ──────────────────────────────────────────────

/// Maximum number of swap areas, bounded by the 5-bit `swap_type` PTE field, whose last
/// value is for [`POISONED`] (Linux's `MAX_SWAPFILES` leaves out such ones too).
pub const MAX_SWAP_AREAS: usize = SwapPte::MAX_TYPE as usize;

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
    /// Pages the area can hold, bad ones excluded (the size `/proc/swaps`
    /// shows). `None` = unbounded legacy area.
    pub capacity_pages: Option<u64>,
    /// Slots in use.
    pub resident: u64,
    pub pages_out: u64,
    pub pages_in: u64,
    /// Pages migrated into this area by bulk tier moves.
    pub pages_moved_in: u64,
    /// New pages may go there; false while a swapoff empties it.
    pub writable: bool,
}

/// One swap area: a backing store, its own slot allocator, a priority, and
/// per-area counters. Higher `priority` is preferred by the swap-out allocator
/// (Linux `swapon -p`); an area's index is the `swap_type` stamped into its
/// pages' PTEs.
pub(crate) struct SwapArea {
    pub(crate) backend: Arc<dyn SwapBackend>,
    /// [`SwapBackend::synchronous`].
    pub(crate) synchronous: bool,
    /// [`SwapBackend::rotational`].
    rotational: bool,
    tier: SwapTier,
    pub(crate) slots: SlotAllocator,
    /// Read only by the x86_64 swap-out allocator; aarch64 paging is a stub.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    priority: i32,
    /// New pages may be written here. Clear while swapoff empties the area
    /// (Linux `SWP_WRITEOK`).
    writable: bool,
    /// When a slot was last allocated here, in allocations: areas of equal
    /// priority take turns.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    last_turn: u64,
    /// Cluster discards being issued.
    discards_in_flight: u32,
    /// Total pages ever paged out, for `swap_stats`.
    pages_out: u64,
    /// Total pages ever read back, for `swap_stats`.
    pub(crate) pages_in: u64,
    /// Total pages migrated in from another tier, for `swap_stats`.
    pages_moved_in: u64,
}

impl SwapArea {
    fn new(backend: Arc<dyn SwapBackend>, priority: i32) -> Self {
        Self::tiered(
            backend,
            priority,
            SwapTier::CompressedRam,
            SlotAllocator::new(),
        )
    }

    fn tiered(
        backend: Arc<dyn SwapBackend>,
        priority: i32,
        tier: SwapTier,
        slots: SlotAllocator,
    ) -> Self {
        Self {
            synchronous: backend.synchronous(),
            rotational: backend.rotational(),
            backend,
            tier,
            slots,
            priority,
            writable: true,
            last_turn: 0,
            discards_in_flight: 0,
            pages_out: 0,
            pages_in: 0,
            pages_moved_in: 0,
        }
    }
}

/// The kernel-wide swap configuration: up to [`MAX_SWAP_AREAS`] prioritized
/// areas indexed by `swap_type`.
pub(crate) struct SwapAreas {
    areas: [Option<SwapArea>; MAX_SWAP_AREAS],
    /// Allocations so far; see [`SwapArea::last_turn`].
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    turn: u64,
    /// The slot of each page in the swap cache.
    pub(crate) frames: crate::swap_cache::FrameIndex,
    /// Where reclaim goes on in the swap cache.
    pub(crate) clock: crate::swap_cache::Place,
}

impl SwapAreas {
    const fn new() -> Self {
        Self {
            areas: [const { None }; MAX_SWAP_AREAS],
            turn: 0,
            frames: crate::swap_cache::FrameIndex::new(),
            clock: crate::swap_cache::Place::START,
        }
    }

    /// `vm_swap_full`: more than half of the slots are in use, so that a page that is in
    /// memory again had better let go of its own. An area without a size is never full.
    pub(crate) fn is_half_full(&self) -> bool {
        let (mut used, mut usable) = (0, 0);
        for area in self.areas.iter().flatten().filter(|area| area.writable) {
            let Some(slots) = area.slots.usable() else {
                return false;
            };
            used += area.slots.used;
            usable += slots;
        }
        usable.saturating_sub(used) * 2 < usable
    }

    /// The memory cgroup that the page of `entry` was charged to, and what it left behind.
    pub(crate) fn left_behind(&mut self, entry: SwapPte) -> (u32, u32) {
        let Some(area) = self.area_mut(entry.swap_type) else {
            return (0, 0);
        };
        let memcg = area.slots.memcg_mut(entry.offset).map_or(0, |at| *at);
        let shadow = area.slots.shadow_mut(entry.offset).map_or(0, |at| *at);
        (u32::from(memcg), shadow)
    }

    /// The page of `entry`, which the cache has, is the one at `phys` from now on. `state` are
    /// the low bits of its word, beside those that stay.
    pub(crate) fn replace_page(&mut self, entry: SwapPte, phys: PhysAddr, state: u64) {
        let area = self.area_mut(entry.swap_type);
        if let Some(word) = area.and_then(|area| area.slots.page_mut(entry.offset)) {
            *word = crate::swap_cache::moved(*word, phys, state);
        }
    }

    /// The page of `entry` leaves `shadow` behind.
    pub(crate) fn remember(&mut self, entry: SwapPte, shadow: u32) {
        let area = self.area_mut(entry.swap_type);
        if let Some(at) = area.and_then(|area| area.slots.shadow_mut(entry.offset)) {
            *at = shadow;
        }
    }

    /// True once any area has a backend.
    fn any_installed(&self) -> bool {
        self.areas.iter().any(|a| a.is_some())
    }

    /// Allocate a run of up to `max` slots from the highest-priority area
    /// with a free slot, so an area is filled before a lower-priority one is
    /// used even when its free space is too fragmented for the whole run.
    /// Areas of equal priority take turns, run by run. Returns
    /// `(swap_type, base_slot, length, backend)`.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    fn alloc_extent_by_priority(
        &mut self,
        max: usize,
    ) -> Result<(u8, u64, usize, Arc<dyn SwapBackend>), SwapError> {
        let mut tried = [false; MAX_SWAP_AREAS];
        loop {
            // The next area in order; `NoSlots` once none is left.
            let (index, area) = self
                .areas
                .iter_mut()
                .enumerate()
                .filter_map(|(index, area)| area.as_mut().map(|area| (index, area)))
                .filter(|(index, area)| area.writable && !tried[*index])
                .min_by_key(|(_, area)| (core::cmp::Reverse(area.priority), area.last_turn))
                .ok_or(SwapError::NoSlots)?;
            tried[index] = true;
            if let Ok((base, len)) = area.slots.alloc_extent(max) {
                self.turn += 1;
                area.last_turn = self.turn;
                return Ok((index as u8, base, len, area.backend.clone()));
            }
        }
    }

    pub(crate) fn area_mut(&mut self, ty: u8) -> Option<&mut SwapArea> {
        self.areas.get_mut(ty as usize).and_then(|a| a.as_mut())
    }

    #[cfg(target_arch = "x86_64")]
    fn backend_of(&self, ty: u8) -> Option<Arc<dyn SwapBackend>> {
        self.areas
            .get(ty as usize)
            .and_then(|a| a.as_ref())
            .map(|a| a.backend.clone())
    }
}

pub(crate) static SWAP: IrqSafeSpinLock<SwapAreas> = IrqSafeSpinLock::new(SwapAreas::new());

/// Snapshot of swap counters for `/proc`-style diagnostics + tests.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SwapStats {
    /// Slots in use: paged out and not yet faulted in, or being written. A
    /// slot that `fork` shared between several swap PTEs counts once.
    pub resident: u64,
    /// Slots ever handed out (high-water mark of the allocator).
    pub slots_high_water: u64,
    /// Slots currently on the free list (reusable).
    pub slots_free: usize,
    /// Total page-out events since boot.
    pub pages_out: u64,
    /// Total page-in events since boot.
    pub pages_in: u64,
    /// Total pages migrated between tiers since boot.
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

/// Whether the pass of `ctx` may write a compressed page to its device. A task that
/// reclaims itself and may not wait for a device leaves that to kswapd.
fn may_write_back(ctx: &crate::reclaim::ReclaimCtx) -> bool {
    use crate::reclaim::ReclaimFlags;

    !(ctx.flags).contains(ReclaimFlags::DIRECT.union(ReclaimFlags::NO_SWAP))
}

fn swap_shrinker_count(ctx: &crate::reclaim::ReclaimCtx) -> usize {
    if !may_write_back(ctx) {
        return 0;
    }
    let pages = backend_snapshot()
        .iter()
        .flatten()
        .map(|b| b.reclaimable_pages())
        .fold(0usize, usize::saturating_add);
    crate::slab::share_of_node(ctx, pages)
}

fn swap_shrinker_scan(ctx: &crate::reclaim::ReclaimCtx, max_pages: usize) -> usize {
    if !may_write_back(ctx) {
        return 0;
    }
    let mut demoted = 0usize;
    for backend in backend_snapshot().iter().flatten() {
        if demoted >= max_pages {
            break;
        }
        demoted = demoted.saturating_add(backend.shrink(ctx, max_pages - demoted));
    }
    demoted.min(max_pages)
}

/// The pages that [`compact_backends`] could free.
pub(crate) fn compactable_pages() -> usize {
    (backend_snapshot().iter().flatten())
        .map(|backend| backend.compactable_pages())
        .fold(0, usize::saturating_add)
}

/// Have the swap areas in memory move their compressed pages together, until up to
/// `max_pages` pages are free. Returns how many are.
pub(crate) fn compact_backends(max_pages: usize) -> usize {
    let mut freed = 0;
    for backend in backend_snapshot().iter().flatten() {
        if freed >= max_pages {
            break;
        }
        freed += backend.compact(max_pages - freed);
    }
    freed
}

/// Register the swap-cache shrinker with reclaim (Linux registers
/// zswap's shrinker at init). Idempotent by name in the registry, so
/// every area-install path may call it. This is what lets kswapd /
/// direct reclaim demote zswap's compressed pool to the block tier
/// under pressure instead of only at the accept threshold.
fn ensure_swap_shrinker() {
    crate::reclaim::register_shrinker(crate::reclaim::Shrinker {
        name: "zswap",
        holds: crate::reclaim::Holds::Other,
        count: swap_shrinker_count,
        scan: swap_shrinker_scan,
    });
    crate::zram::register_shrinker();
}

/// Install the primary swap area (`swap_type` 0) at priority 0, replacing any
/// prior area 0 (whose live slots become unrecoverable, so only swap at
/// well-defined boundaries — boot / test setup). Additional prioritized areas
/// are added with [`add_swap_area`].
pub fn install_backend<B: SwapBackend>(backend: B) {
    crate::swap_cache::forget_area(0);
    {
        let mut swap = SWAP.lock();
        swap.areas[0] = Some(SwapArea::new(Arc::new(backend), 0));
        note_total(&swap.areas);
    }
    ensure_swap_shrinker();
}

/// Register an additional prioritized swap area, returning its `swap_type` id,
/// or `None` if all [`MAX_SWAP_AREAS`] slots are occupied. Higher `priority` is
/// preferred by the swap-out allocator (Linux `swapon -p`), so a fast area fills
/// before a slower one.
pub fn add_swap_area<B: SwapBackend>(backend: B, priority: i32) -> Option<u8> {
    let installed = {
        let mut swap = SWAP.lock();
        let mut found = None;
        for i in 0..MAX_SWAP_AREAS {
            if swap.areas[i].is_none() {
                swap.areas[i] = Some(SwapArea::new(Arc::new(backend), priority));
                found = Some(i as u8);
                break;
            }
        }
        note_total(&swap.areas);
        found
    };
    if installed.is_some() {
        ensure_swap_shrinker();
    }
    installed
}

/// Register a tier-labelled, capacity-bounded swap area. This is the
/// form `swapon(2)` will use: the area fills by priority, reports
/// full at `capacity_pages`, and bulk tier moves can target it by
/// the returned `swap_type`. `None` when every area id is taken or the
/// slot reference counts cannot be allocated.
pub fn add_swap_area_tiered<B: SwapBackend>(
    backend: B,
    priority: i32,
    tier: SwapTier,
    capacity_pages: u64,
) -> Option<u8> {
    activate_swap_area(SwapAreaSpec {
        backend: Arc::new(backend),
        priority,
        tier,
        capacity_pages,
        bad_slots: &[],
        discard_clusters: false,
    })
    .ok()
}

/// What [`activate_swap_area`] is to install.
pub struct SwapAreaSpec<'a> {
    pub backend: Arc<dyn SwapBackend>,
    pub priority: i32,
    pub tier: SwapTier,
    /// Slots of the area, bad ones included.
    pub capacity_pages: u64,
    /// Slots that must never be used.
    pub bad_slots: &'a [u64],
    /// Hand freed clusters to [`SwapBackend::discard_range`] before they are
    /// used again (Linux `SWAP_FLAG_DISCARD_PAGES`).
    pub discard_clusters: bool,
}

impl core::fmt::Debug for SwapAreaSpec<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SwapAreaSpec")
            .field("backend", &self.backend.name())
            .field("priority", &self.priority)
            .field("capacity_pages", &self.capacity_pages)
            .finish_non_exhaustive()
    }
}

/// Why [`activate_swap_area`] failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ActivateSwapError {
    /// All [`MAX_SWAP_AREAS`] ids are taken.
    TableFull,
    /// The slot reference counts could not be allocated.
    NoMemory,
    /// The area has no usable slot.
    Empty,
}

/// Install a swap area and let page-out use it, returning its `swap_type`
/// (the `swapon(2)` core).
pub fn activate_swap_area(spec: SwapAreaSpec<'_>) -> Result<u8, ActivateSwapError> {
    // Sized by the area, so built before the lock is taken.
    let mut slots = SlotAllocator::try_with_capacity(spec.capacity_pages)
        .map_err(|_| ActivateSwapError::NoMemory)?;
    for slot in spec.bad_slots {
        slots.mark_bad(*slot);
    }
    if slots.usable() == Some(0) {
        return Err(ActivateSwapError::Empty);
    }
    slots.discard_clusters = spec.discard_clusters;
    let area = SwapArea::tiered(spec.backend, spec.priority, spec.tier, slots);
    let index = {
        let mut swap = SWAP.lock();
        let index = swap
            .areas
            .iter()
            .position(Option::is_none)
            .ok_or(ActivateSwapError::TableFull)?;
        swap.areas[index] = Some(area);
        note_total(&swap.areas);
        index
    };
    ensure_swap_shrinker();
    Ok(index as u8)
}

/// Stop, or resume, writing pages to an area. `swapoff(2)` stops first, reads
/// every page back and then removes the area; it resumes when it gives up.
/// `false` when there is no such area or it already is in that state, so of
/// two concurrent swapoffs only one proceeds.
pub fn set_swap_area_writable(swap_type: u8, writable: bool) -> bool {
    let mut swap = SWAP.lock();
    let changed = match swap.area_mut(swap_type) {
        Some(area) if area.writable != writable => {
            area.writable = writable;
            true
        }
        _ => false,
    };
    note_total(&swap.areas);
    changed
}

/// `total_swap_pages`: the usable slots of all areas that take pages.
static TOTAL_SWAP_PAGES: AtomicU64 = AtomicU64::new(0);

/// The pages that swap has room for in all. Takes no lock.
#[inline]
pub fn total_swap_pages() -> u64 {
    TOTAL_SWAP_PAGES.load(Ordering::Relaxed)
}

/// The areas changed, or whether one takes pages.
fn note_total(areas: &[Option<SwapArea>]) {
    let total = (areas.iter().flatten())
        .filter(|area| area.writable)
        .filter_map(|area| area.slots.usable())
        .sum();
    TOTAL_SWAP_PAGES.store(total, Ordering::Relaxed);
    let rotating = (areas.iter().flatten())
        .filter(|area| area.rotational)
        .count();
    crate::swap_cache::ROTATING.store(rotating as u32, Ordering::Relaxed);
}

/// Whether some area can take another page. A hint: page-out finds out.
pub fn has_free_slots() -> bool {
    SWAP.lock().areas.iter().flatten().any(|area| {
        area.writable
            && area
                .slots
                .usable()
                .is_none_or(|usable| area.slots.used - area.slots.only_cached < usable)
    })
}

/// Slots of an area that are in use, or `None` when there is no such area.
pub fn swap_area_used(swap_type: u8) -> Option<u64> {
    SWAP.lock().area_mut(swap_type).map(|area| area.slots.used)
}

/// Issue the discards that freed clusters are waiting for (Linux
/// `swap_do_scheduled_discard`). May block on the devices, so it is called
/// with no lock held, at the start of each page-out batch.
pub fn flush_swap_discards() {
    for ty in 0..MAX_SWAP_AREAS as u8 {
        loop {
            let (backend, base, len) = {
                let mut swap = SWAP.lock();
                let Some(area) = swap.area_mut(ty) else {
                    break;
                };
                let Some((base, len)) = area.slots.start_discard() else {
                    break;
                };
                // Keeps swapoff from removing the area under the I/O.
                area.discards_in_flight += 1;
                (area.backend.clone(), base, len)
            };
            backend.discard_range(SwapSlot(base), len);
            if let Some(area) = SWAP.lock().area_mut(ty) {
                area.slots.finish_discard(base);
                area.discards_in_flight -= 1;
            }
        }
    }
}

/// Why [`remove_swap_area`] refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RemoveSwapError {
    /// No area is installed at that `swap_type`.
    NotFound,
    /// That many slots are in use, or, with 0, a cluster is being discarded.
    /// `swapoff(2)` first reads every page back with
    /// [`crate::address_space::AddressSpace::unuse_swap_area`].
    Resident(u64),
}

/// Remove the swap area at `swap_type`, freeing the id. Refuses, leaving the
/// area untouched, while a slot is in use: a swap PTE would name the area.
pub fn remove_swap_area(swap_type: u8) -> Result<(), RemoveSwapError> {
    // Dropped after the lock: it frees the area's tables.
    let _removed = {
        let mut swap = SWAP.lock();
        let slot = swap
            .areas
            .get_mut(usize::from(swap_type))
            .ok_or(RemoveSwapError::NotFound)?;
        match slot {
            None => return Err(RemoveSwapError::NotFound),
            Some(area) if area.slots.used != 0 || area.discards_in_flight != 0 => {
                return Err(RemoveSwapError::Resident(area.slots.used))
            }
            Some(_) => {
                let removed = slot.take();
                note_total(&swap.areas);
                removed
            }
        }
    };
    Ok(())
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
                capacity_pages: area.slots.usable(),
                resident: area.slots.used,
                pages_out: area.pages_out,
                pages_in: area.pages_in,
                pages_moved_in: area.pages_moved_in,
                writable: area.writable,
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
    {
        let mut swap = SWAP.lock();
        if !swap.any_installed() {
            swap.areas[0] = Some(SwapArea::new(Arc::new(ZramBackend::new()), 0));
            note_total(&swap.areas);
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
        let (hw, free) = area.slots.stats();
        stats.resident += area.slots.used;
        stats.slots_high_water += hw;
        stats.slots_free += free;
        stats.pages_out += area.pages_out;
        stats.pages_in += area.pages_in;
        stats.pages_moved += area.pages_moved_in;
        capacity = match (capacity, area.slots.usable()) {
            (Some(total), Some(area_capacity)) => Some(total + area_capacity),
            _ => None,
        };
    }
    stats.capacity_pages = capacity;
    stats
}

// ── cgroup swap accounting ─────────────────────────────────────────
//
// A swapped page counts against `memory.swap.max` of the cgroup its frame was
// charged to. The charge is recorded with the slot and given back when the slot
// is freed, whoever frees it.

/// Charge a page of swap for every victim to the cgroup its frame is charged
/// to. Drops the victims that do not fit under a `memory.swap.max`; returns the
/// cgroup charged for each of the others.
#[cfg(target_arch = "x86_64")]
fn charge_victims(victims: &mut Vec<(SwapVictim, PhysAddr)>) -> Vec<u32> {
    let wanted: Vec<u32> = victims
        .iter()
        .map(|(_, phys)| crate::memcg::of_frame(*phys))
        .collect();
    let mut charged = Vec::with_capacity(wanted.len());
    let mut fits = Vec::with_capacity(wanted.len());
    for run in wanted.chunk_by(|a, b| a == b) {
        let granted = crate::memcg::swap_charge(run[0], run.len() as u64) as usize;
        charged.extend(run.iter().take(granted));
        fits.extend((0..run.len()).map(|index| index < granted));
    }
    let mut fits = fits.into_iter();
    victims.retain(|_| fits.next().unwrap_or(false));
    charged
}

/// The pages in `frames` are about to go, and are in the slots from `base` on: keep what tells
/// whether they come back soon (`__remove_mapping`). A slot that is not used after all
/// is made anew before its next use.
#[cfg(target_arch = "x86_64")]
fn remember_pages(ty: u8, base: u64, frames: &[PhysAddr]) {
    for phys in frames {
        crate::memcg::count_event_at(*phys, VmEvent::Pswpout, 1);
    }
    let mut swap = SWAP.lock();
    let Some(area) = swap.area_mut(ty) else {
        return;
    };
    for (slot, phys) in (base..).zip(frames) {
        if let Some(shadow) = area.slots.shadow_mut(slot) {
            *shadow = crate::workingset::evicted(*phys, 1);
        }
    }
}

/// Give back charges that no slot carries.
#[cfg(target_arch = "x86_64")]
fn uncharge_each(memcgs: &[u32]) {
    for run in memcgs.chunk_by(|a, b| a == b) {
        crate::memcg::swap_uncharge(run[0], run.len() as u64);
    }
}

/// Make slots that no swap PTE names free, and give their cgroups the charge
/// back. Allocates nothing.
pub(crate) fn release_slots(ty: u8, slots: &[SwapSlot]) {
    // A batch seldom has pages of more than a few cgroups.
    const RUNS: usize = 8;
    let mut left = slots;
    while !left.is_empty() {
        let mut runs = [(0u32, 0u64); RUNS];
        let mut used = 0;
        {
            let mut swap = SWAP.lock();
            let Some(area) = swap.area_mut(ty) else {
                return;
            };
            // Highest first, so that a run at the tail lowers the high-water
            // mark step by step instead of being skipped over at the end.
            while let Some((slot, rest)) = left.split_last() {
                let memcg = area
                    .slots
                    .memcg_mut(slot.raw())
                    .map_or(0, |at| u32::from(*at));
                let run = match runs[..used].iter().position(|run| run.0 == memcg) {
                    Some(run) => run,
                    // Uncharge these first.
                    None if used == RUNS => break,
                    None => {
                        runs[used].0 = memcg;
                        used += 1;
                        used - 1
                    }
                };
                runs[run].1 += 1;
                area.slots.set_memcg(slot.raw(), 0);
                area.slots.free_slot(slot.raw());
                left = rest;
            }
        }
        for (memcg, pages) in &runs[..used] {
            crate::memcg::swap_uncharge(*memcg, *pages);
        }
    }
}

// ── Batched page-out entry point ───────────────────────────────────

/// One victim page selected for batched page-out: the address space it
/// lives in (its PML4 root) and the virtual address to unmap.
///
/// The pageout path resolves each victim's physical frame itself (via
/// `translate`) so the caller only has to name *which* mappings are
/// cold — it does not have to pre-walk the page tables.
#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SwapVictim {
    /// Physical base of the owning address space's PML4.
    pub pml4_phys: PhysAddr,
    /// Virtual address of the page to swap out (4 KiB-aligned).
    pub virt: crate::VirtAddr,
}

/// One requested page in a first-class batched page-in operation.
///
/// Every entry in a call to [`swap_in_batch`] must name the same page-table
/// root. Virtual addresses may be non-contiguous, but must be unique. The
/// returned physical-frame vector preserves request order.
#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SwapInRequest {
    /// Physical base of the owning address space's PML4.
    pub pml4_phys: PhysAddr,
    /// Virtual address whose non-present leaf contains a [`SwapPte`].
    pub virt: crate::VirtAddr,
    /// Permissions to install on the restored present leaf.
    pub flags: crate::paging::PtFlags,
}

/// Progress from executing a PSS-sized reclaim plan.
///
/// A plan may span address spaces, so it is split into same-root submissions
/// while retaining range-level batching inside each submission. If a later
/// submission fails, earlier ones remain validly swapped out and `error`
/// reports why execution stopped; callers never lose partial-progress data.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwapBatchReport {
    /// Pages present in the policy plan.
    pub planned_pages: usize,
    /// Pages handed to the low-level swap transaction before it stopped.
    pub attempted_pages: usize,
    /// Pages whose PTE/backing transition completed.
    pub swapped_pages: usize,
    /// Backend/PTE batch submissions issued.
    pub submissions: usize,
    /// First terminal error, if execution stopped early.
    pub error: Option<SwapError>,
}

#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone)]
struct SwapOutCommit {
    virt: crate::VirtAddr,
    expected_phys: PhysAddr,
    raw: u64,
    /// The present leaf the commit replaced, as its atomic exchange returned
    /// it (with every hardware A/D update up to the exchange), so a victim
    /// whose write fails or whose owner refuses it is restored exactly.
    previous: u64,
}

#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone)]
struct SwapInCommit {
    virt: crate::VirtAddr,
    expected_raw: u64,
    phys: PhysAddr,
    flags: crate::paging::PtFlags,
}

/// Atomically replace a same-root set of present 4 KiB leaves with
/// non-present swap entries under one page-table lock acquisition — the
/// unmap step of Linux `try_to_unmap_one`.
///
/// The first pass validates every expected physical frame; only then does the
/// second pass publish any swap entry. Each leaf is replaced with an atomic
/// exchange, which orders against the page walker's locked A/D assist on
/// other CPUs: an assist that lands first is in the returned `previous`
/// (Linux `ptep_get_and_clear` handing the dirty bit to the folio), and one
/// that starts after it finds a non-present leaf and faults instead of
/// writing. A CPU that cached the old translation can still store to the
/// frame until the caller's TLB shootdown completes, so the caller must not
/// read any victim for the backend before that.
#[cfg(target_arch = "x86_64")]
unsafe fn commit_swap_out_batch(
    pml4_phys: PhysAddr,
    entries: &mut [SwapOutCommit],
) -> Result<(), SwapError> {
    use crate::paging::PageTableEntry;
    use core::sync::atomic::AtomicU64;

    let _guard = crate::paging::pt_lock_for(pml4_phys).lock();
    for entry in entries.iter() {
        let leaf = walk_to_leaf(pml4_phys, entry.virt).ok_or(SwapError::MapFailed)?;
        // SAFETY: the root lock is held and walk_to_leaf returned a live slot.
        let current = PageTableEntry::from_raw(unsafe { core::ptr::read_volatile(leaf) });
        if !current.is_present() || current.addr() != entry.expected_phys {
            return Err(SwapError::MapFailed);
        }
    }
    for entry in entries.iter_mut() {
        let leaf = walk_to_leaf(pml4_phys, entry.virt).ok_or(SwapError::MapFailed)?;
        // SAFETY: the validation pass proved the leaf exists and the root lock
        // excludes every software mutator between that pass and this one. A
        // leaf is an 8-byte-aligned u64 slot in a live table, so it can be
        // accessed as an AtomicU64 (as the lazy-free walkers do).
        let slot = unsafe { &*(leaf as *const AtomicU64) };
        // Under the root lock only the hardware A/D assist can have changed
        // the validated leaf, so the frame and permissions are unchanged.
        entry.previous = slot.swap(entry.raw, Ordering::AcqRel);
    }
    Ok(())
}

/// Put back the present leaf of every committed victim marked in `keep`: one
/// the owner refused after the commit, as Linux `try_to_unmap_one` restores
/// `pteval` when `folio_try_share_anon_rmap_pte` finds a DMA pin, or every
/// victim of a batch whose backend write failed. Only a leaf still holding
/// this batch's swap entry is restored. The restored leaf is the exact value
/// the commit exchanged out (same frame, attributes and A/D bits), and its
/// frame was never freed, so no shootdown is needed for it. The owner's
/// transition records make mprotect, munmap, MADV_DONTNEED, mremap, fork,
/// migration and `remap_page` refuse these pages until the batch returns, so
/// the permissions the restored leaf grants are still the VMA's. Returns the
/// number of leaves restored.
///
/// # Safety
/// Same root contract as [`commit_swap_out_batch`]; `keep` is index-aligned
/// with `entries`, which that call committed.
#[cfg(target_arch = "x86_64")]
unsafe fn restore_swap_out_leaves(
    pml4_phys: PhysAddr,
    entries: &[SwapOutCommit],
    keep: &[bool],
) -> usize {
    let _guard = crate::paging::pt_lock_for(pml4_phys).lock();
    let mut restored = 0;
    for (entry, _) in entries.iter().zip(keep).filter(|(_, keep)| **keep) {
        let Some(leaf) = walk_to_leaf(pml4_phys, entry.virt) else {
            continue;
        };
        // SAFETY: the root lock is held and walk_to_leaf returned a live slot.
        if unsafe { core::ptr::read_volatile(leaf) } != entry.raw {
            continue;
        }
        // SAFETY: as above; the slot still holds this batch's swap entry and
        // the owner's transition record still excludes every other mutator.
        unsafe { core::ptr::write_volatile(leaf, entry.previous) };
        restored += 1;
    }
    restored
}

/// Atomically replace a same-root set of expected swap leaves with restored
/// present mappings, or with empty leaves if `map` is clear, under one
/// page-table lock acquisition.
#[cfg(target_arch = "x86_64")]
unsafe fn commit_swap_in_batch(
    pml4_phys: PhysAddr,
    entries: &[SwapInCommit],
    map: bool,
) -> Result<(), SwapError> {
    use crate::paging::{PageTableEntry, PtFlags};

    let _guard = crate::paging::pt_lock_for(pml4_phys).lock();
    for entry in entries {
        let leaf = walk_to_leaf(pml4_phys, entry.virt).ok_or(SwapError::MapFailed)?;
        // SAFETY: the root lock is held and walk_to_leaf returned a live slot.
        let current = unsafe { core::ptr::read_volatile(leaf) };
        if current != entry.expected_raw || SwapPte::decode(current).is_none() {
            return Err(SwapError::MapFailed);
        }
    }
    for entry in entries {
        let leaf = walk_to_leaf(pml4_phys, entry.virt).ok_or(SwapError::MapFailed)?;
        let restored = if map {
            PageTableEntry::new(entry.phys, entry.flags | PtFlags::PRESENT).raw()
        } else {
            0
        };
        // SAFETY: validation proved the expected swap entry is still present
        // and the root lock prevents a concurrent fault from winning midway.
        unsafe { core::ptr::write_volatile(leaf, restored) };
    }
    // A not-present -> present transition needs no remote shootdown, but this
    // CPU may retain negative paging-structure-cache state. Retire the batch
    // locally with one full non-global flush for a large run, or INVLPG each
    // requested VA for a small one.
    const LOCAL_FULL_FLUSH_THRESHOLD: usize = 32;
    if entries.len() >= LOCAL_FULL_FLUSH_THRESHOLD {
        // SAFETY: CPL=0 and every leaf above is already committed.
        unsafe { crate::paging::flush_user_tlb_local() };
    } else {
        for entry in entries {
            // SAFETY: every request VA was validated by walk_to_leaf.
            unsafe { crate::paging::invlpg(entry.virt) };
        }
    }
    Ok(())
}

/// Swap out a **batch** of victim pages in a single backend operation.
///
/// This is the headline entry point. Given up to `swap_batch_pages()`
/// cold victims (the caller — typically `reclaim.rs` — selects them),
/// it:
///
///   1. Resolves each victim's live physical frame (`translate`).
///   2. Charges each page to the swap counter of the cgroup its frame is
///      charged to; one that does not fit under `memory.swap.max` stays
///      mapped.
///   3. Allocates a **contiguous run** of swap slots for the batch, which
///      carry those charges until they are freed.
///   4. Replaces every victim PTE with a non-present swap entry in one
///      same-root page-table transaction.
///   5. Issues one TLB invalidation for the complete batch. From here on no
///      CPU can store to a victim through its user mapping.
///   6. Writes every frame to its slot in **one** `write_batch` call.
///   7. Frees the now-evicted physical frames back to the buddy.
///
/// A page that the swap cache has is in a slot already. If nobody wrote to it since it was
/// read, it goes back to that one: steps 2, 3 and 6 are not for it.
///
/// This is Linux's reclaim order (`shrink_folio_list`: `try_to_unmap`, then
/// `try_to_unmap_flush_dirty`, then `pageout`, then the free): the backend
/// snapshot is taken only once no stale translation can still write the
/// frame, so a store that raced the unmap is in the swapped copy instead of
/// being freed with the frame.
///
/// Returns the number of pages actually paged out (0 if the batch was
/// empty or every victim was already unmapped). That can be fewer than were
/// asked for: a fragmented swap area may only have a shorter contiguous run,
/// and the victims past it stay mapped. On a backend failure every
/// victim's exact leaf is restored, the whole run is released and `Err` is
/// returned with no frame freed.
///
/// The caller keeps the returned `SwapSlot` run out of band only if it
/// wants explicit readahead; the swap entries themselves live in the
/// PTEs, so a plain fault-in needs no side-table.
///
/// # Safety
///
/// The caller must atomically remove each resolved frame from its owning
/// metadata before it can be reclaimed again. In particular, calling this
/// directly on an [`crate::AddressSpace`] region without clearing its
/// `Region::phys` slots would make address-space teardown free the frames a
/// second time. Live reclaim must use the ownership-integrated AddressSpace
/// path; this primitive exists for that transaction and isolated page-table
/// tests.
#[cfg(target_arch = "x86_64")]
pub unsafe fn swap_out_batch(victims: &[SwapVictim]) -> Result<usize, SwapError> {
    // SAFETY: forwarded from the public primitive's ownership contract. The
    // no-op publisher is correct only because that contract requires the
    // caller to have detached ownership metadata itself.
    unsafe { swap_out_batch_owned(victims, None, |_, _| {}) }
}

/// One-shot callback run by the next [`swap_out_batch_owned`] after its PTE
/// commit and TLB shootdown and before its backend write (so also before its
/// publication), with no lock held, so a test can land a pin, a store or a
/// fault in that window deterministically.
#[cfg(all(target_arch = "x86_64", feature = "kernel-test"))]
static AFTER_SWAP_COMMIT: IrqSafeSpinLock<Option<fn()>> = IrqSafeSpinLock::new(None);

#[cfg(all(target_arch = "x86_64", feature = "kernel-test"))]
pub(crate) fn __test_after_swap_commit(hook: Option<fn()>) {
    *AFTER_SWAP_COMMIT.lock() = hook;
}

#[cfg(all(target_arch = "x86_64", feature = "kernel-test"))]
fn run_after_swap_commit() {
    let hook = AFTER_SWAP_COMMIT.lock().take();
    if let Some(hook) = hook {
        hook();
    }
}

/// Ownership-integrated implementation used by `AddressSpace` reclaim.
///
/// The order is Linux's (`shrink_folio_list` -> `try_to_unmap` ->
/// `try_to_unmap_flush_dirty` -> `pageout` -> free): every swap PTE is
/// committed, then one TLB shootdown retires every cached translation of the
/// batch, and only then is any victim read for the backend. A CPU store that
/// raced the unmap through a stale translation has therefore landed in the
/// frame before the snapshot, and no later CPU store can reach the frame
/// through the mapping. A fault in the window finds the owner's in-flight
/// transition record and waits for it (see `AddressSpace::demand_page_in`).
///
/// `publish` runs after the backend write succeeded and before any victim
/// frame is freed, under the owner's lock: it transfers ownership to the swap
/// entry, or refuses a victim by setting its `keep` entry. A frame pinned for
/// device or kernel access (`frame::cow::is_pinned`) is never swapped: it is
/// skipped when the batch resolves its victims (Linux `shrink_folio_list`'s
/// `folio_maybe_dma_pinned` -> `keep_locked`), and `publish` refuses a
/// committed victim that a pin, or a kernel write through the owner's
/// metadata, reached after resolution (Linux `try_to_unmap_one` backing off
/// after `folio_try_share_anon_rmap_pte`; a GUP that refaults a swap-cache
/// folio keeps it mapped). A refused victim gets its exact leaf back, its slot
/// is discarded and uncharged, its frame is not freed, and it is not counted.
/// `publish` must leave a refused victim's ownership exactly as it was.
///
/// A failed backend write restores every victim's exact leaf and releases
/// the whole run without calling `publish`; no frame is freed.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn swap_out_batch_owned(
    victims: &[SwapVictim],
    context_tag: Option<u16>,
    publish: impl FnOnce(&[(SwapVictim, PhysAddr)], &mut [bool]),
) -> Result<usize, SwapError> {
    use crate::paging::translate;

    if victims.is_empty() {
        return Ok(0);
    }
    // Cap the batch at the knob so an oversized caller list still
    // writes in bounded chunks. (We take the first `batch` here; the
    // caller loops if it has more.)
    let batch = victims.len().min(swap_batch_pages());
    let victims = &victims[..batch];
    let root = victims[0].pml4_phys;
    if victims.iter().any(|victim| {
        victim.pml4_phys != root || victim.virt.as_u64() & (ZPAGE_SIZE as u64 - 1) != 0
    }) {
        return Err(SwapError::InvalidBatch);
    }

    // ── 1. Resolve live frames. Skip victims that aren't currently
    //       mapped to a 4 KiB page (already unmapped / huge), and frames a
    //       device or the kernel holds a pin on: swapping one would let the
    //       pinned frame's later writes diverge from the swapped copy. ──
    let mut resolved: Vec<(SwapVictim, PhysAddr)> = Vec::with_capacity(batch);
    for v in victims {
        // SAFETY: `pml4_phys` is a live, identity-reachable AS root
        // (the caller owns it); `translate` only reads the tables.
        if let Some(phys) = unsafe { translate(v.pml4_phys, v.virt) } {
            if !crate::frame::cow::is_pinned(phys) {
                resolved.push((*v, phys));
            }
        }
    }
    if resolved.is_empty() {
        return Ok(0);
    }
    resolved.sort_unstable_by_key(|(victim, _)| victim.virt.as_u64());
    if resolved
        .windows(2)
        .any(|pair| pair[0].0.virt == pair[1].0.virt)
    {
        return Err(SwapError::InvalidBatch);
    }

    // Pages with a slot that holds them as they are. From here on that slot has
    // an entry for each, which `put_back` drops where the page stays after all.
    let mut cached: Vec<(SwapVictim, PhysAddr)> = Vec::new();
    let mut old_slots: Vec<SwapPte> = Vec::new();
    if crate::swap_cache::has_pages() {
        resolved.retain(|(victim, phys)| {
            if crate::swap_cache::is_writable(*phys) {
                // SAFETY: the caller's live root. A write fault finds the owner's record and
                // waits, and then makes a leaf that is still there writable.
                let unwritten = unsafe {
                    crate::paging::protect_unwritten_4kb(victim.pml4_phys, victim.virt, *phys)
                };
                if unwritten {
                    crate::swap_cache::still_unwritten(*phys);
                } else {
                    crate::swap_cache::give_up(*phys);
                }
            }
            let slot = crate::swap_cache::slot_to_go_back_to(*phys, 1);
            if let Some(entry) = slot {
                cached.push((*victim, *phys));
                old_slots.push(entry);
            }
            slot.is_none()
        });
    }

    // ── 2. Charge each page to its cgroup's swap (Linux
    //       `mem_cgroup_try_charge_swap`). Those that do not fit stay
    //       resident. ──
    flush_swap_discards();
    let memcgs = charge_victims(&mut resolved);
    if resolved.is_empty() && cached.is_empty() {
        return Err(SwapError::SwapLimit);
    }

    // ── 3. Allocate a contiguous slot run from the highest-priority area
    //       with room, and carry its backend + type. A fragmented area may
    //       only have a shorter run: the pages past it stay resident, and
    //       the caller sees them missing from the count. From here on the
    //       slots carry the charges. ──
    let run = if resolved.is_empty() {
        None
    } else {
        match alloc_slots(&memcgs) {
            Ok(run) => Some(run),
            Err(error) => {
                uncharge_each(&memcgs);
                for memcg in &memcgs {
                    crate::memcg::swap_failed(*memcg, 1);
                }
                if cached.is_empty() {
                    return Err(error);
                }
                None
            }
        }
    };
    // How many pages are to be written. They come first in what follows.
    let n = run.as_ref().map_or(0, |run| run.2);
    let (swap_type, base) = run.as_ref().map_or((0, 0), |run| (run.0, run.1));
    if run.is_some() {
        uncharge_each(&memcgs[n..]);
    }
    resolved.truncate(n);
    resolved.append(&mut cached);
    let all = resolved.len();
    let slot_run: Vec<SwapSlot> = (0..n as u64).map(|k| SwapSlot(base + k)).collect();
    let mut put_back = PutBack::new(old_slots, Put::Mapped);

    // Everything the post-commit paths need is allocated here: from the
    // commit on, the owner's transition records hold the victims, and the
    // write-failure and refusal paths below allocate nothing.
    let frames: Vec<PhysAddr> = resolved.iter().map(|(_, p)| *p).collect();
    let mut commits: Vec<SwapOutCommit> = resolved
        .iter()
        .enumerate()
        .map(|(index, (victim, phys))| SwapOutCommit {
            virt: victim.virt,
            expected_phys: *phys,
            raw: match index.checked_sub(n) {
                None => SwapPte {
                    swap_type,
                    offset: base + index as u64,
                },
                Some(old) => put_back.entries[old],
            }
            .encode(),
            previous: 0,
        })
        .collect();
    let mut keep = alloc_crate::vec![false; all];
    // Once the slots are written, a page can be read ahead from them, which the swap cache
    // has then. So those of pages that stay are let go of as any other.
    let mut kept_slots = PutBack::new(
        (slot_run.iter())
            .map(|slot| SwapPte {
                swap_type,
                offset: slot.raw(),
            })
            .collect(),
        Put::Free,
    );

    // ── 4. Unmap: atomically stamp the complete same-root PTE batch. ──
    // SAFETY: every commit names the one validated root, unique aligned VAs,
    // and the expected frames resolved immediately above.
    if unsafe { commit_swap_out_batch(root, &mut commits) }.is_err() {
        // Nothing was written or unmapped: no slot holds data.
        release_slots(swap_type, &slot_run);
        put_back.all();
        return Err(SwapError::MapFailed);
    }

    // ── 5. ONE local + residency-filtered peer invalidation for the entire
    //       batch, BEFORE any victim is read for the backend: once it
    //       returns, no CPU holds a translation through which it could store
    //       to a victim, so the snapshot below cannot miss a store (Linux
    //       `try_to_unmap_flush_dirty` before `pageout`). AddressSpace-owned
    //       callers supply its lifetime PCID; the raw compatibility entry
    //       point has no root→tag ownership proof and therefore takes the
    //       safe all-context fallback. ──
    crate::tlb_shootdown::shootdown(context_tag.map_or_else(
        crate::tlb_shootdown::ShootdownRequest::full,
        crate::tlb_shootdown::ShootdownRequest::for_tag,
    ));

    // Test seam: a pin, store or fault that arrives after the unmap, while
    // the backend write is still pending.
    #[cfg(feature = "kernel-test")]
    run_after_swap_commit();

    // ── 6. One batched write of the now-unreachable frames to the chosen
    //       area's backend. The frames stay allocated: only the owner's
    //       metadata still names them, and it keeps them Evicting. ──
    let written = run.as_ref().map_or(Ok(()), |(_, _, _, backend)| {
        count_event(VmEvent::Nrswpout, 1);
        backend.write_batch(&slot_run, &frames[..n])
    });
    if let Err(e) = written {
        // The backend left no slot populated (its all-or-nothing contract).
        // Put every victim's exact leaf back: the frames were never freed
        // and still hold the data, so no CPU loses a store and no further
        // shootdown is needed.
        keep.fill(true);
        // SAFETY: `commits` were committed under this root above and the
        // owner still holds every victim's transition record.
        unsafe { restore_swap_out_leaves(root, &commits, &keep) };
        release_slots(swap_type, &slot_run);
        put_back.all();
        return Err(e);
    }
    slots_are_written(swap_type, base, n);

    // ── 7. Publish VMA/backing ownership while every old frame is still
    //       allocated. The owner's transition records keep faults waiting
    //       and structural operations out until this callback changes
    //       Evicting -> Swapped (a fault then reads the slot just written),
    //       or refuses a victim a pin or a kernel write reached after
    //       resolution. ──
    remember_pages(swap_type, base, &frames[..n]);
    publish(&resolved, &mut keep);

    let kept = keep.iter().filter(|keep| **keep).count();
    if kept != 0 {
        // SAFETY: `commits` were committed under this root above and the
        // owner still holds every refused victim's transition record.
        unsafe { restore_swap_out_leaves(root, &commits, &keep) };
        kept_slots.where_kept(&keep[..n]);
        put_back.where_kept(&keep[n..]);
    }

    // ── 8. Free the evicted frames. The batch shootdown above already
    //       retired every translation of them. A refused victim's frame
    //       stays with its owner (and its pin). ──
    for (index, phys) in frames.iter().enumerate().filter(|(index, _)| !keep[*index]) {
        if index < n {
            count_node_event(node_for_phys(phys.raw()), VmEvent::VmscanWrite, 1);
        }
        crate::frame::free_frame(crate::frame::PhysFrame::new(*phys));
        if let Some(old) = index.checked_sub(n) {
            // The cache is the last to have it.
            crate::swap_cache::evict(put_back.entries[old], *phys, || {});
        }
    }
    let written = keep[..n].iter().filter(|keep| !**keep).count();
    count_pages_out(swap_type, written as u64);
    Ok(all - kept)
}

/// A run of slots for pages charged to `memcgs`, as many as one run has, at least one: the
/// area, the first slot, how many, and where to write. The slots have the charges.
#[cfg(target_arch = "x86_64")]
fn alloc_slots(memcgs: &[u32]) -> Result<(u8, u64, usize, Arc<dyn SwapBackend>), SwapError> {
    let mut freed_some = false;
    loop {
        let run = {
            let mut swap = SWAP.lock();
            let run = swap.alloc_extent_by_priority(memcgs.len());
            if let Ok((swap_type, base, len, _)) = &run {
                if let Some(area) = swap.area_mut(*swap_type) {
                    for (slot, memcg) in (*base..).zip(&memcgs[..*len]) {
                        area.slots.set_memcg(slot, *memcg);
                    }
                }
            }
            run
        };
        // Slots that only pages in memory still have are there to be used.
        if !matches!(run, Err(SwapError::NoSlots))
            || freed_some
            || crate::swap_cache::free_slots(memcgs.len()) == 0
        {
            return run;
        }
        freed_some = true;
    }
}

/// The run of slots `[base, base + len)` of the area `ty` holds what it is to.
#[cfg(target_arch = "x86_64")]
fn slots_are_written(ty: u8, base: u64, len: usize) {
    if let Some(area) = SWAP.lock().area_mut(ty).filter(|_| len != 0) {
        area.slots.written(base, len);
    }
}

/// Count `pages` pages that were written to the area `ty`.
#[cfg(target_arch = "x86_64")]
fn count_pages_out(ty: u8, pages: u64) {
    if let Some(area) = SWAP.lock().area_mut(ty).filter(|_| pages != 0) {
        area.pages_out += pages;
    }
}

/// The entries that pages were given for their way out, to be dropped for those that stay.
/// What that takes is allocated before anything is unmapped.
#[cfg(target_arch = "x86_64")]
struct PutBack {
    entries: Vec<SwapPte>,
    dropped: Vec<SwapPte>,
    scratch: Vec<SwapSlot>,
    how: Put,
}

#[cfg(target_arch = "x86_64")]
impl PutBack {
    /// `how` is [`Put::Mapped`] for the slot that a page came from, and [`Put::Free`] for
    /// one that it was to go to.
    fn new(entries: Vec<SwapPte>, how: Put) -> Self {
        Self {
            how,
            dropped: Vec::with_capacity(entries.len()),
            scratch: alloc_crate::vec![SwapSlot::NONE; entries.len()],
            entries,
        }
    }

    fn all(&mut self) {
        self.dropped.extend_from_slice(&self.entries);
        retire_slots(&mut self.dropped, &mut self.scratch, self.how);
    }

    fn where_kept(&mut self, keep: &[bool]) {
        let kept = self.entries.iter().zip(keep).filter(|(_, keep)| **keep);
        self.dropped.extend(kept.map(|(entry, _)| *entry));
        retire_slots(&mut self.dropped, &mut self.scratch, self.how);
    }
}

/// Swap out the page in frame `phys`, which each of `owners` (an address space
/// and its translation tag) maps, to one slot that all their swap entries name
/// (Linux `try_to_unmap` over every mapping of the folio, with a
/// `swap_duplicate` for each).
///
/// The order is that of [`swap_out_batch_owned`]: every leaf becomes the swap
/// entry, every translation is retired, and only then is the frame read for the
/// backend. `ready` is asked after the write, before any owner lets go: if it
/// says no, all leaves come back and nothing was swapped out, as after a failed
/// write. Then `publish(index)` has one owner after the other let go of the
/// frame, or keep it, and one that keeps it gets its leaf back and names the
/// slot no more. Only after the last one are the references of those that let
/// go dropped. Returns how many did.
///
/// # Safety
///
/// Every root must be live and identity-reachable. Until this returns each owner
/// must hold a transition record for its page that keeps everybody else from
/// changing its leaf, and one reference to `phys`, which `publish` hands over
/// if it returns true.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn swap_out_shared_owned(
    owners: &[(SwapVictim, u16)],
    phys: PhysAddr,
    ready: impl FnOnce() -> bool,
    mut publish: impl FnMut(usize) -> bool,
) -> Result<usize, SwapError> {
    use crate::tlb_shootdown::{shootdown, ShootdownRequest};
    /// With more address spaces than this one flush of everything is cheaper.
    const FLUSH_EACH: usize = 8;

    if owners.is_empty() {
        return Ok(0);
    }
    flush_swap_discards();
    // One page of swap, however many entries name it. If the swap cache has the page, it is
    // the one that the page came from, which holds it as it is.
    let old_slot = crate::swap_cache::slot_to_go_back_to(phys, owners.len() as u32);
    // Where to write the page, if it must be.
    let (entry, backend) = match old_slot {
        Some(entry) => (entry, None),
        None => {
            let memcg = crate::memcg::of_frame(phys);
            if crate::memcg::swap_charge(memcg, 1) == 0 {
                return Err(SwapError::SwapLimit);
            }
            let (swap_type, offset, _, backend) = alloc_slots(&[memcg]).inspect_err(|_| {
                uncharge_each(&[memcg]);
                crate::memcg::swap_failed(memcg, 1);
            })?;
            (SwapPte { swap_type, offset }, Some(backend))
        }
    };
    let swap_type = entry.swap_type;
    let slot = [SwapSlot(entry.offset)];
    // What is needed after the unmap is allocated here, as in `swap_out_batch_owned`.
    let mut put_back = PutBack::new(alloc_crate::vec![entry; owners.len()], Put::Mapped);
    // The slot came with the reference of the first owner.
    if backend.is_some() {
        if let Err(error) = swap_duplicate_batch(&put_back.entries[1..]) {
            release_slots(swap_type, &slot);
            return Err(error);
        }
    }
    // Nobody lets go of the page, so no entry is to name the slot.
    let mut give_back = |has_data: bool| match &backend {
        Some(backend) => {
            if has_data {
                backend.discard_batch(&slot);
            }
            // Frees the slot whatever its references are.
            release_slots(swap_type, &slot);
        }
        None => put_back.all(),
    };
    let merged = crate::ksm::is_merged(phys);
    if merged {
        let noted = (SWAP.lock().area_mut(swap_type))
            .is_some_and(|area| area.slots.reserve_homes(entry.offset));
        if !noted {
            give_back(false);
            return Err(SwapError::MapFailed);
        }
    }
    let mut commits: Vec<SwapOutCommit> = owners
        .iter()
        .map(|(victim, _)| SwapOutCommit {
            virt: victim.virt,
            expected_phys: phys,
            raw: entry.encode(),
            previous: 0,
        })
        .collect();

    let mut unmapped = 0;
    for ((victim, _), commit) in owners.iter().zip(commits.iter_mut()) {
        let commit = core::slice::from_mut(commit);
        // SAFETY: the caller's live root and the leaf that its record holds.
        if unsafe { commit_swap_out_batch(victim.pml4_phys, commit) }.is_err() {
            break;
        }
        unmapped += 1;
    }
    let restore = |range: core::ops::Range<usize>| {
        for ((victim, _), commit) in owners[range.clone()].iter().zip(&commits[range]) {
            let commit = core::slice::from_ref(commit);
            // SAFETY: committed under this root above, and its owner still
            // holds the record.
            unsafe { restore_swap_out_leaves(victim.pml4_phys, commit, &[true]) };
        }
    };
    if unmapped != owners.len() {
        restore(0..unmapped);
        give_back(false);
        return Err(SwapError::MapFailed);
    }
    if owners.len() <= FLUSH_EACH {
        for (_, tag) in owners {
            shootdown(ShootdownRequest::for_tag(*tag));
        }
    } else {
        shootdown(ShootdownRequest::full());
    }

    #[cfg(feature = "kernel-test")]
    run_after_swap_commit();

    let written = backend.as_ref().map_or(Ok(()), |backend| {
        count_event(VmEvent::Nrswpout, 1);
        backend.write_batch(&slot, &[phys])
    });
    if let Err(error) = written {
        restore(0..owners.len());
        give_back(false);
        return Err(error);
    }
    if !ready() {
        restore(0..owners.len());
        give_back(true);
        return Ok(0);
    }
    if backend.is_some() {
        slots_are_written(swap_type, entry.offset, 1);
        remember_pages(swap_type, entry.offset, &[phys]);
    }
    if merged {
        if let Some(area) = SWAP.lock().area_mut(swap_type) {
            area.slots.set_merged(entry.offset);
        }
    }
    let mut gone = 0;
    for index in 0..owners.len() {
        if publish(index) {
            gone += 1;
        } else {
            restore(index..index + 1);
            swap_discard_batch_noalloc(&mut [entry], &mut [SwapSlot::NONE]);
        }
    }
    if gone != 0 && backend.is_some() {
        // Before the frame can be somebody else's.
        count_node_event(node_for_phys(phys.raw()), VmEvent::VmscanWrite, 1);
        count_pages_out(swap_type, 1);
    }
    for _ in 0..gone {
        crate::frame::free_frame(crate::frame::PhysFrame::new(phys));
    }
    if gone != 0 && old_slot.is_some() {
        // The cache is the last to have it.
        crate::swap_cache::evict(entry, phys, || {});
    }
    Ok(gone)
}

/// Write the pages in `frames` to slots of their own (`folio_alloc_swap` and
/// `swap_writeout` for a file of shared memory). Nobody has them mapped, and the caller
/// sees to it that nobody changes them until this returns. Returns the slots of the first
/// of them, in order: there may not be room for all, or an area refuses one. Each has one
/// reference, which is the caller's, to be dropped with [`swap_discard`].
#[cfg(target_arch = "x86_64")]
pub(crate) fn store_pages(frames: &[PhysAddr]) -> Vec<SwapPte> {
    flush_swap_discards();
    let mut entries = Vec::with_capacity(frames.len());
    while entries.len() < frames.len() {
        let left = &frames[entries.len()..];
        let mut memcgs = Vec::with_capacity(left.len());
        for phys in left {
            let memcg = crate::memcg::of_frame(*phys);
            if crate::memcg::swap_charge(memcg, 1) == 0 {
                break;
            }
            memcgs.push(memcg);
        }
        if memcgs.is_empty() {
            break;
        }
        let Ok((swap_type, base, n, backend)) = alloc_slots(&memcgs) else {
            uncharge_each(&memcgs);
            for memcg in &memcgs {
                crate::memcg::swap_failed(*memcg, 1);
            }
            break;
        };
        uncharge_each(&memcgs[n..]);
        let slots: Vec<SwapSlot> = (0..n as u64).map(|k| SwapSlot(base + k)).collect();
        count_event(VmEvent::Nrswpout, 1);
        if backend.write_batch(&slots, &left[..n]).is_err() {
            release_slots(swap_type, &slots);
            break;
        }
        slots_are_written(swap_type, base, n);
        remember_pages(swap_type, base, &left[..n]);
        for phys in &left[..n] {
            count_node_event(node_for_phys(phys.raw()), VmEvent::VmscanWrite, 1);
        }
        count_pages_out(swap_type, n as u64);
        entries.extend(slots.iter().map(|slot| SwapPte {
            swap_type,
            offset: slot.raw(),
        }));
    }
    entries
}

/// Execute the selected virtual runs of a reclaim plan as bounded swap
/// submissions, preserving explicit partial progress.
///
/// Each contiguous plan range is chunked by [`swap_batch_pages`], so slot
/// allocation, backend I/O, page-table replacement, and TLB retirement stay
/// first-class batch operations even when the watermark target is large.
///
/// # Safety
///
/// This has the same backing-ownership precondition as [`swap_out_batch`] for
/// every selected page. It is a low-level bridge for the AddressSpace reclaim
/// transaction, not a safe way to evict arbitrary live VMAs.
#[cfg(target_arch = "x86_64")]
pub unsafe fn swap_out_plan(plan: &crate::reclaim::ReclaimBatchPlan) -> SwapBatchReport {
    let mut report = SwapBatchReport {
        planned_pages: plan
            .ranges
            .iter()
            .fold(0usize, |sum, range| sum.saturating_add(range.pages)),
        ..SwapBatchReport::default()
    };
    let batch_pages = swap_batch_pages();
    for range in &plan.ranges {
        let mut offset = 0usize;
        while offset < range.pages {
            let pages = (range.pages - offset).min(batch_pages);
            let mut victims = Vec::with_capacity(pages);
            for page in 0..pages {
                let page_index = match offset.checked_add(page) {
                    Some(index) => index,
                    None => {
                        report.error = Some(SwapError::InvalidBatch);
                        return report;
                    }
                };
                let byte_offset = match (page_index as u64).checked_mul(ZPAGE_SIZE as u64) {
                    Some(offset) => offset,
                    None => {
                        report.error = Some(SwapError::InvalidBatch);
                        return report;
                    }
                };
                let virt = match range.base.as_u64().checked_add(byte_offset) {
                    Some(virt) => crate::VirtAddr::new(virt),
                    None => {
                        report.error = Some(SwapError::InvalidBatch);
                        return report;
                    }
                };
                victims.push(SwapVictim {
                    pml4_phys: range.address_space_root,
                    virt,
                });
            }
            report.attempted_pages = report.attempted_pages.saturating_add(pages);
            report.submissions = report.submissions.saturating_add(1);
            // SAFETY: inherited from this function's caller for the plan's
            // complete selected backing set.
            match unsafe { swap_out_batch(&victims) } {
                Ok(done) => report.swapped_pages = report.swapped_pages.saturating_add(done),
                Err(error) => {
                    report.error = Some(error);
                    return report;
                }
            }
            offset += pages;
        }
    }
    report
}

/// Fault a batch of swapped-out pages back in with one backend operation and
/// one page-table critical section.
///
/// Requests must name one address-space root and unique, page-aligned virtual
/// addresses. The function validates every swap PTE, has the pages in the swap
/// cache, reading those that are not there with one
/// [`SwapBackend::read_batch_into`] for each run of slots, and only then
/// publishes every present PTE atomically with respect to same-root mutation.
/// If validation, I/O or the allocation of the first page fails, no PTE or swap
/// slot is changed. When a later page finds no memory or cannot be read, that page
/// and those after it stay swapped out, and the result is shorter than `requests`.
/// Returned physical addresses preserve request order.
///
/// A page whose slot no other entry names leaves the cache with its slot. One that
/// is shared is mapped read-only, whatever its request says.
#[cfg(target_arch = "x86_64")]
pub fn swap_in_batch(requests: &[SwapInRequest]) -> Result<Vec<PhysAddr>, SwapError> {
    let how = SwapIn {
        map: true,
        free: true,
        ahead: &[],
        owner: None,
    };
    swap_in_batch_owned(requests, how, |_| {}).map(|loaded| loaded.pages)
}

/// How pages come back.
#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone)]
pub(crate) struct SwapIn<'a> {
    /// If clear, the leaves are emptied instead of mapping the pages: those of a
    /// `PROT_NONE` region are resident without a leaf, as `mprotect(PROT_NONE)` leaves
    /// them.
    pub(crate) map: bool,
    /// Free each slot that no other entry names: the page is written to, or locked, or the
    /// area is to go. Else a page stays in the swap cache, mapped read-only, and its slot
    /// is kept for it.
    pub(crate) free: bool,
    /// What to read into the cache at the same time.
    pub(crate) ahead: &'a [SwapPte],
    /// Whose the pages are to be. `None`: whoever's they are.
    pub(crate) owner: Option<SwapInOwner>,
}

/// The mapping that pages come back to.
#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone, Debug)]
pub(crate) struct SwapInOwner {
    /// Its address space.
    pub(crate) space: u64,
    /// Where in which area the first page belongs. The others follow it there.
    pub(crate) place: AnonPlace,
    /// They come back for swapoff, and not because a task of this address space needs them.
    pub(crate) for_swapoff: bool,
}

/// What came back.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Debug, Default)]
pub(crate) struct SwappedIn {
    pub(crate) pages: Vec<PhysAddr>,
    /// Somebody had to read the first one: a major fault.
    pub(crate) major: bool,
}

/// Copies of those of `pages` that belong to another area than that of `owner`, which has
/// them at the addresses of `requests` (`ksm_might_need_to_copy`). The result ends before
/// the first page that finds no memory; if that is the very first, it is an error.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn copies_for(
    owner: SwapInOwner,
    requests: &[SwapInRequest],
    pages: &[crate::swap_cache::CachedPage],
) -> Result<Vec<Option<PhysAddr>>, SwapError> {
    let mut copies = Vec::with_capacity(pages.len());
    for (index, (request, page)) in requests.iter().zip(pages).enumerate() {
        let place = AnonPlace {
            page: owner.place.page.wrapping_add(index as u64),
            ..owner.place
        };
        if !crate::ksm::needs_copy(page, place) {
            copies.push(None);
            continue;
        }
        let frame = if owner.for_swapoff {
            crate::frame::alloc_swapped_in(crate::memcg::of_frame(page.phys()), index)
        } else {
            crate::mempolicy::alloc_cow_frame(owner.space, request.virt.as_u64())
        };
        let copy = match frame {
            Ok(frame) => frame.start_address(),
            Err(_) if index != 0 => break,
            Err(crate::FrameAllocError::ReservePressure(ticket)) => {
                return Err(SwapError::ReclaimPressure(ticket));
            }
            Err(_) => return Err(SwapError::MapFailed),
        };
        // SAFETY: a fresh frame that nobody else has, and a page that is held and that
        // nobody writes to, both through the direct map.
        unsafe {
            core::ptr::copy_nonoverlapping(
                page.phys().kernel_ptr::<u8>(),
                copy.kernel_mut_ptr::<u8>(),
                ZPAGE_SIZE,
            );
        }
        count_event(VmEvent::KsmSwpinCopy, 1);
        copies.push(Some(copy));
    }
    Ok(copies)
}

/// Ownership-integrated implementation used by the AddressSpace fault path.
/// `publish` runs after present PTEs are committed but before swap slots are
/// discarded, so region backing becomes authoritative before the transaction
/// can complete.
#[cfg(target_arch = "x86_64")]
pub(crate) fn swap_in_batch_owned(
    requests: &[SwapInRequest],
    how: SwapIn<'_>,
    publish: impl FnOnce(&[PhysAddr]),
) -> Result<SwappedIn, SwapError> {
    use crate::swap_cache::Beside;

    if requests.is_empty() {
        return Ok(SwappedIn::default());
    }
    if requests.len() > swap_batch_pages() {
        return Err(SwapError::InvalidBatch);
    }
    let root = requests[0].pml4_phys;
    for (index, request) in requests.iter().enumerate() {
        if request.pml4_phys != root || request.virt.as_u64() & (ZPAGE_SIZE as u64 - 1) != 0 {
            return Err(SwapError::InvalidBatch);
        }
        if requests[..index]
            .iter()
            .any(|prior| prior.virt == request.virt)
        {
            return Err(SwapError::InvalidBatch);
        }
    }

    // Snapshot all expected swap entries under the same root mutation lock.
    // A later commit pass revalidates the raw values, so a competing fault can
    // win safely while backend I/O runs without any page-table lock held.
    let expected: Vec<(u64, SwapPte)> = {
        let _guard = crate::paging::pt_lock_for(root).lock();
        let mut entries = Vec::with_capacity(requests.len());
        for request in requests {
            let raw = read_leaf_pte(root, request.virt).ok_or(SwapError::SlotNotFound)?;
            let entry = SwapPte::decode(raw).ok_or(SwapError::SlotNotFound)?;
            entries.push((raw, entry));
        }
        entries
    };

    // No batch names a slot twice: fork puts the second reference in another
    // address space, and where KSM did not, the caller makes two batches of it.
    // The SAME offset in two DIFFERENT areas is distinct backing, so key on the
    // pair.
    for (index, (_, entry)) in expected.iter().enumerate() {
        if expected[..index]
            .iter()
            .any(|(_, prior)| prior.swap_type == entry.swap_type && prior.offset == entry.offset)
        {
            return Err(SwapError::InvalidBatch);
        }
    }

    // Each page returns to the memory cgroup it was swapped out of, which need
    // not be that of the task reading it back (swapoff, a task that moved). The
    // caller needs the first one. A cgroup close to its limit, or a limit below a
    // batch, does not fail the fault for the others.
    let mut entries: Vec<SwapPte> = expected.iter().map(|(_, entry)| *entry).collect();
    let mut read = crate::swap_cache::read_in(&entries, how.ahead, Beside::Ahead)?;
    let copies = match how.owner {
        Some(owner) => copies_for(owner, requests, &read.pages)?,
        None => alloc_crate::vec![None; read.pages.len()],
    };
    read.pages.truncate(copies.len());
    entries.truncate(copies.len());

    // Whether each page is this mapping's alone, though the cache may keep it. If not,
    // others find it there, so a write has to come through a fault.
    let mut free = how.free || crate::swap_cache::is_given_up_on_load(entries[0]);
    let commits: Vec<SwapInCommit> = requests
        .iter()
        .zip(expected.iter())
        .zip(read.pages.iter().zip(&copies))
        .map(|((request, (raw, _)), (page, copy))| {
            free |= crate::memcg::swap_full(crate::memcg::of_frame(page.phys()));
            let alone = copy.is_some() || crate::swap_cache::make_private(page, free);
            SwapInCommit {
                virt: request.virt,
                expected_raw: *raw,
                phys: copy.unwrap_or_else(|| page.phys()),
                flags: if alone || crate::swap_cache::is_exclusive(page) {
                    request.flags
                } else {
                    request.flags.without(crate::paging::PtFlags::WRITABLE)
                },
            }
        })
        .collect();
    // SAFETY: all requests name the validated root and unique aligned leaves. The
    // pages are held, and whoever else has one of them only reads it.
    if unsafe { commit_swap_in_batch(root, &commits, how.map) }.is_err() {
        // The slots have their entries and their data still.
        for copy in copies.into_iter().flatten() {
            crate::frame::free_frame(crate::frame::PhysFrame::new(copy));
        }
        return Err(SwapError::MapFailed);
    }
    let major = read.major;
    // The caller keeps everybody from these pages until `publish` is done.
    for commit in &commits {
        if how.map && commit.flags.contains(crate::paging::PtFlags::WRITABLE) {
            crate::swap_cache::may_write(commit.phys);
        }
    }
    let mut copied: Vec<SwapPte> = Vec::new();
    let mut mapped: Vec<SwapPte> = Vec::with_capacity(entries.len());
    let pages: Vec<PhysAddr> = (read.pages.into_iter().zip(copies).zip(entries))
        .map(|((page, copy), entry)| {
            if let Some(copy) = copy {
                copied.push(entry);
                copy
            } else {
                mapped.push(entry);
                page.into_mapping()
            }
        })
        .collect();

    publish(&pages);

    // Drop the entry of each page. What nobody else has goes, the backend copy with
    // no lock held first and then the slot.
    let put = if free { Put::Free } else { Put::Mapped };
    retire_slots_by_area(&mapped, put);
    // This mapping does without the page of these. If it was the last to name the slot, the
    // page goes, unless somebody else has it.
    if !copied.is_empty() {
        retire_slots_by_area(&copied, Put::Unmapped);
    }
    Ok(SwappedIn { pages, major })
}

/// Read pages back from their areas. `phys[i]` receives `expected[i]`'s page.
/// Pages in neighbouring slots, in ascending order, share one backend call; a
/// block backend turns it into one transfer.
#[cfg(target_arch = "x86_64")]
fn read_pages_by_area(expected: &[(u64, SwapPte)], phys: &[PhysAddr]) -> Result<(), SwapError> {
    let mut slots: Vec<SwapSlot> = Vec::with_capacity(expected.len());
    let mut done = 0;
    for run in expected.chunk_by(|(_, a), (_, b)| {
        a.swap_type == b.swap_type && a.offset.checked_add(1) == Some(b.offset)
    }) {
        let ty = run[0].1.swap_type;
        let backend = SWAP.lock().backend_of(ty).ok_or(SwapError::SlotNotFound)?;
        slots.clear();
        slots.extend(run.iter().map(|(_, entry)| SwapSlot(entry.offset)));
        count_event(VmEvent::Nrswpin, 1);
        backend.read_batch_into(&slots, &phys[done..done + run.len()])?;
        done += run.len();
    }
    Ok(())
}

/// The page of `request` cannot be read, and its area is about to go: its leaf says so from
/// now on, and names the slot no more (`unuse_pte`). The caller keeps others from the leaf.
#[cfg(target_arch = "x86_64")]
pub(crate) fn poison(request: &SwapInRequest) -> Result<(), SwapError> {
    let (root, virt) = (request.pml4_phys, request.virt);
    let entry = swap_entry_at(root, virt).ok_or(SwapError::SlotNotFound)?;
    let commit = SwapMoveCommit {
        virt,
        expected_raw: entry.encode(),
        new_raw: POISONED.encode(),
    };
    // SAFETY: the caller's live root, whose leaf nobody else changes.
    unsafe { commit_swap_move_batch(root, &[commit]) }?;
    retire_slots_by_area(&[entry], Put::Unmapped);
    Ok(())
}

/// Drop one slot reference per entry (Linux `swap_free`). See
/// [`retire_slots`].
fn retire_slots_by_area(entries: &[SwapPte], how: Put) {
    let mut entries = entries.to_vec();
    let mut scratch = alloc_crate::vec![SwapSlot::NONE; entries.len()];
    retire_slots(&mut entries, &mut scratch, how);
}

/// Drop one slot reference per entry without allocating: `entries` is
/// overwritten, and `scratch` must be at least as long.
///
/// A slot whose last reference goes has its backend copy discarded, with no
/// lock held, and only then becomes allocatable, so a new owner's write can
/// never be discarded with the old copy. A slot that another address space
/// still names (`fork`) keeps its copy, and its cgroup the charge. So does one
/// whose page is in the swap cache and stays there, as `how` says; a page that is
/// being read right now always does, and goes once it was read.
fn retire_slots(entries: &mut [SwapPte], scratch: &mut [SwapSlot], how: Put) {
    assert!(
        scratch.len() >= entries.len(),
        "swap teardown scratch must cover every entry"
    );
    entries.sort_unstable_by_key(|entry| (entry.swap_type, entry.offset));
    for group in entries.chunk_by_mut(|a, b| a.swap_type == b.swap_type) {
        let ty = group[0].swap_type;
        let mut last = 0usize;
        // Pages that left the cache. They stand in the place of entries that are done.
        let mut pages = 0usize;
        let backend = {
            let mut swap = SWAP.lock();
            let Some(backend) = swap.area_mut(ty).map(|area| area.backend.clone()) else {
                continue;
            };
            for index in 0..group.len() {
                let entry = group[index];
                match (swap.area_mut(ty)).map(|area| area.slots.put(entry.offset)) {
                    Some(SlotPut::Last) => {}
                    Some(SlotPut::Cached) => {
                        let Some(phys) = crate::swap_cache::let_go(&mut swap, entry, how) else {
                            continue;
                        };
                        group[pages].offset = phys.raw();
                        pages += 1;
                    }
                    _ => continue,
                }
                scratch[last] = SwapSlot(entry.offset);
                last += 1;
            }
            backend
        };
        if last == 0 {
            continue;
        }
        let slots = &scratch[..last];
        // The registry lock is not held across the (potentially blocking)
        // backend call.
        backend.discard_batch(slots);
        release_slots(ty, slots);
        for page in &group[..pages] {
            crate::frame::free_frame(crate::frame::PhysFrame::new(PhysAddr::new(page.offset)));
        }
    }
}

/// Take another reference to the slot of every entry, for the copies of
/// these swap PTEs that `fork` is about to store in the child (Linux
/// `swap_duplicate`). All of them are taken, or none.
#[cfg(target_arch = "x86_64")]
pub(crate) fn swap_duplicate_batch(entries: &[SwapPte]) -> Result<(), SwapError> {
    let mut swap = SWAP.lock();
    for (index, entry) in entries.iter().enumerate() {
        if *entry == POISONED {
            continue;
        }
        let taken = swap
            .area_mut(entry.swap_type)
            .ok_or(SwapError::SlotNotFound)
            .and_then(|area| area.slots.dup(entry.offset));
        if let Err(error) = taken {
            for undo in &entries[..index] {
                if let Some(area) = swap.area_mut(undo.swap_type) {
                    // The parent's reference remains, so never the last.
                    let put = area.slots.put(undo.offset);
                    debug_assert_eq!(put, SlotPut::Shared);
                }
            }
            return Err(error);
        }
    }
    Ok(())
}

/// Fault a single swapped-out page back in.
///
/// Called by the page-fault handler when it decodes a `SwapPte` at the
/// faulting address. Allocates a fresh frame, reads the page back from
/// the backend, installs a present PTE pointing at the new frame,
/// frees the swap slot, and uncharges the cgroup swap counter.
///
/// `flags` are the PT flags to (re)install (WRITABLE / USER / NO_EXEC
/// as the region demands); the caller reconstructs them from the VMA.
/// On success the faulting instruction can be resumed — the byte
/// contents match what was paged out.
///
/// AddressSpace faults normally use [`swap_in_batch`] directly to restore the
/// touched leaf plus consecutive swapped leaves. This wrapper intentionally
/// restores exactly one page for compatibility and isolated callers.
#[cfg(target_arch = "x86_64")]
pub fn swap_in_pte(
    pml4_phys: PhysAddr,
    virt: crate::VirtAddr,
    flags: crate::paging::PtFlags,
) -> Result<PhysAddr, SwapError> {
    let restored = swap_in_batch(&[SwapInRequest {
        pml4_phys,
        virt,
        flags,
    }])?;
    restored.first().copied().ok_or(SwapError::MapFailed)
}

// ── Folios: the bulk unit ──────────────────────────────────────────

/// A folio: an order-aligned run of `2^order` pages swapped, faulted
/// in, or tier-moved as one logical unit. Order 0 is a single page;
/// order 9 is 512 pages (2 MiB, the batch ceiling). Large folios
/// stay whole through reclaim and tier migration instead of being
/// split into per-page submissions; only the batch knob chunks the
/// backend vectors, and a single-page fault still faults in one
/// page via [`swap_in_pte`].
#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SwapFolio {
    pub pml4_phys: PhysAddr,
    /// Order-aligned base virtual address.
    pub base: crate::VirtAddr,
    pub order: u8,
}

#[cfg(target_arch = "x86_64")]
impl SwapFolio {
    pub const MAX_ORDER: u8 = 9;

    pub fn new(pml4_phys: PhysAddr, base: crate::VirtAddr, order: u8) -> Option<Self> {
        let folio = Self {
            pml4_phys,
            base,
            order,
        };
        if order > Self::MAX_ORDER {
            return None;
        }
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

    fn virt_at(self, index: usize) -> crate::VirtAddr {
        crate::VirtAddr::new(self.base.as_u64() + index as u64 * ZPAGE_SIZE as u64)
    }

    pub fn victims(self) -> Vec<SwapVictim> {
        (0..self.pages())
            .map(|index| SwapVictim {
                pml4_phys: self.pml4_phys,
                virt: self.virt_at(index),
            })
            .collect()
    }

    pub fn requests(self, flags: crate::paging::PtFlags) -> Vec<SwapInRequest> {
        (0..self.pages())
            .map(|index| SwapInRequest {
                pml4_phys: self.pml4_phys,
                virt: self.virt_at(index),
                flags,
            })
            .collect()
    }
}

/// Swap a whole folio out as one logical unit, chunked only by the
/// batch knob. Partial progress is reported, never lost.
///
/// # Safety
/// Same backing-ownership contract as [`swap_out_batch`] for every
/// page of the folio.
#[cfg(target_arch = "x86_64")]
pub unsafe fn swap_out_folio(folio: SwapFolio) -> SwapBatchReport {
    let mut report = SwapBatchReport {
        planned_pages: folio.pages(),
        ..SwapBatchReport::default()
    };
    let victims = folio.victims();
    for chunk in victims.chunks(swap_batch_pages()) {
        report.attempted_pages += chunk.len();
        report.submissions += 1;
        // SAFETY: forwarded folio contract.
        match unsafe { swap_out_batch(chunk) } {
            Ok(done) => report.swapped_pages += done,
            Err(error) => {
                report.error = Some(error);
                return report;
            }
        }
    }
    report
}

/// Fault a whole folio back in as one logical unit (chunk-atomic).
/// The single-page fault path remains [`swap_in_pte`].
#[cfg(target_arch = "x86_64")]
pub fn swap_in_folio(
    folio: SwapFolio,
    flags: crate::paging::PtFlags,
) -> Result<Vec<PhysAddr>, SwapError> {
    let requests = folio.requests(flags);
    let mut frames = Vec::with_capacity(requests.len());
    while let Some(rest) = requests.get(frames.len()..).filter(|rest| !rest.is_empty()) {
        frames.extend(swap_in_batch(&rest[..rest.len().min(swap_batch_pages())])?);
    }
    Ok(frames)
}

// ── Bulk tier migration ────────────────────────────────────────────

/// One already-swapped page named for a bulk tier move.
#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SwapMoveRequest {
    pub pml4_phys: PhysAddr,
    pub virt: crate::VirtAddr,
}

#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone)]
struct SwapMoveCommit {
    virt: crate::VirtAddr,
    expected_raw: u64,
    new_raw: u64,
}

/// Atomically repoint same-root swap leaves at their new entries.
/// Validates every expected raw value before publishing any.
#[cfg(target_arch = "x86_64")]
unsafe fn commit_swap_move_batch(
    root: PhysAddr,
    entries: &[SwapMoveCommit],
) -> Result<(), SwapError> {
    use core::sync::atomic::AtomicU64;
    let _guard = crate::paging::pt_lock_for(root).lock();
    for entry in entries {
        let leaf = walk_to_leaf(root, entry.virt).ok_or(SwapError::MapFailed)?;
        // SAFETY: root lock held; leaf is a live aligned u64 slot.
        if unsafe { core::ptr::read_volatile(leaf) } != entry.expected_raw {
            return Err(SwapError::MapFailed);
        }
    }
    for entry in entries {
        let leaf = walk_to_leaf(root, entry.virt).ok_or(SwapError::MapFailed)?;
        // SAFETY: validated above under the same root lock.
        let slot = unsafe { &*(leaf as *const AtomicU64) };
        slot.store(entry.new_raw, Ordering::Release);
    }
    Ok(())
}

/// Migrate a batch of already-swapped pages to `target_type` in bulk,
/// without faulting them in: one grouped backend read vector, one target
/// write vector, one PTE transaction, then the old slots retire. Pages
/// already in the target area, and pages whose slot a forked address space
/// shares, are skipped. Returns pages moved. This is the demotion/promotion
/// primitive for the memory hierarchy (zram writeback, CXL/NVMe tiering);
/// policy decides *when*, this decides *how fast*.
///
/// # Safety
/// The caller must exclude concurrent fault-in/teardown for every
/// named VA for the duration (e.g. the AddressSpace `Loading`
/// transition), exactly as for [`swap_out_batch`]. A racing fault
/// that slips through fails the PTE commit and the move rolls back,
/// but that fault may observe an error instead of retrying.
#[cfg(target_arch = "x86_64")]
pub unsafe fn move_swap_batch(
    requests: &[SwapMoveRequest],
    target_type: u8,
) -> Result<usize, SwapError> {
    if requests.is_empty() {
        return Ok(0);
    }
    if requests.len() > swap_batch_pages() {
        return Err(SwapError::InvalidBatch);
    }
    let root = requests[0].pml4_phys;
    for (index, request) in requests.iter().enumerate() {
        if request.pml4_phys != root || request.virt.as_u64() & (ZPAGE_SIZE as u64 - 1) != 0 {
            return Err(SwapError::InvalidBatch);
        }
        if requests[..index]
            .iter()
            .any(|prior| prior.virt == request.virt)
        {
            return Err(SwapError::InvalidBatch);
        }
    }
    let expected: Vec<(u64, SwapPte)> = {
        let _guard = crate::paging::pt_lock_for(root).lock();
        let mut entries = Vec::with_capacity(requests.len());
        for request in requests {
            let raw = read_leaf_pte(root, request.virt).ok_or(SwapError::SlotNotFound)?;
            let entry = SwapPte::decode(raw).ok_or(SwapError::SlotNotFound)?;
            entries.push((raw, entry));
        }
        entries
    };
    // Pages already in the target tier stay put, and so does a slot that a
    // forked address space also names: moving it would have to rewrite that
    // address space's swap PTE too. The count cannot rise to two behind this
    // check, since the caller excludes a fork of this address space.
    let moving: Vec<usize> = {
        let mut swap = SWAP.lock();
        expected
            .iter()
            .enumerate()
            .filter(|(_, (_, entry))| {
                entry.swap_type != target_type
                    && swap.area_mut(entry.swap_type).is_some_and(|area| {
                        let slots = &mut area.slots;
                        // Nor one that the swap cache has: its page belongs to it.
                        slots.refs(entry.offset) == 1
                            && slots.page_mut(entry.offset).is_some_and(|page| *page == 0)
                    })
            })
            .map(|(index, _)| index)
            .collect()
    };
    if moving.is_empty() {
        return Ok(0);
    }
    let n = moving.len();

    let (base, backend) = {
        let mut swap = SWAP.lock();
        let area = swap
            .area_mut(target_type)
            .filter(|area| area.writable)
            .ok_or(SwapError::SlotNotFound)?;
        let base = area.slots.alloc_run(n)?;
        (base, area.backend.clone())
    };
    let target_slots: Vec<SwapSlot> = (0..n as u64).map(|k| SwapSlot(base + k)).collect();
    // Until they are written nobody reads from them.
    let rollback = |backend: &Arc<dyn SwapBackend>| {
        backend.discard_batch(&target_slots);
        release_slots(target_type, &target_slots);
    };

    // Bounce through temp frames: read old tier grouped by area,
    // write target tier as one vector. Frames never publish.
    let mut frames = Vec::with_capacity(n);
    for _ in 0..n {
        match crate::mempolicy::alloc_frame_policied_uncharged(crate::frame::local_node(), 0) {
            Ok(frame) => frames.push(frame),
            Err(error) => {
                for frame in frames {
                    crate::frame::free_frame(frame);
                }
                rollback(&backend);
                return Err(match error {
                    crate::FrameAllocError::ReservePressure(ticket) => {
                        SwapError::ReclaimPressure(ticket)
                    }
                    _ => SwapError::MapFailed,
                });
            }
        }
    }
    let phys: Vec<PhysAddr> = frames.iter().map(|frame| frame.start_address()).collect();
    let old_entries: Vec<(u64, SwapPte)> = moving.iter().map(|&index| expected[index]).collect();
    let result = read_pages_by_area(&old_entries, &phys)
        .and_then(|()| backend.write_batch(&target_slots, &phys));
    if let Err(error) = result {
        for frame in frames {
            crate::frame::free_frame(frame);
        }
        rollback(&backend);
        return Err(error);
    }
    slots_are_written(target_type, base, n);

    let commits: Vec<SwapMoveCommit> = moving
        .iter()
        .enumerate()
        .map(|(slot_index, &index)| SwapMoveCommit {
            virt: requests[index].virt,
            expected_raw: expected[index].0,
            new_raw: SwapPte {
                swap_type: target_type,
                offset: base + slot_index as u64,
            }
            .encode(),
        })
        .collect();
    // SAFETY: same-root validated requests; caller exclusion contract.
    if unsafe { commit_swap_move_batch(root, &commits) }.is_err() {
        for frame in frames {
            crate::frame::free_frame(frame);
        }
        let unused: Vec<SwapPte> = (target_slots.iter())
            .map(|slot| SwapPte {
                swap_type: target_type,
                offset: slot.raw(),
            })
            .collect();
        retire_slots_by_area(&unused, Put::Free);
        return Err(SwapError::MapFailed);
    }
    for frame in frames {
        crate::frame::free_frame(frame);
    }

    // The pages are still swapped, so their cgroups stay charged: the charge
    // moves to the new slot. Then the old backing retires.
    {
        let mut swap = SWAP.lock();
        for (slot, (_, old)) in (base..).zip(&old_entries) {
            let (memcg, shadow) = swap.area_mut(old.swap_type).map_or((0, 0), |area| {
                let shadow = area.slots.shadow_mut(old.offset).map_or(0, |at| *at);
                (area.slots.set_memcg(old.offset, 0), shadow)
            });
            if let Some(area) = swap.area_mut(target_type) {
                area.slots.set_memcg(slot, memcg);
                if let Some(at) = area.slots.shadow_mut(slot) {
                    *at = shadow;
                }
            }
        }
    }
    let old_ptes: Vec<SwapPte> = old_entries.iter().map(|(_, entry)| *entry).collect();
    retire_slots_by_area(&old_ptes, Put::Unmapped);
    {
        let mut swap = SWAP.lock();
        if let Some(area) = swap.area_mut(target_type) {
            area.pages_moved_in += n as u64;
        }
    }
    Ok(n)
}

/// Migrate a whole folio to another tier as one logical unit.
///
/// # Safety
/// Same exclusion contract as [`move_swap_batch`].
#[cfg(target_arch = "x86_64")]
pub unsafe fn move_swap_folio(folio: SwapFolio, target_type: u8) -> SwapBatchReport {
    let mut report = SwapBatchReport {
        planned_pages: folio.pages(),
        ..SwapBatchReport::default()
    };
    let requests: Vec<SwapMoveRequest> = (0..folio.pages())
        .map(|index| SwapMoveRequest {
            pml4_phys: folio.pml4_phys,
            virt: folio.virt_at(index),
        })
        .collect();
    for chunk in requests.chunks(swap_batch_pages()) {
        report.attempted_pages += chunk.len();
        report.submissions += 1;
        // SAFETY: forwarded folio exclusion contract.
        match unsafe { move_swap_batch(chunk, target_type) } {
            Ok(done) => report.swapped_pages += done,
            Err(error) => {
                report.error = Some(error);
                return report;
            }
        }
    }
    report
}

/// Drop a swapped-out page's backing without faulting it in. Called
/// when a mapping carrying a swap PTE is torn down (munmap / process
/// exit): the owner has already cleared/abandoned the PTE, so we only drop
/// its slot reference, and with the last one the backend copy + cgroup
/// charge.
pub fn swap_discard(entry: SwapPte) {
    swap_discard_batch(&[entry]);
}

/// Release a vector of swapped-out pages without faulting them in.
///
/// Teardown paths use this after clearing a VMA's swap PTEs. A slot that a
/// forked address space still names survives; the others lose their backend
/// copy in one call per area, made without the swap registry lock, and are
/// then freed.
pub fn swap_discard_batch(entries: &[SwapPte]) {
    if entries.is_empty() {
        return;
    }
    // Route each entry to its own area (a teardown can span areas), discarding
    // the backend copy and freeing the slot.
    retire_slots_by_area(entries, Put::Unmapped);
}

/// Allocation-free form of [`swap_discard_batch`]. The caller supplies one
/// scratch slot per entry; see [`retire_slots`].
#[cfg(target_arch = "x86_64")]
pub(crate) fn swap_discard_batch_noalloc(entries: &mut [SwapPte], scratch: &mut [SwapSlot]) {
    retire_slots(entries, scratch, Put::Unmapped);
}

// ── Leaf-PTE helpers (x86_64) ──────────────────────────────────────
//
// The paging module's `map_4kb`/`unmap_4kb`/`translate` operate on
// *present* mappings. Swap needs to read and write the *non-present*
// leaf PTE directly (to install/clear a swap entry without the CPU
// interpreting it as a mapping). These helpers walk to the existing
// leaf slot and read/write its raw u64. They never allocate
// intermediate tables — a swap PTE only ever replaces a leaf that was
// present (so its whole table chain already exists) or is read back on
// fault (same chain).

#[cfg(target_arch = "x86_64")]
fn walk_to_leaf(pml4_phys: PhysAddr, virt: crate::VirtAddr) -> Option<*mut u64> {
    use crate::paging::{PtFlags, WalkIndices};
    let idx = WalkIndices::from_virt(virt);
    // SAFETY: `pml4_phys` is an identity-reachable AS root (caller
    // contract); each level pointer is derived from a present entry's
    // frame address, which is likewise identity-mapped.
    unsafe {
        let pml4 = &*pml4_phys.kernel_ptr::<crate::paging::PageTable>();
        let e = pml4.entries[idx.pml4];
        if !e.is_present() {
            return None;
        }
        let pdpt = &*e.addr().kernel_ptr::<crate::paging::PageTable>();
        let e = pdpt.entries[idx.pdpt];
        if !e.is_present() || e.flags().contains(PtFlags::HUGE_PAGE) {
            return None;
        }
        let pd = &*e.addr().kernel_ptr::<crate::paging::PageTable>();
        let e = pd.entries[idx.pd];
        if !e.is_present() || e.flags().contains(PtFlags::HUGE_PAGE) {
            return None;
        }
        let pt_phys = e.addr();
        // The leaf slot's address within the PT page.
        let leaf =
            crate::PhysAddr::new(pt_phys.raw() + (idx.pt as u64) * 8).kernel_mut_ptr::<u64>();
        Some(leaf)
    }
}

/// The swap entry in the leaf at `virt`, if it holds one. The caller keeps the
/// tables under `pml4_phys` in place.
#[cfg(target_arch = "x86_64")]
pub(crate) fn swap_entry_at(pml4_phys: PhysAddr, virt: crate::VirtAddr) -> Option<SwapPte> {
    SwapPte::decode(read_leaf_pte(pml4_phys, virt)?)
}

/// How many swap entries name the slot of `entry` (`swp_swapcount`).
#[cfg(target_arch = "x86_64")]
pub(crate) fn entry_count(entry: SwapPte) -> u32 {
    let mut swap = SWAP.lock();
    swap.area_mut(entry.swap_type)
        .map_or(0, |area| area.slots.refs(entry.offset))
}

/// Read the raw leaf PTE value at `virt`, or `None` if any intermediate
/// level is missing (so there is no leaf slot).
#[cfg(target_arch = "x86_64")]
fn read_leaf_pte(pml4_phys: PhysAddr, virt: crate::VirtAddr) -> Option<u64> {
    let leaf = walk_to_leaf(pml4_phys, virt)?;
    // SAFETY: `walk_to_leaf` returns a pointer into a live, identity-
    // mapped PT page, aligned for a `u64` read.
    Some(unsafe { core::ptr::read_volatile(leaf) })
}

/// Atomically validate and clear a same-root vector of swap leaves for VMA
/// teardown, without allocating. `entries` must cover `pages`; the decoded
/// entries, whose slot references the caller now holds, are written in input
/// order.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn take_swap_entries_into(
    pml4_phys: PhysAddr,
    pages: &[crate::VirtAddr],
    entries: &mut [SwapPte],
) -> Result<(), SwapError> {
    if entries.len() < pages.len() {
        return Err(SwapError::InvalidBatch);
    }
    let _guard = crate::paging::pt_lock_for(pml4_phys).lock();
    for (index, virt) in pages.iter().enumerate() {
        if virt.as_u64() & (ZPAGE_SIZE as u64 - 1) != 0 || pages[..index].contains(virt) {
            return Err(SwapError::InvalidBatch);
        }
        let raw = read_leaf_pte(pml4_phys, *virt).ok_or(SwapError::SlotNotFound)?;
        entries[index] = SwapPte::decode(raw).ok_or(SwapError::SlotNotFound)?;
    }
    for virt in pages {
        let leaf = walk_to_leaf(pml4_phys, *virt).ok_or(SwapError::SlotNotFound)?;
        // SAFETY: every leaf was validated under this still-held root lock.
        unsafe { core::ptr::write_volatile(leaf, 0) };
    }
    const LOCAL_FULL_FLUSH_THRESHOLD: usize = 32;
    if pages.len() >= LOCAL_FULL_FLUSH_THRESHOLD {
        // SAFETY: all swap leaves are clear and user PTEs are non-global.
        unsafe { crate::paging::flush_user_tlb_local() };
    } else {
        for virt in pages {
            // SAFETY: aligned validated user leaf.
            unsafe { crate::paging::invlpg(*virt) };
        }
    }
    Ok(())
}

// Test-only: reset all global swap state so each test starts clean.
// Not `#[cfg(test)]` — the kernel-test suite compiles the tests below
// into the boot image (they register into the `narf.tests` ELF
// section), so this reset helper must be present in that build too.
// Prefixed `__` + `#[doc(hidden)]` to signal "internal / test-only".
#[doc(hidden)]
pub fn __reset_for_test() {
    for ty in 0..MAX_SWAP_AREAS as u8 {
        crate::swap_cache::forget_area(ty);
    }
    let mut swap = SWAP.lock();
    *swap = SwapAreas::new();
    drop(swap);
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
        let cases = [
            (0u8, 0u64),
            (1, 1),
            (7, 0x1234),
            (31, SwapPte::MAX_OFFSET),
            (0, SwapPte::MAX_OFFSET),
            (31, 0),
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
        let present = 0x1234_0000u64 | 1 /*PRESENT*/ | SWAP_MARKER;
        if SwapPte::decode(present).is_some() {
            return TestResult::Fail("present PTE decoded as swap entry");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_swap_pte_roundtrip);

    // ── 2. slot-run batch allocation / free ──────────────────────

    fn smoke_swap_slot_run_alloc_free() -> TestResult {
        let mut a = SlotAllocator::new();
        // First run of 4 → [0,4).
        let b0 = match a.alloc_run(4) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("alloc_run(4) failed"),
        };
        if b0 != 0 {
            return TestResult::Fail("first run didn't start at 0");
        }
        // Second run of 3 → [4,7).
        let b1 = match a.alloc_run(3) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("alloc_run(3) failed"),
        };
        if b1 != 4 {
            return TestResult::Fail("second run didn't start at high-water");
        }
        let (hw, free) = a.stats();
        if hw != 7 || free != 0 {
            return TestResult::Fail("high-water/free wrong after two runs");
        }
        // Free the whole first run → 4 free slots [0,4).
        for s in 0..4 {
            a.free_slot(s);
        }
        if a.stats().1 != 4 {
            return TestResult::Fail("free list didn't gain 4 slots");
        }
        // A run of 4 must reuse the freed contiguous run, not bump HW.
        let b2 = match a.alloc_run(4) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("reuse alloc_run(4) failed"),
        };
        if b2 != 0 {
            return TestResult::Fail("reused run didn't start at freed base 0");
        }
        if a.stats().0 != 7 {
            return TestResult::Fail("high-water grew despite a reusable run");
        }
        if a.stats().1 != 0 {
            return TestResult::Fail("freed run not consumed by reuse");
        }
        // A run larger than any contiguous free block bumps HW.
        for s in 0..4 {
            a.free_slot(s);
        }
        let b3 = match a.alloc_run(5) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("alloc_run(5) failed"),
        };
        // Only 4 contiguous free (0..4); 5 doesn't fit → bump to HW=7.
        if b3 != 7 {
            return TestResult::Fail("oversized run didn't bump past free block");
        }
        // Pressure teardown retires the newest slots first. Returning the
        // high-water suffix must contract implicit space without growing the
        // explicit free vector; bridging the older free run then collapses it.
        a.free_slots(&[
            SwapSlot(7),
            SwapSlot(8),
            SwapSlot(9),
            SwapSlot(10),
            SwapSlot(11),
        ]);
        if a.stats() != (7, 4) {
            return TestResult::Fail("tail batch did not contract slot high-water");
        }
        a.free_slots(&[SwapSlot(4), SwapSlot(5), SwapSlot(6)]);
        if a.stats() != (0, 0) {
            return TestResult::Fail("tail batch did not absorb adjacent free slots");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_swap_slot_run_alloc_free);

    /// A slot shared by `fork` survives until its last reference goes, and
    /// is not reusable while its backend copy is still being released.
    fn smoke_swap_slot_references() -> TestResult {
        let mut a = SlotAllocator::new();
        if a.alloc_run(2) != Ok(0) || a.refs(0) != 1 || a.refs(1) != 1 {
            return TestResult::Fail("a fresh slot does not carry one reference");
        }
        if a.dup(0).is_err() || a.dup(0).is_err() || a.refs(0) != 3 {
            return TestResult::Fail("dup did not count");
        }
        if a.dup(2) != Err(SwapError::SlotNotFound) || a.put(2) != SlotPut::Stale {
            return TestResult::Fail("a free slot took a reference change");
        }
        if a.put(0) != SlotPut::Shared || a.put(0) != SlotPut::Shared || a.refs(0) != 1 {
            return TestResult::Fail("dropping a shared reference went wrong");
        }
        if a.put(0) != SlotPut::Last {
            return TestResult::Fail("the last reference was not reported");
        }
        // Retiring: neither referable, nor droppable again, nor allocatable.
        if a.dup(0) != Err(SwapError::SlotNotFound)
            || a.put(0) != SlotPut::Stale
            || a.alloc_run(1) != Ok(2)
        {
            return TestResult::Fail("a retiring slot was used");
        }
        a.free_slot(0);
        if a.alloc_run(1) != Ok(0) {
            return TestResult::Fail("a retired slot did not become free");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_swap_slot_references);

    /// Runs stay inside a cluster, a bounded area's last cluster is clipped
    /// to its capacity, and a fragmented area gives a shorter run instead of
    /// failing with free slots left.
    fn smoke_swap_slot_extents() -> TestResult {
        const CLUSTER: u64 = SLOTS_PER_CLUSTER as u64;
        let Ok(mut a) = SlotAllocator::try_with_capacity(CLUSTER + 3) else {
            return TestResult::Fail("bounded slot table allocation failed");
        };
        if a.alloc_run(SLOTS_PER_CLUSTER - 2) != Ok(0) {
            return TestResult::Fail("first run misplaced");
        }
        // Two slots left in cluster 0 and three in cluster 1.
        if a.alloc_run(3) != Ok(CLUSTER) {
            return TestResult::Fail("a run crossed a cluster boundary");
        }
        if a.alloc_run(3) != Err(SwapError::NoSlots) {
            return TestResult::Fail("an exact run was cut short");
        }
        if a.alloc_extent(16) != Ok((CLUSTER - 2, 2)) {
            return TestResult::Fail("the remaining extent was not returned");
        }
        if a.alloc_extent(1).is_ok() || a.stats() != (CLUSTER + 3, 0) {
            return TestResult::Fail("a full area still allocated");
        }
        // Every other slot of cluster 0 free: single-slot extents.
        for slot in (0..CLUSTER).step_by(2) {
            a.free_slot(slot);
        }
        for want in (0..CLUSTER).step_by(2) {
            if a.alloc_extent(8) != Ok((want, 1)) {
                return TestResult::Fail("fragmented slots were not reused first-fit");
            }
        }
        for slot in 0..CLUSTER + 3 {
            a.free_slot(slot);
        }
        if a.stats() != (0, 0) || a.alloc_extent(0).is_ok() {
            return TestResult::Fail("a drained area does not report empty");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_swap_slot_extents);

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

    // ── 4. End-to-end: map → write → batched swap-out → fault-in ──

    #[cfg(target_arch = "x86_64")]
    fn smoke_swap_end_to_end_batch() -> TestResult {
        use crate::paging::{map_4kb, translate, PageTable, PtFlags};
        use crate::reclaim::{PlannedReclaimRange, ReclaimBatchPlan, PSS_UNITS_PER_PAGE};
        use crate::{alloc_frame, free_frame, VirtAddr};

        __reset_for_test();
        install_backend(ZramBackend::new());

        // Build an isolated PML4 for the test (as the paging smokes do).
        let pml4 = match alloc_frame() {
            Ok(f) => f.start_address(),
            Err(_) => return TestResult::Skip("frame allocator not initialised"),
        };
        PageTable::zero_at(pml4.kernel_mut_ptr::<PageTable>());

        // Map N pages at distinct VAs, each frame filled with a known
        // byte pattern derived from its index. Use VAs in the empty
        // user-reserved range (PML4[2], 1 TiB) so map_4kb builds real
        // 4 KiB leaves.
        const N: usize = 5;
        let base_va = 0x0000_0100_0000_0000u64; // 1 TiB
        let flags = PtFlags::WRITABLE | PtFlags::USER;

        let mut victims = alloc_crate::vec::Vec::with_capacity(N);
        let mut patterns = [0u8; N];
        for (i, pat_slot) in patterns.iter_mut().enumerate() {
            let frame = match alloc_frame() {
                Ok(f) => f,
                Err(_) => return TestResult::Fail("alloc_frame (page) failed"),
            };
            let phys = frame.start_address();
            let va = VirtAddr::new(base_va + (i as u64) * 0x1000);
            // SAFETY: isolated PML4 owned by this test.
            if unsafe { map_4kb(pml4, va, phys, flags) }.is_err() {
                free_frame(frame);
                return TestResult::Fail("map_4kb failed");
            }
            // Write a distinguishable pattern into the mapped page via
            // the kernel window (the test AS isn't the active CR3).
            let pat = 0x40u8 + i as u8;
            *pat_slot = pat;
            let p = phys.kernel_mut_ptr::<u8>();
            // SAFETY: fresh exclusive frame, 4 KiB writable.
            unsafe {
                core::ptr::write_bytes(p, pat, ZPAGE_SIZE);
            }
            victims.push(SwapVictim {
                pml4_phys: pml4,
                virt: va,
            });
        }

        // ── Execute the planner's whole contiguous run. ──
        let plan = ReclaimBatchPlan {
            ranges: alloc_crate::vec![PlannedReclaimRange {
                address_space_root: pml4,
                base: VirtAddr::new(base_va),
                pages: N,
                mapcount: 1,
                estimated_pss_units: N as u64 * PSS_UNITS_PER_PAGE,
                expected_free_pages: N,
            }],
            target_free_pages: N,
            target_pss_units: N as u64 * PSS_UNITS_PER_PAGE,
            selected_pss_units: N as u64 * PSS_UNITS_PER_PAGE,
            expected_free_pages: N,
            scanned_pages: N,
        };
        // SAFETY: this isolated test page table is the sole owner of every
        // frame and has no Region metadata that could free them again.
        let report = unsafe { swap_out_plan(&plan) };
        if report.error.is_some()
            || report.swapped_pages != N
            || report.attempted_pages != N
            || report.submissions != 1
        {
            return TestResult::Fail("swap_out_plan did not complete in one batch");
        }

        // Assert every PTE is now a non-present swap entry and the
        // frames are gone (translate returns None).
        for v in &victims {
            // SAFETY: test-owned root.
            if unsafe { translate(pml4, v.virt) }.is_some() {
                return TestResult::Fail("PTE still present after swap-out");
            }
            let raw = match read_leaf_pte(pml4, v.virt) {
                Some(r) => r,
                None => return TestResult::Fail("leaf PTE vanished after swap-out"),
            };
            if !SwapPte::is_swap_pte(raw) {
                return TestResult::Fail("leaf PTE is not a swap entry after swap-out");
            }
        }

        // Stats should reflect N resident.
        if swap_stats().resident != N as u64 {
            return TestResult::Fail("swap_stats.resident wrong after swap-out");
        }

        // ── Fault the whole run back in with one backend/page-table batch. ──
        let requests: Vec<SwapInRequest> = victims
            .iter()
            .map(|victim| SwapInRequest {
                pml4_phys: pml4,
                virt: victim.virt,
                flags,
            })
            .collect();
        let restored = match swap_in_batch(&requests) {
            Ok(pages) if pages.len() == N => pages,
            Ok(_) => return TestResult::Fail("swap_in_batch restored the wrong page count"),
            Err(_) => return TestResult::Fail("swap_in_batch returned Err"),
        };
        for (i, (v, phys)) in victims.iter().zip(restored.iter().copied()).enumerate() {
            // PTE must be present again and translate to the new frame.
            // SAFETY: test-owned root.
            match unsafe { translate(pml4, v.virt) } {
                Some(t) if t == phys => {}
                _ => return TestResult::Fail("translate wrong after swap-in"),
            }
            // Every byte must equal the original pattern.
            let p = phys.kernel_ptr::<u8>();
            // SAFETY: freshly restored, exclusively-owned frame.
            let ok = unsafe {
                (0..ZPAGE_SIZE).all(|k| core::ptr::read_volatile(p.add(k)) == patterns[i])
            };
            if !ok {
                return TestResult::Fail("faulted-in page bytes don't match original");
            }
            // Release the restored frame (test cleanup).
            free_frame(crate::frame::PhysFrame::new(phys));
        }

        if swap_stats().resident != 0 {
            return TestResult::Fail("swap_stats.resident not drained after swap-in");
        }
        if swap_stats().pages_in != N as u64 || swap_stats().pages_out != N as u64 {
            return TestResult::Fail("pages_in / pages_out counters wrong");
        }

        __reset_for_test();
        TestResult::Pass
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("memory/swap", smoke_swap_end_to_end_batch);

    // ── 4b. Multiple prioritized swap areas ──────────────────────

    /// Swap-out must pick the HIGHEST-priority area, stamp its `swap_type` into
    /// the PTEs, and fault-in must route back to that same area's backend
    /// (proved by contents surviving the round-trip when a second, distinct
    /// lower-priority backend also exists).
    #[cfg(target_arch = "x86_64")]
    fn smoke_swap_multi_area_priority() -> TestResult {
        use crate::paging::{map_4kb, PageTable, PtFlags};
        use crate::reclaim::{PlannedReclaimRange, ReclaimBatchPlan, PSS_UNITS_PER_PAGE};
        use crate::{alloc_frame, free_frame, VirtAddr};

        __reset_for_test();
        // Area 0 (priority 0) is the default; area 1 (priority 100) is preferred.
        install_backend(ZramBackend::new());
        let high = match add_swap_area(ZramBackend::new(), 100) {
            Some(ty) => ty,
            None => return TestResult::Fail("add_swap_area failed"),
        };
        if high != 1 {
            return TestResult::Fail("second area should take swap_type 1");
        }

        let pml4 = match alloc_frame() {
            Ok(f) => f.start_address(),
            Err(_) => return TestResult::Skip("frame allocator not initialised"),
        };
        PageTable::zero_at(pml4.kernel_mut_ptr::<PageTable>());

        const N: usize = 3;
        let base_va = 0x0000_0100_0000_0000u64;
        let flags = PtFlags::WRITABLE | PtFlags::USER;
        let mut victims = alloc_crate::vec::Vec::with_capacity(N);
        let mut patterns = [0u8; N];
        for (i, pat_slot) in patterns.iter_mut().enumerate() {
            let frame = match alloc_frame() {
                Ok(f) => f,
                Err(_) => return TestResult::Fail("alloc_frame (page) failed"),
            };
            let phys = frame.start_address();
            let va = VirtAddr::new(base_va + (i as u64) * 0x1000);
            // SAFETY: isolated PML4 owned by this test.
            if unsafe { map_4kb(pml4, va, phys, flags) }.is_err() {
                free_frame(frame);
                return TestResult::Fail("map_4kb failed");
            }
            let pat = 0x40u8 + i as u8;
            *pat_slot = pat;
            // SAFETY: fresh exclusive frame, 4 KiB writable.
            unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), pat, ZPAGE_SIZE) };
            victims.push(SwapVictim {
                pml4_phys: pml4,
                virt: va,
            });
        }

        let plan = ReclaimBatchPlan {
            ranges: alloc_crate::vec![PlannedReclaimRange {
                address_space_root: pml4,
                base: VirtAddr::new(base_va),
                pages: N,
                mapcount: 1,
                estimated_pss_units: N as u64 * PSS_UNITS_PER_PAGE,
                expected_free_pages: N,
            }],
            target_free_pages: N,
            target_pss_units: N as u64 * PSS_UNITS_PER_PAGE,
            selected_pss_units: N as u64 * PSS_UNITS_PER_PAGE,
            expected_free_pages: N,
            scanned_pages: N,
        };
        // SAFETY: isolated test page table solely owns every frame.
        let report = unsafe { swap_out_plan(&plan) };
        if report.error.is_some() || report.swapped_pages != N {
            return TestResult::Fail("swap_out_plan did not complete");
        }

        // Every page must have gone to the HIGH-priority area (swap_type 1).
        for v in &victims {
            let raw = match read_leaf_pte(pml4, v.virt) {
                Some(r) => r,
                None => return TestResult::Fail("leaf PTE vanished after swap-out"),
            };
            match SwapPte::decode(raw) {
                Some(entry) if entry.swap_type == high => {}
                Some(_) => return TestResult::Fail("swap-out did not pick the high-priority area"),
                None => return TestResult::Fail("leaf is not a swap entry"),
            }
        }

        // Fault back in: contents must survive, proving fault-in routed to the
        // SAME (high-priority) area's backend and not the empty default area.
        let requests: Vec<SwapInRequest> = victims
            .iter()
            .map(|victim| SwapInRequest {
                pml4_phys: pml4,
                virt: victim.virt,
                flags,
            })
            .collect();
        let restored = match swap_in_batch(&requests) {
            Ok(pages) if pages.len() == N => pages,
            _ => return TestResult::Fail("swap_in_batch did not restore N pages"),
        };
        for (i, phys) in restored.iter().copied().enumerate() {
            let p = phys.kernel_ptr::<u8>();
            // SAFETY: freshly restored, exclusively-owned frame.
            let ok = unsafe {
                (0..ZPAGE_SIZE).all(|k| core::ptr::read_volatile(p.add(k)) == patterns[i])
            };
            if !ok {
                return TestResult::Fail("faulted-in bytes wrong (mis-routed area)");
            }
            free_frame(crate::frame::PhysFrame::new(phys));
        }
        if swap_stats().resident != 0 {
            return TestResult::Fail("resident not drained after swap-in");
        }

        __reset_for_test();
        TestResult::Pass
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("memory/swap", smoke_swap_multi_area_priority);

    // ── 4c. Tiered areas, capacity, folio, bulk tier move ────────

    fn smoke_swap_tier_capacity_and_folio() -> TestResult {
        // Capacity-bounded allocator reports full at its size.
        let Ok(mut a) = SlotAllocator::try_with_capacity(4) else {
            return TestResult::Fail("bounded slot table allocation failed");
        };
        if a.alloc_run(4) != Ok(0) || a.alloc_run(1).is_ok() {
            return TestResult::Fail("capacity allocator did not bound at 4");
        }
        a.free_slot(2);
        if a.alloc_run(1) != Ok(2) {
            return TestResult::Fail("capacity allocator did not reuse freed slot");
        }
        if SwapTier::CompressedRam.rank() >= SwapTier::FastBlock.rank()
            || SwapTier::FastBlock.rank() >= SwapTier::RemoteMemory.rank()
        {
            return TestResult::Fail("tier ranks not ordered fast to slow");
        }
        // Folio alignment/order validation (x86_64 descriptor).
        #[cfg(target_arch = "x86_64")]
        {
            let root = PhysAddr::new(0x1000);
            let folio = match SwapFolio::new(root, crate::VirtAddr::new(0x20_0000), 4) {
                Some(folio) if folio.pages() == 16 => folio,
                _ => return TestResult::Fail("order-4 folio rejected"),
            };
            if folio.victims().len() != 16
                || SwapFolio::new(root, crate::VirtAddr::new(0x20_1000), 4).is_some()
                || SwapFolio::new(root, crate::VirtAddr::new(0), SwapFolio::MAX_ORDER + 1).is_some()
            {
                return TestResult::Fail("folio alignment/order validation wrong");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_swap_tier_capacity_and_folio);

    /// Bulk tier move: swap out to the high-priority tier, migrate
    /// the folio to the other area without faulting in, verify PTE
    /// types flip, contents survive fault-in, and a single-page
    /// fault-in still restores exactly one page.
    #[cfg(target_arch = "x86_64")]
    fn smoke_swap_bulk_tier_move() -> TestResult {
        use crate::paging::{map_4kb, PageTable, PtFlags};
        use crate::{alloc_frame, free_frame, VirtAddr};

        __reset_for_test();
        install_backend(ZramBackend::new());
        let fast = match add_swap_area_tiered(ZramBackend::new(), 100, SwapTier::CompressedRam, 64)
        {
            Some(ty) => ty,
            None => return TestResult::Fail("add_swap_area_tiered failed"),
        };
        let descs = swap_area_descs();
        if descs.len() != 2
            || descs[fast as usize].capacity_pages != Some(64)
            || swap_stats().capacity_pages.is_some()
        {
            return TestResult::Fail("area descriptors/capacity wrong");
        }

        let pml4 = match alloc_frame() {
            Ok(f) => f.start_address(),
            Err(_) => return TestResult::Skip("frame allocator not initialised"),
        };
        PageTable::zero_at(pml4.kernel_mut_ptr::<PageTable>());
        const N: usize = 4;
        let base_va = 0x0000_0200_0000_0000u64;
        let flags = PtFlags::WRITABLE | PtFlags::USER;
        for i in 0..N {
            let frame = match alloc_frame() {
                Ok(f) => f,
                Err(_) => return TestResult::Fail("alloc_frame failed"),
            };
            let phys = frame.start_address();
            // SAFETY: isolated test root; fresh exclusive frame.
            unsafe {
                if map_4kb(
                    pml4,
                    VirtAddr::new(base_va + i as u64 * 0x1000),
                    phys,
                    flags,
                )
                .is_err()
                {
                    return TestResult::Fail("map_4kb failed");
                }
                core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0x70 + i as u8, ZPAGE_SIZE);
            }
        }
        let folio = match SwapFolio::new(pml4, VirtAddr::new(base_va), 2) {
            Some(folio) => folio,
            None => return TestResult::Fail("folio construction failed"),
        };
        // SAFETY: isolated test page table solely owns every frame.
        let out = unsafe { swap_out_folio(folio) };
        if out.error.is_some() || out.swapped_pages != N {
            return TestResult::Fail("swap_out_folio incomplete");
        }
        // Demote the whole folio to area 0 in bulk.
        // SAFETY: no concurrent fault/teardown in this test.
        let moved = unsafe { move_swap_folio(folio, 0) };
        if moved.error.is_some() || moved.swapped_pages != N {
            return TestResult::Fail("move_swap_folio incomplete");
        }
        if swap_stats().resident != N as u64 || swap_stats().pages_moved != N as u64 {
            return TestResult::Fail("resident/moved accounting wrong after tier move");
        }
        for i in 0..N {
            let raw = match read_leaf_pte(pml4, VirtAddr::new(base_va + i as u64 * 0x1000)) {
                Some(r) => r,
                None => return TestResult::Fail("leaf vanished after tier move"),
            };
            match SwapPte::decode(raw) {
                Some(entry) if entry.swap_type == 0 => {}
                _ => return TestResult::Fail("PTE did not move to target tier"),
            }
        }
        // Single-page fault-in restores exactly the faulting page.
        let one = match swap_in_pte(pml4, VirtAddr::new(base_va), flags) {
            Ok(phys) => phys,
            Err(_) => return TestResult::Fail("single-page fault-in failed"),
        };
        // SAFETY: freshly restored exclusive frame.
        let ok = unsafe {
            (0..ZPAGE_SIZE).all(|k| core::ptr::read_volatile(one.kernel_ptr::<u8>().add(k)) == 0x70)
        };
        free_frame(crate::frame::PhysFrame::new(one));
        if !ok || swap_stats().resident != (N - 1) as u64 {
            return TestResult::Fail("single-page fault-in wrong");
        }
        __reset_for_test();
        TestResult::Pass
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("memory/swap", smoke_swap_bulk_tier_move);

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
    fn smoke_swap_remove_area() -> TestResult {
        __reset_for_test();
        // Removing nothing refuses.
        if remove_swap_area(0) != Err(RemoveSwapError::NotFound) {
            return TestResult::Fail("remove of absent area accepted");
        }
        let first = match add_swap_area(ZramBackend::new(), 10) {
            Some(t) => t,
            None => return TestResult::Fail("add_swap_area failed"),
        };
        let second = match add_swap_area_tiered(ZramBackend::new(), 5, SwapTier::CompressedRam, 64)
        {
            Some(t) => t,
            None => return TestResult::Fail("add_swap_area_tiered failed"),
        };
        if swap_area_descs().len() != 2 {
            return TestResult::Fail("two areas not described");
        }
        // Simulate a resident page: removal must refuse and keep
        // the area installed.
        let slots = |edit: fn(&mut SlotAllocator)| {
            if let Some(area) = SWAP.lock().area_mut(0) {
                edit(&mut area.slots);
            }
        };
        slots(|slots| {
            let _ = slots.alloc_run(1);
        });
        if remove_swap_area(first) != Err(RemoveSwapError::Resident(1))
            || swap_area_descs().len() != 2
        {
            return TestResult::Fail("resident area removal not refused cleanly");
        }
        slots(|slots| slots.free_slot(0));
        if remove_swap_area(first).is_err() || swap_area_descs().len() != 1 {
            return TestResult::Fail("drained area removal failed");
        }
        // The freed swap_type is reused by the next add.
        match add_swap_area(ZramBackend::new(), 1) {
            Some(t) if t == first => {}
            _ => return TestResult::Fail("freed swap_type not reused"),
        }
        if remove_swap_area(second).is_err() {
            return TestResult::Fail("second area removal failed");
        }
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_swap_remove_area);

    /// Bad slots are never handed out and do not count as space, and a
    /// freed cluster of an area that discards stays out of use until the
    /// discard was issued.
    fn smoke_swap_bad_slots_and_discards() -> TestResult {
        let Ok(mut slots) = SlotAllocator::try_with_capacity(SLOTS_PER_CLUSTER as u64) else {
            return TestResult::Skip("no memory for the slot table");
        };
        slots.mark_bad(3);
        slots.mark_bad(3);
        slots.mark_bad(SLOTS_PER_CLUSTER as u64 - 1);
        if slots.usable() != Some(SLOTS_PER_CLUSTER as u64 - 2) {
            return TestResult::Fail("bad slots counted as space");
        }
        if slots.alloc_run(4) != Ok(4) || slots.alloc_extent(4) != Ok((8, 4)) {
            return TestResult::Fail("a run covers a bad slot");
        }
        slots.free_slot(3);
        if slots.alloc_run(3) != Ok(0) || slots.alloc_run(1) != Ok(12) {
            return TestResult::Fail("a bad slot was freed");
        }
        slots.discard_clusters = true;
        for slot in (0..3).chain(4..13) {
            slots.free_slot(slot);
        }
        if slots.stats() != (0, 0) || slots.alloc_run(1).is_ok() {
            return TestResult::Fail("a cluster was reused before its discard");
        }
        if slots.start_discard() != Some((0, SLOTS_PER_CLUSTER as u64))
            || slots.start_discard().is_some()
            || slots.alloc_run(1).is_ok()
        {
            return TestResult::Fail("the freed cluster is not discarded once");
        }
        slots.finish_discard(0);
        if slots.alloc_run(1) != Ok(0) {
            return TestResult::Fail("a discarded cluster stayed out of use");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_swap_bad_slots_and_discards);

    /// Areas of equal priority take turns, a higher priority goes first until
    /// it is full, and an area being emptied gets nothing.
    fn smoke_swap_area_selection() -> TestResult {
        __reset_for_test();
        let add = |priority| {
            activate_swap_area(SwapAreaSpec {
                backend: Arc::new(ZramBackend::new()),
                priority,
                tier: SwapTier::CompressedRam,
                capacity_pages: 4,
                bad_slots: &[],
                discard_clusters: false,
            })
        };
        let (Ok(first), Ok(second), Ok(high)) = (add(-1), add(-1), add(7)) else {
            return TestResult::Fail("activation failed");
        };
        let next = || match SWAP.lock().alloc_extent_by_priority(2) {
            Ok((ty, _, _, _)) => Some(ty),
            Err(_) => None,
        };
        let order = [next(), next(), next(), next()];
        if order != [Some(high), Some(high), Some(first), Some(second)] {
            return TestResult::Fail("wrong order of areas");
        }
        if !set_swap_area_writable(first, false) || set_swap_area_writable(first, false) {
            return TestResult::Fail("two swapoffs of one area");
        }
        if next() != Some(second) || next().is_some() {
            return TestResult::Fail("an area being emptied was written to");
        }
        if swap_area_used(first) != Some(2)
            || remove_swap_area(first) != Err(RemoveSwapError::Resident(2))
        {
            return TestResult::Fail("an area in use was removed");
        }
        if !set_swap_area_writable(first, true) || next() != Some(first) {
            return TestResult::Fail("an area did not come back");
        }
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_swap_area_selection);
}
