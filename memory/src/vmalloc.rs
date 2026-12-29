// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel-VA allocator — hands out unbacked virtual address
//! ranges from a high-half cursor.
//!
//! Use case: mapping device BARs that fall outside the boot
//! identity map. ioremap (per-arch) calls `alloc(len)` here to
//! get a fresh kernel virtual range, then walks the active page
//! tables to install PTEs pointing at the device phys with the
//! appropriate device-memory attributes.
//!
//! Layout:
//!   * x86_64 — kernel VA space lives in the upper half. The
//!     vmalloc cursor starts at 0xFFFF_8800_0000_0000 (PML4
//!     slot 272 — bits 47:39 of that address are 0b1_0001_0000),
//!     well clear of:
//!       - the higher-half kernel image at PML4[511] (Stage 1 boot).
//!       - the per-driver-domain private slots 256..=271 we
//!         carved out for the PCID enforcer.
//!       - the upper user-mappable cursor at slot 256 (KPTI-style
//!         shared lower half, in case ASIDs ever come into play).
//!   * aarch64 — TTBR1 covers 0xFFFF_0000_0000_0000..=0xFFFF_FFFF_FFFF_FFFF
//!     by convention; we pick a mid-TTBR1 range starting at
//!     0xFFFF_C000_0000_0000.
//!
//! No fragmentation handling yet. `alloc(len)` advances the
//! cursor monotonically; `free(range)` is a no-op for the bump
//! pointer. A real free list can land later when long-running
//! drivers actually exercise iounmap.

use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::leaf_lock::LeafLock;

use crate::vmstat::{mod_node_of, NodeItem};
use crate::{PhysAddr, PhysFrame, VirtAddr};

#[cfg(target_arch = "x86_64")]
const VMALLOC_BASE: u64 = 0xFFFF_8800_0000_0000;
#[cfg(target_arch = "aarch64")]
const VMALLOC_BASE: u64 = 0xFFFF_C000_0000_0000;

/// 34 GiB of vmalloc space: 32 GiB for ioremap (large PCI BARs) followed by
/// 2 GiB for the frame-backed [`valloc`] heap fallback. Both share one kernel PML4
/// slot (so one boot-time `reserve_kernel_slot` covers both):
///   * lower 32 GiB — `ioremap`'s unbacked bump allocator (device BARs;
///     long-lived, so its no-op free is acceptable).
///   * upper 2 GiB — the frame-backed [`valloc`] heap fallback, with a
///     bitmap allocator that actually reclaims VA on `vfree`.
///
/// Total span the window occupies at whatever base it is placed at.
const IOREMAP_SPAN: u64 = 32u64 << 30;
const VALLOC_SPAN: u64 = 2u64 << 30;
const VMALLOC_SPAN: u64 = IOREMAP_SPAN + VALLOC_SPAN;

/// Largest request [`valloc_large`] serves: a quarter of the `valloc` half.
/// Linux's `kvmalloc` stops at `INT_MAX`, which here would be the entire
/// window. The window has other users ([`valloc`]), so [`VALLOC_KEEP_PAGES`]
/// bounds what such requests may take together.
pub(crate) const VALLOC_LARGE_MAX_BYTES: usize = (VALLOC_SPAN / 4) as usize;

/// Live base of the vmalloc window, or 0 before it is chosen.
///
/// Randomized inside its own PML4/L0 slot, for the reason the image and the
/// module window are: a fixed base makes every ioremap and valloc address a
/// constant an attacker already knows. Only the offset within the slot moves,
/// so [`KERNEL_PML4_SLOT`] stays exact and the boot-time slot reservation is
/// unchanged — the failure mode of moving between slots is that another window
/// or the linear map is aliased.
///
/// Zero means "not chosen"; [`vmalloc_base`] falls back to the compile-time
/// base so every accessor is correct before the pick and after it.
static VMALLOC_BASE_LIVE: AtomicU64 = AtomicU64::new(0);

/// Base of the vmalloc window in force.
#[inline]
pub fn vmalloc_base() -> u64 {
    let v = VMALLOC_BASE_LIVE.load(Ordering::Acquire);
    if v == 0 {
        VMALLOC_BASE
    } else {
        v
    }
}

#[inline]
fn ioremap_limit() -> u64 {
    vmalloc_base() + IOREMAP_SPAN
}
#[inline]
fn valloc_base() -> u64 {
    ioremap_limit()
}
#[inline]
fn valloc_limit() -> u64 {
    vmalloc_base() + VMALLOC_SPAN
}

/// `VMALLOC_TOTAL`: how much address space the vmalloc area has.
pub const fn total_bytes() -> u64 {
    VMALLOC_SPAN
}

/// Allocate aligned VA for large-leaf ioremap ranges.
#[cfg(target_arch = "x86_64")]
pub(crate) fn alloc_aligned(len: u64, align: u64) -> Result<VmRange, VmallocError> {
    let len_pg = len.checked_add(0xFFF).ok_or(VmallocError::BadLen)? & !0xFFF;
    if len_pg == 0 || !align.is_power_of_two() || align < 4096 {
        return Err(VmallocError::BadLen);
    }
    let _ = CURSOR.compare_exchange(0, vmalloc_base(), Ordering::AcqRel, Ordering::Relaxed);
    loop {
        let cur = CURSOR.load(Ordering::Relaxed);
        if cur < vmalloc_base() || cur > ioremap_limit() {
            return Err(VmallocError::Exhausted);
        }
        let base = cur.checked_add(align - 1).ok_or(VmallocError::Exhausted)? & !(align - 1);
        let end = base.checked_add(len_pg).ok_or(VmallocError::Exhausted)?;
        if end > ioremap_limit() {
            return Err(VmallocError::Exhausted);
        }
        match CURSOR.compare_exchange_weak(cur, end, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return Ok(VmRange { base, len: len_pg }),
            Err(_) => continue,
        }
    }
}

/// Choose this boot's vmalloc base, inside the slot it already owns.
///
/// Must run before the first `ioremap` or `valloc`: the bump cursor and the
/// `valloc` bitmap are both relative to the base, and anything already mapped
/// at the old base would be stranded. `bare_main` calls it next to the slot
/// reservation, on the BSP, before any driver probes.
///
/// 2 MiB granularity, matching the image slide and the module window, so a
/// window mapping can still use huge pages. Falls back to the compile-time
/// base when entropy is unavailable rather than pretending to randomize.
pub fn randomize_window() {
    // One-shot: a second pick would strand every mapping and bitmap
    // entry relative to the first base.
    if VMALLOC_BASE_LIVE.load(Ordering::Acquire) != 0 || CURSOR.load(Ordering::Relaxed) != 0 {
        return;
    }
    const GRAN: u64 = 2 << 20;
    const SLOT_SPAN: u64 = 1u64 << 39;
    let slots = (SLOT_SPAN - VMALLOC_SPAN) / GRAN + 1;
    let (r, src) = crate::kaslr::random_u64();
    if src == crate::kaslr::EntropySource::TscMix && r == 0 {
        return;
    }
    let base = VMALLOC_BASE + (r % slots) * GRAN;
    VMALLOC_BASE_LIVE.store(base, Ordering::Release);
    // The bump cursor is an absolute VA, so it has to follow the base.
    CURSOR.store(base, Ordering::Relaxed);
}
/// Pages in the `valloc` half; one bit each in `VALLOC_MAP`.
const VALLOC_PAGES: usize = (2usize << 30) / 4096;
const VALLOC_WORDS: usize = VALLOC_PAGES / 64;
/// Window pages [`valloc_large`] leaves free for the direct users of
/// [`valloc`] and the smaller heap requests.
const VALLOC_KEEP_PAGES: usize = VALLOC_PAGES / 8;

/// Kernel PML4 (x86) / L0 (aarch64) slot the whole vmalloc window lives in.
/// The entire 34 GiB fits in one 512 GiB slot. Boot pre-populates this slot's
/// top-level entry BEFORE any user address space is created, so the by-value
/// kernel-half copy in `new_user_pml4` shares the same lower page tables and
/// vmalloc/ioremap mappings are visible in every address space (otherwise a
/// kernel access from another AS's CPU would hit an empty slot — a cross-AS
/// page fault). Decodes from `VMALLOC_BASE`; asserted in `reserve_kernel_slot`.
#[cfg(target_arch = "x86_64")]
pub const KERNEL_PML4_SLOT: usize = 272;
#[cfg(target_arch = "aarch64")]
pub const KERNEL_PML4_SLOT: usize = 384;

/// Bump cursor for the ioremap half. Zero until first use or
/// `randomize_window`, then an absolute VA inside the window — it cannot be a
/// `const` initialiser any more because the base is chosen at boot.
static CURSOR: AtomicU64 = AtomicU64::new(0);

/// A reserved kernel-VA range. Holders should keep it alive for
/// the lifetime of the mapping it backs (device BAR, etc.).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmRange {
    pub base: u64,
    pub len: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VmallocError {
    /// Requested zero or non-page-aligned length.
    BadLen,
    /// Address space exhausted.
    Exhausted,
}

/// Allocate `len` bytes (rounded up to a page) of fresh kernel
/// VA. The returned range is unbacked — callers (ioremap,
/// vmap-style mappers) install PTEs themselves before
/// dereferencing.
pub fn alloc(len: u64) -> Result<VmRange, VmallocError> {
    let len_pg = len.checked_add(0xFFF).ok_or(VmallocError::BadLen)? & !0xFFFu64;
    if len_pg == 0 {
        return Err(VmallocError::BadLen);
    }
    // Bump-pointer atomic CAS so concurrent callers don't
    // overlap.
    // Initialise the cursor on first use. It cannot be a `const` initialiser
    // because the base is chosen at boot, and doing it here rather than relying
    // on `randomize_window` having run keeps the allocator correct whatever the
    // call order — a zero cursor would otherwise hand out VA from address 0.
    let _ = CURSOR.compare_exchange(0, vmalloc_base(), Ordering::AcqRel, Ordering::Relaxed);
    loop {
        let cur = CURSOR.load(Ordering::Relaxed);
        if cur < vmalloc_base() || cur > ioremap_limit() {
            return Err(VmallocError::Exhausted);
        }
        let end = cur.checked_add(len_pg).ok_or(VmallocError::Exhausted)?;
        if end > ioremap_limit() {
            return Err(VmallocError::Exhausted);
        }
        match CURSOR.compare_exchange_weak(cur, end, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => {
                return Ok(VmRange {
                    base: cur,
                    len: len_pg,
                })
            }
            Err(_) => continue,
        }
    }
}

/// Free a previously-allocated range. Today's bump-pointer
/// allocator just drops the range on the floor — the cursor only
/// moves forward. iounmap callers still call this so the API
/// stays right when a real free list lands.
pub fn free(range: VmRange) {
    // Still a no-op for valid ranges (bump allocator), but a range
    // outside the ioremap half, misaligned, empty, or wrapping is a
    // caller bug worth counting rather than silently blessing: when
    // a real free list lands, this gate is where it refuses.
    let valid = range.len != 0
        && range.len & 0xFFF == 0
        && range.base & 0xFFF == 0
        && range.base >= vmalloc_base()
        && range
            .base
            .checked_add(range.len)
            .is_some_and(|end| end <= ioremap_limit());
    if !valid {
        INVALID_FREES.fetch_add(1, Ordering::Relaxed);
    }
}

/// Invalid `free`/`vfree` calls refused (leaked, never unmapped).
static INVALID_FREES: AtomicU64 = AtomicU64::new(0);

/// Count of invalid frees refused by this module.
pub fn invalid_frees() -> u64 {
    INVALID_FREES.load(Ordering::Relaxed)
}

/// Total bytes claimed since boot — diagnostic only.
pub fn claimed_bytes() -> u64 {
    CURSOR
        .load(Ordering::Relaxed)
        .saturating_sub(vmalloc_base())
}

/// Test-only reset.
#[doc(hidden)]
pub fn __reset_for_test() {
    CURSOR.store(vmalloc_base(), Ordering::Relaxed);
}

// ── Frame-backed vmalloc (kernel-heap large-allocation fallback) ───────
//
// The kernel heap's large-object path (`slab::alloc_large`) uses a
// physically-CONTIGUOUS buddy block, which fails under fragmentation even when
// plenty of scattered pages are free (a 64 KiB `Vec` needs 16 adjacent frames).
// `valloc` backs a virtually-contiguous range with SCATTERED order-0 frames, so
// a large kernel allocation — e.g. `clone_for_fork`'s region-sized `Vec` — only
// needs enough free pages, not a contiguous run. NARF's analogue of Linux
// `vmalloc` behind `kvmalloc`.

/// Bitmap allocator over the `valloc` half of the window: one bit per page,
/// set = in use. Fixed-size (allocation-free), so `valloc` never re-enters the
/// heap allocator it backs. `free_run` reclaims VA — unlike the ioremap bump.
struct VaMap {
    words: [u64; VALLOC_WORDS],
    /// One bit per page marking the FIRST page of an allocation, for as
    /// long as its pages are used. This is what makes an exact-size free
    /// checkable: a valid free names a start bit, covers only used pages,
    /// has no interior start bit, and ends at a free page or the next start.
    starts: [u64; VALLOC_WORDS],
    /// The start bits of the allocations that nobody has freed yet, which
    /// makes the free of each happen once. Apart from `starts`, since a freed
    /// range waits for its unmap and still ends the one below it.
    live: [u64; VALLOC_WORDS],
    /// Pages in use: the bits set in `words`.
    used_pages: usize,
}

impl VaMap {
    const fn new() -> Self {
        Self {
            words: [0; VALLOC_WORDS],
            starts: [0; VALLOC_WORDS],
            live: [0; VALLOC_WORDS],
            used_pages: 0,
        }
    }
    #[inline]
    fn used(&self, page: usize) -> bool {
        // Out-of-range reads as occupied: a corrupt index must never
        // look like a free page.
        page >= VALLOC_PAGES || self.words[page / 64] & (1u64 << (page % 64)) != 0
    }
    fn is_start(&self, page: usize) -> bool {
        page < VALLOC_PAGES && self.starts[page / 64] & (1u64 << (page % 64)) != 0
    }
    fn is_live(&self, page: usize) -> bool {
        page < VALLOC_PAGES && self.live[page / 64] & (1u64 << (page % 64)) != 0
    }
    /// First-fit run of `n` contiguous free pages; marks them used. Skips
    /// fully-allocated words to keep the scan short under churn.
    fn alloc_run(&mut self, n: usize) -> Option<usize> {
        if n == 0 || n > VALLOC_PAGES {
            return None;
        }
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        let mut page = 0usize;
        while page < VALLOC_PAGES {
            if run_len == 0 && page % 64 == 0 && self.words[page / 64] == u64::MAX {
                page += 64;
                run_start = page;
                continue;
            }
            if self.used(page) {
                run_len = 0;
                run_start = page + 1;
            } else {
                run_len += 1;
                if run_len == n {
                    for p in run_start..run_start + n {
                        self.words[p / 64] |= 1u64 << (p % 64);
                    }
                    self.starts[run_start / 64] |= 1u64 << (run_start % 64);
                    self.live[run_start / 64] |= 1u64 << (run_start % 64);
                    self.used_pages += n;
                    return Some(run_start);
                }
            }
            page += 1;
        }
        None
    }
    /// Exact-run shape shared by claim/finish: in bounds, every page
    /// used, no interior start bit, and the page after the run is
    /// free, another allocation's start, or the window end. Word-wise
    /// so a large run costs O(pages/64), not O(pages).
    fn exact_run(&self, base: usize, n: usize) -> bool {
        let Some(end) = base.checked_add(n) else {
            return false;
        };
        if n == 0 || end > VALLOC_PAGES {
            return false;
        }
        for word in base / 64..=(end - 1) / 64 {
            let lo = if word == base / 64 { base % 64 } else { 0 };
            let hi = if word == (end - 1) / 64 {
                (end - 1) % 64
            } else {
                63
            };
            let mask = if hi == 63 {
                u64::MAX << lo
            } else {
                ((1u64 << (hi + 1)) - 1) & (u64::MAX << lo)
            };
            if self.words[word] & mask != mask {
                return false;
            }
            // Interior starts: every start bit in the run except `base`.
            let interior = if word == base / 64 {
                mask & !(1u64 << (base % 64))
            } else {
                mask
            };
            if self.starts[word] & interior != 0 {
                return false;
            }
        }
        end == VALLOC_PAGES || !self.used(end) || self.is_start(end)
    }

    /// Claim a live allocation for freeing: validate the exact run
    /// and consume its live bit, so a second `vfree` of the same
    /// range (or a wrong-size one) is refused before it can defer an
    /// unmap of frames that may since have been reallocated. The used
    /// bits stay set — VA sequestered — until `finish_free`.
    fn claim_free(&mut self, base: usize, n: usize) -> bool {
        if !self.is_live(base) || !self.is_start(base) || !self.exact_run(base, n) {
            return false;
        }
        self.live[base / 64] &= !(1u64 << (base % 64));
        true
    }

    /// Whether a claimed run is still exactly the used run it was
    /// claimed as (live bit already consumed by `claim_free`).
    fn retiring_run(&self, base: usize, n: usize) -> bool {
        !self.is_live(base) && self.is_start(base) && self.exact_run(base, n)
    }

    /// Release a claimed run's VA after its frames are unmapped.
    fn finish_free(&mut self, base: usize, n: usize) -> bool {
        if !self.retiring_run(base, n) {
            return false;
        }
        for p in base..base + n {
            self.words[p / 64] &= !(1u64 << (p % 64));
        }
        self.starts[base / 64] &= !(1u64 << (base % 64));
        self.used_pages = self.used_pages.saturating_sub(n);
        true
    }

    /// Roll back a just-claimed allocation that never got mapped
    /// (`valloc_with` failure paths): claim + finish in one lock hold.
    fn free_run(&mut self, base: usize, n: usize) {
        if self.claim_free(base, n) {
            let _ = self.finish_free(base, n);
        }
    }
}

static VALLOC_MAP: LeafLock<VaMap> = LeafLock::new(VaMap::new());

/// Kernel leaf-mapping flags for a frame-backed vmalloc page: writable,
/// non-executable, and **NON-global**.
///
/// vmalloc pages are mapped and UNMAPPED at runtime, so they must never be
/// GLOBAL: several TLB-flush paths (the idle-CPU deferred `flush_user_tlb_local`
/// via `apply_lazy_local_full`, `invpcid_all_without_globals`, and the
/// no-PCID MOV-CR3 self-flush) deliberately RETAIN global entries. A global
/// vmalloc mapping would therefore leave a stale translation on an idle peer
/// after `vfree`, and it would access the reused frame — an intermittent SMP
/// #PF / corruption. Global is reserved for PERMANENT kernel mappings (kernel
/// text, the direct map, the per-CPU BPF stack) that are never shot down;
/// `unmap_4kb` `debug_assert`s this invariant. Cross-AS visibility comes from
/// the shared kernel page tables, not the global bit, so dropping it is free.
#[inline]
fn kernel_leaf_flags() -> crate::paging::PtFlags {
    use crate::paging::PtFlags;
    #[cfg(target_arch = "x86_64")]
    {
        PtFlags::PRESENT | PtFlags::WRITABLE | PtFlags::NO_EXEC
    }
    #[cfg(target_arch = "aarch64")]
    {
        PtFlags::AP_RW_EL1 | PtFlags::ATTR_NORMAL | PtFlags::UXN | PtFlags::PXN
    }
}

/// Map one kernel page at `va` to `phys` in the shared kernel tables.
///
/// # Safety
/// `va` must lie in the pre-reserved vmalloc slot and `phys` be an owned frame.
unsafe fn map_kernel_page(va: VirtAddr, phys: PhysAddr) -> Result<(), ()> {
    // Defence in depth behind the caller's contract: only the
    // frame-backed half, page-aligned on both sides.
    if va.as_u64() & 0xFFF != 0
        || phys.raw() & 0xFFF != 0
        || !(valloc_base()..valloc_limit()).contains(&va.as_u64())
    {
        return Err(());
    }
    let root = crate::bpf_text::kernel_root_for_mapping().ok_or(())?;
    // SAFETY: `root` is the live kernel PML4/L0; `va` is in the pre-reserved
    // kernel-shared vmalloc slot; `phys` is a fresh, exclusively-owned frame.
    unsafe { crate::paging::map_4kb(root, va, phys, kernel_leaf_flags()) }.map_err(|_| ())
}

/// Unmap + free the first `count` pages of the range at VA `base`.
///
/// # Safety
/// `[base, base + count*4096)` must be pages this module mapped.
unsafe fn unmap_and_free(base: u64, count: usize) {
    // Bounded, in-window, aligned — or nothing is unmapped. A corrupt
    // count must not walk the unmap across neighbouring allocations.
    if count > VALLOC_PAGES
        || base & 0xFFF != 0
        || base < valloc_base()
        || base
            .checked_add((count as u64) * 4096)
            .is_none_or(|end| end > valloc_limit())
    {
        INVALID_FREES.fetch_add(1, Ordering::Relaxed);
        return;
    }
    // One cross-CPU invalidation per batch of leaves instead of one per page
    // (Linux `vunmap_range` + `flush_tlb_kernel_range`); each frame is freed
    // only after every CPU dropped its translation.
    if let Some(root) = crate::bpf_text::kernel_root_for_mapping() {
        // SAFETY: mapped by `map_kernel_page` for this allocation (non-global
        // leaves); the owner is freeing it, so nothing references it.
        unsafe {
            crate::paging::unmap_kernel_pages(
                root,
                VirtAddr::new(base),
                count as u64,
                &mut |phys| {
                    mod_node_of(phys, NodeItem::Vmalloc, -1);
                    crate::frame::free_frame(PhysFrame::new(phys));
                },
            )
        };
    }
    // Fully reclaim page tables: free any last-level table the freed range
    // leaves empty (checked once per 2 MiB granule; a table still holding a
    // live allocation's leaves is kept). `free_empty_pt` needs the leaves gone,
    // and retires what CPUs cached of the walk to the table before it frees it.
    if count != 0 {
        if let Some(root) = crate::bpf_text::kernel_root_for_mapping() {
            let end = base + (count as u64) * 4096;
            let mut granule = base & !0x1F_FFFFu64;
            while granule < end {
                // SAFETY: the range's leaves were just unmapped+flushed above.
                let _ = unsafe { crate::paging::free_empty_pt(root, VirtAddr::new(granule)) };
                granule += 0x20_0000;
            }
        }
    }
}

/// `true` when `ptr` lies in the frame-backed `valloc` half of the window.
/// The kernel-heap large-free path uses this to route a pointer back to
/// `vfree` vs the contiguous buddy free.
#[inline]
pub fn is_valloc_ptr(ptr: *const u8) -> bool {
    (valloc_base()..valloc_limit()).contains(&(ptr as u64))
}

/// Allocate `size` bytes of virtually-contiguous, physically-SCATTERED kernel
/// memory. Returns `None` if VA or frames are exhausted. Bookkeeping is
/// allocation-free, so it is safe to call from the heap allocator's large-object
/// path. Every backing frame uses `Kernel` context (may draw the `min` reserve).
pub fn valloc(size: usize) -> Option<NonNull<u8>> {
    valloc_with(size, false)
}

/// [`valloc`] for a heap request larger than the biggest buddy block.
///
/// Refuses, before it takes a page, a size over [`VALLOC_LARGE_MAX_BYTES`],
/// one that would bring free memory, page tables included, below the `high`
/// watermark plus the lowmem reserve, and one that would leave fewer than
/// [`VALLOC_KEEP_PAGES`] of the window. Linux's `vmalloc` reclaims when it
/// reaches a watermark and never draws on the reserve below `min`; the heap
/// may be called with any lock held and cannot reclaim, so it stops at the
/// mark where background reclaim is done.
pub(crate) fn valloc_large(size: usize) -> Option<NonNull<u8>> {
    if size > VALLOC_LARGE_MAX_BYTES {
        return None;
    }
    let n = size.div_ceil(4096);
    // Page tables the mapping may need: a run that is not aligned to 2 MiB
    // takes one more last-level table, and it can cross one 1 GiB boundary,
    // which makes two tables above them.
    let tables = n.div_ceil(512) + 3;
    let too_many = || n + tables > crate::frame::frames_above_high_watermark();
    if too_many() {
        // Freed ranges keep their frames until a drain.
        crate::deferred_free::drain();
        if too_many() {
            return None;
        }
    }
    valloc_with(size, true)
}

/// Core of [`valloc`] / [`valloc_large`]. With `keep_reserve` the window keeps
/// [`VALLOC_KEEP_PAGES`] free, and the allocation is undone when free memory
/// reaches the `high` watermark plus the lowmem reserve on the way: other CPUs
/// allocate at the same time.
fn valloc_with(size: usize, keep_reserve: bool) -> Option<NonNull<u8>> {
    let n = size.div_ceil(4096);
    if n == 0 {
        return None;
    }
    // Deferred frees sequester VA and frames until drained; under
    // churn, drain before the window fills with retired ranges.
    crate::deferred_free::drain_if_pending_at_least(crate::deferred_free::DRAIN_THRESHOLD);
    let claim = |map: &mut VaMap| {
        if keep_reserve && VALLOC_PAGES - map.used_pages < n + VALLOC_KEEP_PAGES {
            return None;
        }
        map.alloc_run(n)
    };
    // Bound first: a guard in the `match` head would live to the end of the
    // `match`, and the drain takes this lock.
    let claimed = claim(&mut VALLOC_MAP.lock());
    let base_page = match claimed {
        Some(page) => page,
        None => {
            // The window may be full of deferred frees rather than
            // live allocations: drain and retry once before failing.
            crate::deferred_free::drain();
            claim(&mut VALLOC_MAP.lock())?
        }
    };
    let base = valloc_base() + (base_page as u64) * 4096;

    let mut done = 0usize;
    while done < n {
        let va = VirtAddr::new(base + (done as u64) * 4096);
        // Each page is waited for by itself ([`crate::slowpath`]). A task that was killed
        // goes no further than the first (`vm_area_alloc_pages`).
        let gives_up = done != 0
            && crate::reclaim::zone_is_short(crate::frame::default_zone())
            && crate::slowpath::is_dying();
        let short = keep_reserve && crate::frame::frames_above_high_watermark() == 0;
        let frame = if short || gives_up {
            None
        } else {
            crate::frame::alloc_frame().ok()
        };
        let Some(frame) = frame else {
            // SAFETY: `done` pages were mapped above.
            unsafe { unmap_and_free(base, done) };
            VALLOC_MAP.lock().free_run(base_page, n);
            return None;
        };
        // SAFETY: kernel VA in the reserved vmalloc slot; frame is ours.
        if unsafe { map_kernel_page(va, frame.start_address()) }.is_err() {
            crate::frame::free_frame(frame);
            // SAFETY: `done` pages were mapped above (this one is not).
            unsafe { unmap_and_free(base, done) };
            VALLOC_MAP.lock().free_run(base_page, n);
            return None;
        }
        mod_node_of(frame.start_address(), NodeItem::Vmalloc, 1);
        done += 1;
    }
    NonNull::new(base as *mut u8)
}

/// Free a `valloc` allocation. The unmap is deferred
/// (`crate::deferred_free`): this is reached from
/// `GlobalAlloc::dealloc`, which may run with any lock held or
/// interrupts masked, and the broadcast invalidation waits for
/// every CPU — a peer spinning on a lock this CPU holds, in a wait
/// that does not service shootdowns, deadlocks against it. The VA
/// and frames stay sequestered (mapped, unreused) until the drain,
/// so no stale translation can name reused memory. Callers that
/// need the range gone synchronously call
/// `crate::deferred_free::drain` after this.
///
/// # Safety
/// `ptr` must have come from `valloc` and `size` be the same size passed there.
pub unsafe fn vfree(ptr: NonNull<u8>, size: usize) {
    // Claim before deferring: validate alignment, window, and the
    // exact live run, consuming its live bit under the map lock.
    // A double free, interior pointer, or wrong size is refused and
    // leaked here — never deferred into an unmap of frames that may
    // have been reallocated by drain time. The lock is a leaf (the
    // claim scans bitmap words only) and IRQ-safe, matching the
    // contexts `vfree` is reached from.
    let base = ptr.as_ptr() as u64;
    let n = size.div_ceil(4096);
    let claimed = base & 0xFFF == 0
        && size != 0
        && (valloc_base()..valloc_limit()).contains(&base)
        && VALLOC_MAP
            .lock()
            .claim_free(((base - valloc_base()) / 4096) as usize, n);
    if !claimed {
        INVALID_FREES.fetch_add(1, Ordering::Relaxed);
        return;
    }
    crate::deferred_free::defer_or_free(crate::deferred_free::DeferredFree::Valloc { base, size });
}

/// The deferred half of [`vfree`]: unmap + free every backing DATA
/// frame, free any page tables the range leaves empty
/// (`unmap_and_free` → `free_empty_pt` cascade, keeping only the
/// shared reserved top-level slot), then reclaim the VA. Fully
/// reclaiming — no residual page-table retention. Each leaf is
/// unmapped with a global (broadcast) invalidation, so peers cannot
/// hold a stale entry for a freed table.
///
/// # Safety
/// `base`/`size` must be a live `valloc` allocation not yet freed,
/// and the caller must be in a context that may wait for the
/// broadcast invalidation (the deferred-free drain).
pub(crate) unsafe fn vfree_now(base: u64, size: usize) {
    let n = size.div_ceil(4096);
    // Re-validate the claimed run before unmapping anything: if the
    // bitmap no longer shows exactly this used run with its live
    // bit consumed, the entry is corrupt — leak it whole rather
    // than unmap a neighbour's frames.
    let base_page = if base & 0xFFF == 0 && (valloc_base()..valloc_limit()).contains(&base) {
        ((base - valloc_base()) / 4096) as usize
    } else {
        INVALID_FREES.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if !VALLOC_MAP.lock().retiring_run(base_page, n) {
        INVALID_FREES.fetch_add(1, Ordering::Relaxed);
        return;
    }
    // SAFETY: the claimed run validated above; these are our pages.
    unsafe { unmap_and_free(base, n) };
    if !VALLOC_MAP.lock().finish_free(base_page, n) {
        // Unmapped but VA not reclaimed: leak the VA, count it.
        INVALID_FREES.fetch_add(1, Ordering::Relaxed);
    }
}

/// Pre-populate the vmalloc window's kernel PML4/L0 slot in the live kernel
/// root, so the by-value kernel-half copy in `new_user_pml4` shares the same
/// lower tables and vmalloc/ioremap mappings are visible in EVERY address
/// space. MUST run at boot, after `init_mmu` installs the final kernel root and
/// BEFORE the first user address space is created. Idempotent.
pub fn reserve_kernel_slot() -> Result<(), VmallocError> {
    debug_assert_eq!(
        ((vmalloc_base() >> 39) & 0x1FF) as usize,
        KERNEL_PML4_SLOT,
        "VMALLOC_BASE does not decode to KERNEL_PML4_SLOT"
    );
    let root = crate::bpf_text::kernel_root_for_mapping().ok_or(VmallocError::Exhausted)?;
    // SAFETY: `root` is the live kernel root; single-threaded boot context.
    unsafe { reserve_slot(root, KERNEL_PML4_SLOT) }
}

/// Install an empty next-level table under `root[slot]` if absent, so the slot
/// is shared by every address space that later copies the kernel half.
///
/// # Safety
/// `root` must be the live, identity-reachable kernel root and the caller
/// single-threaded (boot).
#[cfg(target_arch = "x86_64")]
unsafe fn reserve_slot(root: PhysAddr, slot: usize) -> Result<(), VmallocError> {
    use crate::x86_64::paging::{PageTable, PageTableEntry, PtFlags};
    // SAFETY: caller's contract — live kernel PML4.
    let pml4 = unsafe { &mut *root.kernel_mut_ptr::<PageTable>() };
    if slot >= pml4.entries.len() {
        return Err(VmallocError::BadLen);
    }
    if pml4.entries[slot].is_present() {
        return Ok(());
    }
    let frame = crate::frame::alloc_frame().map_err(|_| VmallocError::Exhausted)?;
    let phys = frame.start_address();
    crate::frame::__pagetable_register(phys.raw());
    // SAFETY: fresh frame, exclusively ours until published below.
    unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0, 4096) };
    pml4.entries[slot] = PageTableEntry::new(phys, PtFlags::PRESENT | PtFlags::WRITABLE);
    Ok(())
}

#[cfg(target_arch = "aarch64")]
unsafe fn reserve_slot(root: PhysAddr, slot: usize) -> Result<(), VmallocError> {
    use crate::aarch64::paging::{PageTable, PageTableEntry};
    // SAFETY: caller's contract — live TTBR1 L0.
    let l0 = unsafe { &mut *root.kernel_mut_ptr::<PageTable>() };
    if slot >= l0.entries.len() {
        return Err(VmallocError::BadLen);
    }
    if l0.entries[slot].is_valid() {
        return Ok(());
    }
    let frame = crate::frame::alloc_frame().map_err(|_| VmallocError::Exhausted)?;
    let phys = frame.start_address();
    // SAFETY: fresh frame, exclusively ours until published below.
    unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0, 4096) };
    // Table descriptor: bits[1:0] = 0b11 (valid + table); leaf entries carry
    // the real permissions.
    l0.entries[slot] = PageTableEntry::from_raw(phys.raw() | 0b11);
    Ok(())
}

// ── In-kernel smoke ───────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// Invalid `vfree`s are refused at claim time and leak: wrong size,
/// interior pointer, and double free never reach the deferred unmap,
/// while the exact free still drains and reclaims the VA.
fn smoke_vmalloc_invalid_frees_are_refused() -> TestResult {
    crate::deferred_free::drain();
    let Some(p) = valloc(8192) else {
        return TestResult::Skip("valloc unavailable (kernel slot not reserved)");
    };
    let refused_before = invalid_frees();
    // Wrong size (half the run): refused, allocation stays live.
    // SAFETY: deliberately invalid frees of a live allocation; each
    // must be refused by the claim gate without unmapping anything.
    unsafe { vfree(p, 4096) };
    // Interior pointer: refused.
    let interior = NonNull::new((p.as_ptr() as u64 + 4096) as *mut u8).expect("non-null");
    // SAFETY: as above.
    unsafe { vfree(interior, 4096) };
    // Oversize into whatever follows: refused.
    // SAFETY: as above.
    unsafe { vfree(p, 16384) };
    if invalid_frees() != refused_before + 3 {
        return TestResult::Fail("invalid vfree not refused at claim");
    }
    if crate::deferred_free::pending() != 0 {
        return TestResult::Fail("invalid vfree reached the deferred queue");
    }
    // The exact free claims and defers; a second identical free is
    // refused because the live bit is already consumed.
    // SAFETY: matching valloc pointer and size.
    unsafe { vfree(p, 8192) };
    // SAFETY: double free; must be refused.
    unsafe { vfree(p, 8192) };
    if invalid_frees() != refused_before + 4 {
        return TestResult::Fail("double vfree not refused");
    }
    crate::deferred_free::drain();
    // VA reclaimed: the same size allocates again.
    let Some(p2) = valloc(8192) else {
        return TestResult::Fail("valloc after drained free failed");
    };
    // SAFETY: matching valloc pointer and size.
    unsafe { vfree(p2, 8192) };
    crate::deferred_free::drain();
    TestResult::Pass
}
kernel_test_in!("memory", smoke_vmalloc_invalid_frees_are_refused);

/// Ranges side by side are freed in any order while the ones before them wait
/// for their unmap, and all of them come back. Regression: a freed range lost
/// its start at once, so the range below it seemed to go on through it, its own
/// free was refused, and it was mapped for ever.
fn smoke_vfree_of_neighbours_gives_all_back() -> TestResult {
    const RANGES: usize = 6;
    const SIZE: usize = 8192;
    for from_above in [false, true] {
        let mut ranges = [None; RANGES];
        for range in &mut ranges {
            *range = valloc(SIZE);
        }
        let refused = invalid_frees();
        let mut order: [usize; RANGES] = core::array::from_fn(|at| at);
        if from_above {
            order.reverse();
        }
        for at in order {
            if let Some(range) = ranges[at] {
                // SAFETY: matching pointer and size, freed once.
                unsafe { vfree(range, SIZE) };
            }
        }
        crate::deferred_free::drain_all_for_test();
        if ranges.iter().any(Option::is_none) {
            return TestResult::Skip("valloc unavailable");
        }
        if invalid_frees() != refused {
            return TestResult::Fail("the free of a range beside a freed one was refused");
        }
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_vfree_of_neighbours_gives_all_back);

/// A request that no run of the window can serve is refused. Regression: the
/// second look, after a drain, waited for the map lock that the first still
/// held.
fn smoke_valloc_refuses_what_the_window_cannot_hold() -> TestResult {
    let Some(p) = valloc(8192) else {
        return TestResult::Skip("valloc unavailable (kernel slot not reserved)");
    };
    // The page above is in use, so no run is as long as the window.
    let whole = valloc(VALLOC_PAGES * 4096);
    // SAFETY: matching pointer and size.
    unsafe { vfree(p, 8192) };
    if let Some(whole) = whole {
        // SAFETY: as above.
        unsafe { vfree(whole, VALLOC_PAGES * 4096) };
        return TestResult::Fail("a run as long as the window was served from a used one");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_valloc_refuses_what_the_window_cannot_hold);
