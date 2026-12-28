// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-domain heap for module allocations.
//!
//! Module images cannot carry an MTE allocation tag: instruction fetch and
//! PC-relative rodata references do not propagate one. Module *allocations*
//! can, and `narf_kmalloc` routes active module domains here so their buffers
//! are not reachable through another domain's pointer.
//!
//! # Two mechanisms, one shape
//!
//! aarch64 protects the region with MTE: pages are `ATTR_TAGGED`, granules
//! carry the domain's tag, and allocations come back as tagged pointers.
//! x86_64 protects it with PKS: pages carry `PtFlags::pk(D)` and `IA32_PKRS`
//! denies that key outside the domain's scope, so the pointer itself stays
//! ordinary. Same region layout, same allocator, same `owns`/`owner`
//! arithmetic — only how a page is made unreachable differs.
//!
//! Worth having in one file rather than two. The interesting parts — that the
//! owner is derived from the address, that windows are fixed-stride, that the
//! allocator's metadata is out of band — are properties of the design, not of
//! either mechanism, and they were getting restated per architecture
//! elsewhere in this tree.
//!
//! # Why not tag the kernel heap
//!
//! Because protection is per page while the enabling state is per CPU. Marking
//! the general heap `ATTR_TAGGED` (or `pk(D)`) would make ordinary kernel
//! accesses to heap memory inside a domain scope fault — and the kernel
//! touches the heap constantly inside those scopes. The protected set has to
//! stay bounded to memory whose every access the kernel controls, which is
//! what a dedicated region gives.
//!
//! # Why not reuse `slab`
//!
//! `slab` threads its free list through the objects themselves — it writes
//! `FreeBlock { next }` into freed memory. On aarch64 those writes come from
//! allocator code holding an untagged pointer, so over a tagged region every
//! free would fault. An allocator for protected memory must keep its metadata
//! *out of band*, which is why this is a bitmap rather than a free list.
//!
//! The x86 side could have tolerated inline metadata — a free running inside
//! the domain's own scope has `pk(D)` permitted — but only there, and only for
//! frees that happen in-scope. `free` deliberately does not require that, so
//! the bitmap is what makes both architectures behave the same way.
//!
//! # Shape
//!
//! One 512 GiB slot, carved into a fixed-stride window per domain, so an
//! address identifies its domain by arithmetic alone. That matters for `free`:
//! a buffer may be released outside the scope that allocated it, or from a
//! different domain entirely, and deriving the owner from the pointer avoids
//! depending on who happens to be running.
//!
//! The stride is the window's *capacity* (64 MiB, twice the largest frame a
//! webcam driver may deliver), not its footprint: pages are mapped and protected
//! on demand, only where an allocation lands, and the bitmaps are allocated at a
//! domain's first allocation. So a window grows with use, and a domain that
//! never allocates costs nothing. Freeing a large allocation unmaps its pages
//! again; the pages of small ones stay for reuse. That growth is what lets
//! `narf_kmalloc` refuse instead of falling back to the shared heap
//! (#4165 slice 1): size and fullness stop being reasons to decline until
//! the capacity itself is exhausted, and every decline is a named
//! [`AllocRefusal`], counted, never a silent shared-heap allocation.
//!
//! Allocation is a first-fit run over 64-byte blocks with the bitmap in
//! ordinary kernel memory. Coarse, and deliberately so: modules allocate
//! rarely, and the property being bought is isolation, not throughput.
//!
//! # Without a protection backend
//!
//! x86_64 without PKS (AMD, and most Intel client parts) and aarch64 without
//! MTE cannot protect a page this way. There a window is ordinary kernel memory:
//! still the domain's own, never the shared heap, but other domains can reach
//! it, as they can reach a module's image and statics on the same machines
//! (`docs/DOMAIN_BACKENDS.md`). Refusing instead would isolate nothing and would
//! take away every module that allocates. [`is_protected`] tells the two apart.
//!
//! # What it does not do
//!
//! Tags are written when a window page is mapped and are not rotated on free.
//! This buys domain isolation — a pointer derived outside the domain carries a
//! different tag — not use-after-free detection, which would need a fresh tag
//! per allocation and a matching pointer handed back.

use core::alloc::Layout;
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_arch = "aarch64")]
use narf_arch::aarch64::mte;
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

/// PML4 (x86_64) / L0 (aarch64) slot holding the per-domain heap. Above the
/// poke window (277).
pub const HEAP_L0_SLOT: usize = 278;
/// Base kernel VA of the region.
pub const HEAP_BASE: u64 = 0xFFFF_8B00_0000_0000;

const _: () = assert!(
    ((HEAP_BASE >> 39) & 0x1FF) as usize == HEAP_L0_SLOT,
    "HEAP_BASE does not decode to HEAP_L0_SLOT"
);

/// Capacity of one domain's window. Pages inside it are mapped on
/// demand (see the module docs), so this bounds a single allocation and
/// a domain's total live module heap, not its resident footprint.
pub const DOMAIN_STRIDE: u64 = 64 << 20;
/// Allocation granularity. Also the minimum alignment any allocation gets.
pub const BLOCK: u64 = 64;
/// Blocks in one domain's window.
const BLOCKS: usize = (DOMAIN_STRIDE / BLOCK) as usize;
const WORDS: usize = BLOCKS / 64;
const PAGE: u64 = 4096;
const PAGES: usize = (DOMAIN_STRIDE / PAGE) as usize;
const PAGE_WORDS: usize = PAGES / 64;
const BLOCKS_PER_PAGE: usize = (PAGE / BLOCK) as usize;
/// Pages from which an allocation counts as large: it may not draw on the
/// kernel's low-memory reserve, and freeing it unmaps the pages wholly inside it
/// when they are this many.
const LARGE_PAGES: usize = 64;
/// Pages claimed per batch of a window growth. The batch is claimed
/// under the pool lock and mapped after dropping it (see [`grow`]), so
/// this bounds claim bookkeeping per lock hold, not mapping work.
const GROW_BATCH: usize = 64;
/// Bounded waits for a page another CPU has claimed but not yet
/// mapped, in re-checks of the claim state. The claimer maps with no
/// lock held and IRQs as its caller left them, so it makes progress
/// while a waiter spins; the bound exists so a claimer that died or
/// was descheduled indefinitely turns into a counted `MapFailed`
/// refusal instead of an unbounded spin. A claim owned by this CPU
/// never waits at all (see [`grow`]).
const CLAIM_WAIT_CHECKS: usize = 4096;
/// Spin iterations between claim-state re-checks, so waiters do not
/// hammer the pool lock the claimer needs to publish.
const CLAIM_WAIT_SPINS: usize = 1024;
const NUM_DOMAINS: usize = 16;

/// Bitmap and claim-owner bytes of one domain: block bits, mapped
/// bits, claiming bits, then one owner CPU per page.
const BITMAP_BYTES: usize = (WORDS + 2 * PAGE_WORDS) * 8 + PAGES * 2;
/// `claim_owner` value for a page nobody has claimed.
const NO_CLAIM_OWNER: u16 = u16::MAX;

struct DomainPool {
    /// One bit per 64-byte block; 1 = in use.
    used: &'static mut [u64],
    /// One bit per page; 1 = mapped and protected. Published only
    /// after the mapping exists, under the pool lock.
    mapped_pages: &'static mut [u64],
    /// One bit per page; 1 = claimed by a growth that is mapping it
    /// outside the pool lock. Disjoint from `mapped_pages`: publish
    /// sets the mapped bit and clears the claim in one lock hold.
    claiming_pages: &'static mut [u64],
    /// CPU that claimed each page, or [`NO_CLAIM_OWNER`]. Lets a
    /// waiter tell "another CPU is mapping this" (wait, bounded)
    /// from "this CPU already claimed it and re-entered" (refuse at
    /// once — waiting would deadlock against itself).
    claim_owner: &'static mut [u16],
}

/// Give `domain` its bitmaps if it has none. They are allocated without the
/// pool lock; of two first allocations at once, one keeps its pair. They come
/// from `valloc` and not the kernel heap, whose slab may belong to the domain
/// that is running (`slab::domain`), and because it needs no contiguous frames.
fn ensure_pool(domain: u8) -> bool {
    if POOLS.lock()[domain as usize].is_some() {
        return true;
    }
    let Some(memory) = crate::vmalloc::valloc(BITMAP_BYTES) else {
        return false;
    };
    let words = memory.cast::<u64>().as_ptr();
    // SAFETY: `memory` is a page-aligned allocation of `BITMAP_BYTES`, ours
    // alone, and it is initialised before the slices are made: bitmaps
    // zeroed, claim owners set to `NO_CLAIM_OWNER`. The owner array
    // follows the bitmaps at an 8-byte boundary, so its `u16`
    // alignment is met.
    let (used, mapped_pages, claiming_pages, claim_owner) = unsafe {
        core::ptr::write_bytes(words, 0, WORDS + 2 * PAGE_WORDS);
        let owners = words.add(WORDS + 2 * PAGE_WORDS).cast::<u16>();
        core::ptr::write_bytes(owners, 0xFF, PAGES);
        let (used, rest) =
            core::slice::from_raw_parts_mut(words, WORDS + 2 * PAGE_WORDS).split_at_mut(WORDS);
        let (mapped_pages, claiming_pages) = rest.split_at_mut(PAGE_WORDS);
        let claim_owner = core::slice::from_raw_parts_mut(owners, PAGES);
        (used, mapped_pages, claiming_pages, claim_owner)
    };
    {
        let mut g = POOLS.lock();
        let slot = &mut g[domain as usize];
        if slot.is_none() {
            *slot = Some(DomainPool {
                used,
                mapped_pages,
                claiming_pages,
                claim_owner,
            });
            return true;
        }
    }
    // SAFETY: from `valloc` above with this size; the slices were not kept.
    unsafe { crate::vmalloc::vfree(memory, BITMAP_BYTES) };
    true
}

/// What makes a window page its domain's own. Shared with the per-domain
/// slab (`slab::domain`), whose pages live in their own window but are
/// keyed/tagged by exactly this mechanism.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protection {
    /// The domain's MTE tag or PKS key.
    Key(u8),
    /// Nothing: this CPU has no protection backend (see the module docs).
    None,
}

/// Why a domain-heap allocation (or free) was refused.
///
/// #4165 slice 1: there is no shared-heap fallback behind
/// `narf_kmalloc`, so every decline is one of these, by name, counted
/// in [`refusal_count`]. A refusal is the isolation policy working —
/// the alternative was a module buffer in the kernel's own heap — but it
/// must never be silent, or a module that stops allocating looks like a
/// module bug.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocRefusal {
    /// Zero-sized layout. Not an isolation decision; named so the
    /// census is complete.
    InvalidLayout,
    /// Allocation attempted in FRAME context. FRAME's key/tag is open
    /// everywhere by design, so a FRAME "module allocation" would be
    /// reachable from every domain. Module code runs in its domain
    /// scope; reaching here means a callback path is not scoped.
    FrameContext,
    /// The domain has no protection key/tag (aarch64 domain with no
    /// image tag).
    UntaggableDomain,
    /// Larger than a whole window's capacity, or aligned beyond it.
    Oversized,
    /// No free run of blocks fits inside the window's capacity.
    WindowFull,
    /// Growing the window failed: its bitmaps, frame allocation or page
    /// mapping, or a large request that free memory can't spare.
    MapFailed,
    /// `narf_kfree` handed a pointer this heap does not own. Formerly
    /// forwarded to the shared heap's `dealloc`; now refused, because
    /// no `narf_kmalloc` allocation lives there any more and freeing a
    /// foreign pointer into any allocator is corruption.
    ForeignPointer,
}

impl AllocRefusal {
    /// Every refusal, for censuses and first-occurrence logging.
    pub const ALL: [Self; 7] = [
        Self::InvalidLayout,
        Self::FrameContext,
        Self::UntaggableDomain,
        Self::Oversized,
        Self::WindowFull,
        Self::MapFailed,
        Self::ForeignPointer,
    ];

    /// Stable kebab-case name for logs and diagnostics. Renaming one
    /// is a visible change to the refusal census, not a refactor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InvalidLayout => "invalid-layout",
            Self::FrameContext => "frame-context",
            Self::UntaggableDomain => "untaggable-domain",
            Self::Oversized => "oversized",
            Self::WindowFull => "window-full",
            Self::MapFailed => "map-failed",
            Self::ForeignPointer => "foreign-pointer",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::InvalidLayout => 0,
            Self::FrameContext => 1,
            Self::UntaggableDomain => 2,
            Self::Oversized => 3,
            Self::WindowFull => 4,
            Self::MapFailed => 5,
            Self::ForeignPointer => 6,
        }
    }
}

static REFUSALS: [AtomicU64; AllocRefusal::ALL.len()] =
    [const { AtomicU64::new(0) }; AllocRefusal::ALL.len()];

/// Count one refusal; returns the new total for that reason, so a
/// caller can log the first occurrence and stay quiet after.
pub fn record_refusal(reason: AllocRefusal) -> u64 {
    REFUSALS[reason.index()].fetch_add(1, Ordering::Relaxed) + 1
}

/// How many times `reason` has refused since boot.
#[must_use]
pub fn refusal_count(reason: AllocRefusal) -> u64 {
    REFUSALS[reason.index()].load(Ordering::Relaxed)
}

/// Each domain's bitmaps, `None` until it first allocates.
static POOLS: IrqSafeSpinLock<[Option<DomainPool>; NUM_DOMAINS]> =
    IrqSafeSpinLock::new([const { None }; NUM_DOMAINS]);

/// Base VA of `domain`'s window, untagged.
#[inline]
const fn window_base(domain: u8) -> u64 {
    HEAP_BASE + (domain as u64) * DOMAIN_STRIDE
}

/// Whether `ptr` points inside this region. Tag-insensitive: callers hold the
/// tagged pointer, and the answer must not depend on that.
#[inline]
#[must_use]
pub fn owns(ptr: *const u8) -> bool {
    let a = canonical(ptr as u64);
    (HEAP_BASE..HEAP_BASE + (NUM_DOMAINS as u64) * DOMAIN_STRIDE).contains(&a)
}

/// An address with any MTE tag removed, so range checks and offsets do not
/// depend on which alias the caller happens to hold. Identity on x86, where
/// the protection lives in the PTE and the pointer is ordinary.
#[inline]
pub(crate) fn canonical(a: u64) -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        mte::with_tag(a, mte::UNTAGGED_KERNEL_TAG)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        a
    }
}

/// The domain owning `ptr`, or `None` when it is outside the region.
#[inline]
#[must_use]
pub fn owner(ptr: *const u8) -> Option<DomainId> {
    if !owns(ptr) {
        return None;
    }
    let a = canonical(ptr as u64);
    Some(DomainId::new(((a - HEAP_BASE) / DOMAIN_STRIDE) as u8))
}

/// Map one page of `domain`'s window and give it the domain's
/// protection. Windows grow a page at a time, where an allocation
/// lands; capacity is not footprint.
///
/// # Safety
/// Caller has claimed the page in `claiming_pages` (so no other
/// growth maps it) and established it is unmapped. No pool lock is
/// held: mapping allocates frames and page tables and may wait on
/// other CPUs, none of which may happen under that lock.
unsafe fn map_page(domain: u8, protection: Protection, page: usize) -> bool {
    let Ok(frame) = crate::frame::alloc_frame() else {
        return false;
    };
    // SAFETY: forwarded; the fresh frame is exclusively ours.
    if unsafe {
        map_domain_page(
            window_base(domain) + (page as u64) * PAGE,
            protection,
            frame,
        )
    } {
        true
    } else {
        crate::frame::free_frame(frame);
        false
    }
}

/// Map `frame` at `base` (an unmapped page inside a reserved kernel
/// slot) and give it `protection`: the domain's PKS key in the leaf on
/// x86_64, `ATTR_TAGGED` plus the domain's MTE tag on every granule on
/// aarch64, or an ordinary kernel page where this CPU has no backend.
/// This is the one keying mechanism; the module heap window above and
/// the per-domain slab window (`slab::domain`) both map through it, so
/// a slab page and a module-heap page of one domain carry the same
/// key/tag and the same scope reaches both.
///
/// # Safety
/// `base` must name an unmapped page inside a slot reserved at boot
/// (`bpf_text::reserve_kernel_slots`), and `frame` must be exclusively
/// the caller's. On `false` nothing is mapped and the caller still
/// owns `frame`.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn map_domain_page(
    base: u64,
    protection: Protection,
    frame: crate::frame::PhysFrame,
) -> bool {
    use crate::aarch64::paging::PtFlags;
    let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
        return false;
    };
    // Tagged Normal, RW at EL1, never executable. `ATTR_TAGGED` replaces
    // `ATTR_NORMAL` rather than joining it: AttrIndx is a 3-bit field.
    let attr = match protection {
        Protection::Key(_) => PtFlags::ATTR_TAGGED,
        Protection::None => PtFlags::ATTR_NORMAL,
    };
    let flags = PtFlags::AP_RW_EL1 | PtFlags::UXN | PtFlags::PXN | attr;
    // SAFETY: `root` is the live kernel root and the caller established
    // that this reserved domain page is currently unmapped.
    if unsafe {
        crate::paging::map_4kb(
            root,
            crate::VirtAddr::new(base),
            frame.start_address(),
            flags,
        )
    }
    .is_err()
    {
        return false;
    }
    let Protection::Key(key) = protection else {
        return true;
    };
    // Tag every granule AFTER mapping. Same ordering `bpf_arena` and
    // `module_text` need: a store through a non-tagged alias may leave a
    // granule's tag UNKNOWN, so tagging has to be the last write.
    let tagged = mte::with_tag(base, key);
    let mut off = 0u64;
    while off < PAGE {
        // SAFETY: inside the page just mapped RW at EL1.
        unsafe { mte::stg((tagged + off) as *mut u8) };
        off += 16;
    }
    true
}

/// x86_64: the domain travels in the leaf as a protection key, so there is no
/// second pass over the memory. `IA32_PKRS` denies key `D` outside `D`'s
/// scope, which is what makes another domain's access fault.
///
/// # Safety
/// Same as the aarch64 arm.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn map_domain_page(
    base: u64,
    protection: Protection,
    frame: crate::frame::PhysFrame,
) -> bool {
    use crate::x86_64::paging::PtFlags;
    let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
        return false;
    };
    let mut flags = PtFlags::PRESENT | PtFlags::WRITABLE | PtFlags::NO_EXEC;
    if let Protection::Key(key) = protection {
        flags |= PtFlags::pk(key);
    }
    // SAFETY: forwarded.
    unsafe {
        crate::paging::map_4kb(
            root,
            crate::VirtAddr::new(base),
            frame.start_address(),
            flags,
        )
        .is_ok()
    }
}

/// NARF runs on the two architectures above; this arm only keeps the
/// function total.
///
/// # Safety
/// Same as the aarch64 arm.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) unsafe fn map_domain_page(
    _base: u64,
    _protection: Protection,
    _frame: crate::frame::PhysFrame,
) -> bool {
    false
}

#[inline]
fn bit(w: &[u64], i: usize) -> bool {
    w[i / 64] & (1 << (i % 64)) != 0
}

/// The first index in `from..to` whose bit equals `value`.
fn next_bit(w: &[u64], value: bool, from: usize, to: usize) -> Option<usize> {
    let mut i = from;
    while i < to {
        let word = if value { w[i / 64] } else { !w[i / 64] };
        let rest = word >> (i % 64);
        if rest != 0 {
            let found = i + rest.trailing_zeros() as usize;
            return (found < to).then_some(found);
        }
        i = (i / 64 + 1) * 64;
    }
    None
}

/// Set (or clear) the bits `from..to`.
fn write_bits(w: &mut [u64], value: bool, from: usize, to: usize) {
    let mut i = from;
    while i < to {
        let n = (64 - i % 64).min(to - i);
        let mask = (u64::MAX >> (64 - n)) << (i % 64);
        if value {
            w[i / 64] |= mask;
        } else {
            w[i / 64] &= !mask;
        }
        i += n;
    }
}

/// The first run of `need` clear bits that starts at a multiple of `step`.
fn find_run(used: &[u64], need: usize, step: usize) -> Option<usize> {
    let blocks = used.len() * 64;
    let mut start = 0usize;
    loop {
        start = next_bit(used, false, start, blocks)?.next_multiple_of(step);
        if start + need > blocks {
            return None;
        }
        match next_bit(used, true, start, start + need) {
            Some(taken) => start = taken + 1,
            None => return Some(start),
        }
    }
}

/// Claim up to `out.len()` unmapped, unclaimed pages of `pages` for
/// `cpu`, marking them claiming. Returns how many were claimed into
/// `out`, and the owner of the first page in the range that another
/// growth has claimed but not yet mapped, if any. Pure bitmap work:
/// the caller holds the pool lock, and mapping happens after it is
/// dropped.
fn claim_batch(
    mapped_pages: &[u64],
    claiming_pages: &mut [u64],
    claim_owner: &mut [u16],
    pages: core::ops::Range<usize>,
    cpu: u16,
    out: &mut [usize],
) -> (usize, Option<u16>) {
    let mut claimed = 0;
    let mut pending = None;
    for page in pages {
        if bit(mapped_pages, page) {
            continue;
        }
        if bit(claiming_pages, page) {
            if pending.is_none() {
                pending = Some(claim_owner[page]);
            }
            continue;
        }
        if claimed == out.len() {
            // Batch full; a later round claims the rest. Still note
            // a pending claim only if nothing was claimed, which is
            // the one case the caller waits on.
            if claimed > 0 {
                break;
            }
            continue;
        }
        write_bits(claiming_pages, true, page, page + 1);
        claim_owner[page] = cpu;
        out[claimed] = page;
        claimed += 1;
    }
    (claimed, pending)
}

/// Publish a claimed batch after mapping outside the lock: pages in
/// `mapped` become mapped, every claim in `batch` is cleared. A page
/// whose mapping failed returns to plain unmapped, so a later growth
/// retries it rather than waiting on a dead claim.
fn publish_batch(
    mapped_pages: &mut [u64],
    claiming_pages: &mut [u64],
    claim_owner: &mut [u16],
    batch: &[usize],
    mapped: &[usize],
) {
    for &page in mapped {
        write_bits(mapped_pages, true, page, page + 1);
    }
    for &page in batch {
        write_bits(claiming_pages, false, page, page + 1);
        claim_owner[page] = NO_CLAIM_OWNER;
    }
}

/// Map and protect the pages of `pages` that `domain`'s window lacks.
/// The caller has claimed the blocks; a page that a neighbouring
/// allocation shares is mapped by whichever comes first.
///
/// Claim before map, grow outside the lock: a batch of pages is
/// claimed in `claiming_pages` under the pool lock, the lock is
/// dropped, the batch is mapped, and the result is published under
/// the lock again. Mapping must not run under `POOLS`: it is an
/// IRQ-masking lock every module allocation waits for, while
/// `map_page` allocates frames and page tables — paths that can
/// reclaim, re-enter the allocator, and wait on other CPUs (TLB
/// shootdown acknowledgements among them). A CPU spinning for
/// `POOLS` with IRQs masked cannot acknowledge a shootdown, so
/// mapping under the lock is a cross-CPU deadlock shape, not just
/// latency. The claim bits are what make dropping the lock sound:
/// no second growth maps a claimed page, and nobody is handed a
/// pointer into it until the mapped bit is published.
///
/// A page claimed by another CPU is waited on, bounded by
/// [`CLAIM_WAIT_CHECKS`]; expiry is a refusal, not a hang. A page
/// claimed by *this* CPU means the growth re-entered itself — an IRQ
/// allocation sharing an edge page with the growth it interrupted,
/// or a synchronous allocator re-entry out of frame allocation —
/// and waiting would deadlock against the interrupted claimer, so it
/// refuses at once. Either refusal surfaces as the counted
/// `MapFailed`; the blocks are released by the caller and a later
/// allocation retries against the by-then-mapped page.
///
/// A large growth is refused before it takes a page when free memory, page
/// tables included, would fall below the `high` watermark, as
/// `vmalloc::valloc_large` does: draining the reserve would fail the kernel's
/// own next allocation.
fn grow(domain: u8, protection: Protection, pages: core::ops::Range<usize>) -> bool {
    let missing = {
        let g = POOLS.lock();
        let Some(pool) = &g[domain as usize] else {
            return false;
        };
        pages
            .clone()
            .filter(|&page| !bit(pool.mapped_pages, page))
            .count()
    };
    if missing == 0 {
        return true;
    }
    let large = pages.len() >= LARGE_PAGES;
    let tables = missing.div_ceil(512) + 3;
    if large && missing + tables > crate::frame::frames_above_high_watermark() {
        return false;
    }
    let cpu = u16::try_from(narf_lib::percpu::current_cpu()).unwrap_or(NO_CLAIM_OWNER - 1);
    let mut waits = 0usize;
    // Scan cursor: batches claim forward from here so a large growth
    // does not rescan its whole range under the lock per batch. When
    // the cursor reaches the end, one verification scan of the full
    // range settles pages another growth had claimed ahead of it.
    let mut cursor = pages.start;
    loop {
        // Other CPUs allocate at the same time.
        if large && crate::frame::frames_above_high_watermark() == 0 {
            return false;
        }
        let mut batch = [0usize; GROW_BATCH];
        let (claimed, pending) = {
            let mut g = POOLS.lock();
            let Some(pool) = &mut g[domain as usize] else {
                return false;
            };
            let scan = if cursor < pages.end {
                cursor..pages.end
            } else {
                pages.clone()
            };
            claim_batch(
                pool.mapped_pages,
                pool.claiming_pages,
                pool.claim_owner,
                scan,
                cpu,
                &mut batch,
            )
        };
        if claimed == 0 {
            match pending {
                // The scan found nothing to claim and nothing
                // pending. From the cursor that only proves the
                // tail; verify the full range once before success.
                None if cursor < pages.end => {
                    cursor = pages.end;
                    continue;
                }
                // Every page is mapped: another growth finished the
                // range while this one waited or mapped.
                None => return true,
                // This CPU holds the claim and re-entered; waiting
                // deadlocks against itself. Refuse, counted.
                Some(owner) if owner == cpu => return false,
                Some(_) => {
                    waits += 1;
                    if waits > CLAIM_WAIT_CHECKS {
                        return false;
                    }
                    for _ in 0..CLAIM_WAIT_SPINS {
                        core::hint::spin_loop();
                    }
                    continue;
                }
            }
        }
        // Advance past this batch; a partial batch means the scan
        // reached the end, so the next round verifies in full.
        cursor = if claimed == GROW_BATCH {
            batch[claimed - 1] + 1
        } else {
            pages.end
        };
        // Map outside the lock. Stop at the first failure; pages
        // already mapped stay mapped (they are the window's now,
        // whoever's blocks cover them), the rest are unclaimed by
        // the publish below.
        let batch = &batch[..claimed];
        let mut mapped = [0usize; GROW_BATCH];
        let mut n_mapped = 0;
        let mut failed = false;
        for &page in batch {
            // SAFETY: the page is claimed by this growth and was
            // unmapped when claimed; no other growth maps it, and
            // the blocks covering it stay claimed by their owners.
            if unsafe { map_page(domain, protection, page) } {
                mapped[n_mapped] = page;
                n_mapped += 1;
            } else {
                failed = true;
                break;
            }
        }
        {
            let mut g = POOLS.lock();
            let Some(pool) = &mut g[domain as usize] else {
                return false;
            };
            publish_batch(
                pool.mapped_pages,
                pool.claiming_pages,
                pool.claim_owner,
                batch,
                &mapped[..n_mapped],
            );
        }
        if failed {
            return false;
        }
        // Loop: claim the next batch, or observe the range complete.
    }
}

/// Take the next run of mapped pages in `from..end` off the books, for the
/// caller to unmap.
fn take_mapped(domain: u8, from: usize, end: usize) -> Option<core::ops::Range<usize>> {
    let mut g = POOLS.lock();
    let pages = &mut *g[domain as usize].as_mut()?.mapped_pages;
    let first = next_bit(pages, true, from, end)?;
    let last = next_bit(pages, false, first, end).unwrap_or(end);
    write_bits(pages, false, first, last);
    Some(first..last)
}

/// Give back the blocks `start..start + need`, and the pages wholly inside them
/// when they are many (Linux `vfree` returns a large buffer's pages too). The
/// blocks stay claimed until the pages are gone, so nothing else can be using
/// or mapping them. Only what is mapped is unmapped, so a growth refused before
/// it took a page costs no TLB shootdown. Page tables stay for reuse.
fn release(domain: u8, start: usize, need: usize) {
    let first = start.div_ceil(BLOCKS_PER_PAGE);
    let end = (start + need) / BLOCKS_PER_PAGE;
    let root = crate::bpf_text::kernel_root_for_mapping();
    if let (Some(root), true) = (root, end >= first + LARGE_PAGES) {
        let mut next = first;
        while let Some(run) = take_mapped(domain, next, end) {
            let base = window_base(domain) + run.start as u64 * PAGE;
            // SAFETY: `map_page` mapped these non-global leaves; the owner is
            // done with the blocks, which stay claimed.
            unsafe {
                crate::paging::unmap_kernel_pages(
                    root,
                    crate::VirtAddr::new(base),
                    run.len() as u64,
                    &mut |phys| crate::frame::free_frame(crate::frame::PhysFrame::new(phys)),
                )
            };
            next = run.end;
        }
    }
    if let Some(pool) = &mut POOLS.lock()[domain as usize] {
        write_bits(pool.used, false, start, start + need);
    }
}

/// Whether this CPU keeps one domain's allocations out of another's reach.
/// Fixed once the CPU's features are enabled, well before any module loads.
#[inline]
#[must_use]
pub fn is_protected() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        mte::supported()
    }
    #[cfg(target_arch = "x86_64")]
    {
        narf_arch::x86_64::pks::is_active()
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        false
    }
}

/// The per-domain protection value: an MTE tag on aarch64, a PKS protection
/// key on x86. `None` for a domain that cannot be protected.
#[inline]
fn domain_key(domain: DomainId) -> Option<u8> {
    #[cfg(target_arch = "aarch64")]
    {
        // Must be the tag the domain's *image* carries: module code reaches
        // its buffers through pointers derived from that image.
        crate::module_text::domain_tag_of(domain)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        // PKS has all sixteen keys available — no value is reserved the way
        // MTE's 15 is by untagged kernel pointers — so every domain including
        // FRAME gets its own. FRAME's key is 0, which `enter_domain` always
        // permits, so a FRAME allocation is reachable everywhere by design.
        Some(domain.raw())
    }
}

/// The protection a new page of `domain` gets: its key/tag where this
/// CPU has a backend, [`Protection::None`] where it has none, and
/// `None` (the outer one) where a backend is live but the domain has
/// no key/tag to give — the caller must refuse rather than map the
/// page unprotected on a machine that could have protected it.
#[inline]
pub(crate) fn protection_for(domain: DomainId) -> Option<Protection> {
    if is_protected() {
        domain_key(domain).map(Protection::Key)
    } else {
        Some(Protection::None)
    }
}

/// Turn a window address into the pointer a caller should hold.
#[inline]
pub(crate) fn caller_ptr(va: u64, protection: Protection) -> *mut u8 {
    #[cfg(target_arch = "aarch64")]
    if let Protection::Key(key) = protection {
        return mte::with_tag(va, key) as *mut u8;
    }
    // x86: protection is in the PTE, so the pointer is ordinary.
    let _ = protection;
    va as *mut u8
}

/// Allocate `layout` from `domain`'s window, or refuse by name.
///
/// The pointer carries the domain's MTE tag on aarch64; on x86 it is an
/// ordinary address whose *page* carries the domain's protection key.
/// The window grows (pages mapped on demand) to cover the allocation,
/// up to the [`DOMAIN_STRIDE`] capacity.
///
/// Every refusal is recorded in [`refusal_count`] before returning.
/// There is deliberately no fallback behind this: a caller that cannot
/// be served here gets `Err`, not shared-heap memory (#4165 slice 1).
pub fn alloc_result(layout: Layout, domain: DomainId) -> Result<*mut u8, AllocRefusal> {
    fn refuse(reason: AllocRefusal) -> AllocRefusal {
        record_refusal(reason);
        reason
    }
    if layout.size() == 0 {
        return Err(refuse(AllocRefusal::InvalidLayout));
    }
    // A FRAME-context call is a caller bug on every machine, protected or not.
    if domain == DomainId::FRAME {
        return Err(refuse(AllocRefusal::FrameContext));
    }
    if layout.size() as u64 > DOMAIN_STRIDE || layout.align() as u64 > DOMAIN_STRIDE {
        return Err(refuse(AllocRefusal::Oversized));
    }
    let Some(protection) = protection_for(domain) else {
        return Err(refuse(AllocRefusal::UntaggableDomain));
    };
    alloc_in(layout, domain, protection).map_err(refuse)
}

/// [`alloc_result`] after its policy checks: a run of blocks in `domain`'s
/// window, whose new pages get `protection`. A window must see one
/// `protection` only, since a page keeps the one it was mapped with.
fn alloc_in(
    layout: Layout,
    domain: DomainId,
    protection: Protection,
) -> Result<*mut u8, AllocRefusal> {
    let d = domain.raw();
    if !ensure_pool(d) {
        return Err(AllocRefusal::MapFailed);
    }
    let need = layout.size().div_ceil(BLOCK as usize);
    // Alignments up to BLOCK are free; beyond it, only every Nth block starts
    // on a suitable boundary.
    let step = layout.align().div_ceil(BLOCK as usize);
    // Claim the blocks first, so that the window can grow without the lock
    // held throughout.
    let start = {
        let mut g = POOLS.lock();
        let Some(pool) = &mut g[d as usize] else {
            return Err(AllocRefusal::MapFailed);
        };
        let Some(start) = find_run(pool.used, need, step) else {
            return Err(AllocRefusal::WindowFull);
        };
        write_bits(pool.used, true, start, start + need);
        start
    };
    let pages = start / BLOCKS_PER_PAGE..(start + need).div_ceil(BLOCKS_PER_PAGE);
    if !grow(d, protection, pages) {
        release(d, start, need);
        return Err(AllocRefusal::MapFailed);
    }
    let va = window_base(d) + (start as u64) * BLOCK;
    Ok(caller_ptr(va, protection))
}

/// [`alloc_result`] for callers that only need the pointer. The
/// refusal is still named and counted; only the reason is dropped.
#[must_use]
pub fn alloc(layout: Layout, domain: DomainId) -> Option<*mut u8> {
    alloc_result(layout, domain).ok()
}

/// Release a pointer obtained from [`alloc`].
///
/// The domain is derived from the address, not from whoever is running: a
/// buffer may be freed outside the scope that allocated it.
///
/// # Safety
/// `ptr` and `layout` must be a matched pair from [`alloc`].
pub unsafe fn free(ptr: *mut u8, layout: Layout) {
    let Some(domain) = owner(ptr) else {
        return;
    };
    let a = canonical(ptr as u64);
    let off = a - window_base(domain.raw());
    if off % BLOCK != 0 {
        return;
    }
    let start = (off / BLOCK) as usize;
    let need = layout.size().div_ceil(BLOCK as usize);
    if start + need > BLOCKS {
        return;
    }
    release(domain.raw(), start, need);
}

/// Blocks currently allocated to `domain`. Diagnostics and tests.
#[must_use]
pub fn blocks_in_use(domain: DomainId) -> usize {
    let g = POOLS.lock();
    g[domain.raw() as usize].as_ref().map_or(0, |pool| {
        pool.used.iter().map(|w| w.count_ones() as usize).sum()
    })
}

/// Bytes of `domain`'s window currently mapped — its grown footprint,
/// as opposed to the [`DOMAIN_STRIDE`] capacity. Diagnostics and tests.
#[must_use]
pub fn mapped_bytes(domain: DomainId) -> u64 {
    let g = POOLS.lock();
    let pages: u64 = g[domain.raw() as usize].as_ref().map_or(0, |pool| {
        let count = |w: &u64| u64::from(w.count_ones());
        pool.mapped_pages.iter().map(count).sum()
    });
    pages * PAGE
}

// ── In-kernel smokes ───────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// An allocation belongs to its domain's window and is usable.
///
/// Arch-neutral: the window layout and owner arithmetic are properties of the
/// design, not of MTE or PKS. The mechanism-specific half — that the pointer
/// carries the domain's tag — is asserted on aarch64 only, because on x86 the
/// protection is in the PTE and the pointer is deliberately ordinary.
fn smoke_domain_heap_allocation_is_protected() -> TestResult {
    use core::alloc::Layout;

    if !is_protected() {
        return TestResult::Skip("no domain protection backend on this CPU");
    }
    let d = DomainId::SCRATCH;
    let Some(key) = domain_key(d) else {
        return TestResult::Fail("SCRATCH has no protection key");
    };
    let layout = Layout::from_size_align(128, 8).unwrap();
    let Some(p) = alloc(layout, d) else {
        return TestResult::Fail("domain_heap::alloc returned None for a small request");
    };
    let owned = owner(p).map(|o| o.raw()) == Some(d.raw());
    // SAFETY: 128 bytes just allocated to this domain.
    unsafe { core::ptr::write_volatile(p as *mut u64, 0x5EED_5EED) };
    // SAFETY: same allocation.
    let read = unsafe { core::ptr::read_volatile(p as *const u64) };

    #[cfg(target_arch = "aarch64")]
    let tag_ok = {
        // Must equal the tag the domain's *image* carries: module code reaches
        // its buffers through pointers derived from that image, so a heap
        // tagged differently would fault on memory it just allocated.
        mte::tag_of(p as u64) == key && crate::module_text::domain_tag_of(d) == Some(key)
    };
    #[cfg(not(target_arch = "aarch64"))]
    let tag_ok = {
        let _ = key;
        true
    };

    // SAFETY: matched pair.
    unsafe { free(p, layout) };

    if !owned {
        return TestResult::Fail("owner() did not attribute the allocation to its domain");
    }
    if read != 0x5EED_5EED {
        return TestResult::Fail("the allocation did not hold what was written");
    }
    if !tag_ok {
        return TestResult::Fail("allocation does not carry the domain's image tag");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/domain_heap",
    smoke_domain_heap_allocation_is_protected
);

/// Two domains' allocations land in different windows and get different keys.
fn smoke_domain_heap_domains_are_separated() -> TestResult {
    use core::alloc::Layout;

    let layout = Layout::from_size_align(64, 8).unwrap();
    let (a, b) = (DomainId::SCRATCH, DomainId::KEYS);
    let (Some(pa), Some(pb)) = (alloc(layout, a), alloc(layout, b)) else {
        return TestResult::Fail("domain_heap::alloc failed for one of two domains");
    };
    let distinct_windows = owner(pa) != owner(pb);
    let distinct_keys = !is_protected() || domain_key(a) != domain_key(b);
    // SAFETY: matched pairs.
    unsafe {
        free(pa, layout);
        free(pb, layout);
    }
    if !distinct_windows {
        return TestResult::Fail("two domains' allocations landed in one window");
    }
    if !distinct_keys {
        return TestResult::Fail("two domains share a protection key");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/domain_heap",
    smoke_domain_heap_domains_are_separated
);

/// Out-of-window addresses are denied an owner, at both edges.
///
/// `owner`/`owns` are the classification `free` trusts to decide which
/// pool a pointer belongs to, and the arithmetic the hardware
/// mechanisms (PKS key, MTE tag) are indexed by. The fault smokes
/// below prove enforcement where a backend exists and skip where it
/// does not; this half is pure window arithmetic, so it runs
/// everywhere — including the no-backend machines where the fault
/// tests can say nothing. An off-by-one at either region edge, or a
/// stride error attributing the neighbouring domain's window to this
/// one, fails here instead of silently widening a domain.
fn smoke_domain_heap_out_of_window_denied() -> TestResult {
    let d = DomainId::SCRATCH;
    let base = window_base(d.raw());
    let region_end = HEAP_BASE + (NUM_DOMAINS as u64) * DOMAIN_STRIDE;

    // Inside: first and last byte of the domain's own window.
    if !owns(base as *const u8) || owner(base as *const u8) != Some(d) {
        return TestResult::Fail("window base not owned by its domain");
    }
    let last = (base + DOMAIN_STRIDE - 1) as *const u8;
    if owner(last) != Some(d) {
        return TestResult::Fail("window last byte not owned by its domain");
    }
    // The next window over is not this domain's, whether it belongs
    // to a neighbour or falls off the end of the region.
    if owner((base + DOMAIN_STRIDE) as *const u8) == Some(d) {
        return TestResult::Fail("neighbouring window attributed to this domain");
    }
    // Outside the region entirely: denied, both edges and null.
    for addr in [HEAP_BASE - 1, region_end, 0] {
        if owns(addr as *const u8) || owner(addr as *const u8).is_some() {
            return TestResult::Fail("out-of-window address was given an owner");
        }
    }
    TestResult::Pass
}
kernel_test_in!("memory/domain_heap", smoke_domain_heap_out_of_window_denied);

/// The word-wise bitmap helpers agree with a bit-by-bit reading, at word edges
/// above all.
fn smoke_domain_heap_bitmap_runs() -> TestResult {
    let mut w = [0u64; 4];
    for (from, to) in [(0, 1), (63, 65), (64, 128), (3, 200), (255, 256), (0, 256)] {
        write_bits(&mut w, true, from, to);
        if (0..256).any(|i| bit(&w, i) != (from..to).contains(&i)) {
            return TestResult::Fail("write_bits set the wrong bits");
        }
        if next_bit(&w, true, 0, 256) != Some(from) {
            return TestResult::Fail("next_bit missed the first set bit");
        }
        let clear = (to < 256).then_some(to);
        if next_bit(&w, false, from, 256) != clear {
            return TestResult::Fail("next_bit missed the first clear bit");
        }
        if next_bit(&w, true, 0, from).is_some() {
            return TestResult::Fail("next_bit looked past its end");
        }
        write_bits(&mut w, false, from, to);
        if w != [0; 4] {
            return TestResult::Fail("write_bits did not clear the run");
        }
    }
    TestResult::Pass
}
kernel_test_in!("memory/domain_heap", smoke_domain_heap_bitmap_runs);

/// Claim-before-map bookkeeping: a claimed page is neither mapped nor
/// claimable by a second growth, publish makes exactly the mapped
/// prefix mapped and frees every claim, and a failed page is
/// claimable again rather than wedged behind a dead claim.
fn smoke_domain_heap_claim_before_map() -> TestResult {
    let mut mapped = [0u64; 4];
    let mut claiming = [0u64; 4];
    let mut owner = [NO_CLAIM_OWNER; 256];
    write_bits(&mut mapped, true, 0, 2);
    let mut batch = [0usize; 4];
    // Pages 0..2 mapped, so the batch claims 2..6 for cpu 3.
    let (claimed, pending) = claim_batch(&mapped, &mut claiming, &mut owner, 0..16, 3, &mut batch);
    if claimed != 4 || batch != [2, 3, 4, 5] || pending.is_some() {
        return TestResult::Fail("claim_batch did not claim the first unmapped pages");
    }
    if (2..6).any(|page| bit(&mapped, page) || !bit(&claiming, page) || owner[page] != 3) {
        return TestResult::Fail("claimed pages are not marked claiming under their owner");
    }
    // A second growth over the claimed range claims nothing there and
    // is told who holds it — the wait/refuse decision in `grow`.
    let mut second = [0usize; 4];
    let (claimed2, pending2) =
        claim_batch(&mapped, &mut claiming, &mut owner, 2..6, 5, &mut second);
    if claimed2 != 0 || pending2 != Some(3) {
        return TestResult::Fail("second growth was not told the claim owner");
    }
    // Publish a partial mapping (failure at page 4): 2..4 mapped,
    // every claim cleared, 4..6 plain unmapped and re-claimable.
    publish_batch(&mut mapped, &mut claiming, &mut owner, &batch, &batch[..2]);
    if claiming != [0; 4] || owner.iter().any(|&o| o != NO_CLAIM_OWNER) {
        return TestResult::Fail("publish left a claim behind");
    }
    if !(0..4).all(|page| bit(&mapped, page)) || bit(&mapped, 4) || bit(&mapped, 5) {
        return TestResult::Fail("publish mapped the wrong prefix");
    }
    let (reclaimed, _) = claim_batch(&mapped, &mut claiming, &mut owner, 0..16, 5, &mut second);
    if reclaimed != 4 || second != [4, 5, 6, 7] {
        return TestResult::Fail("failed pages were not re-claimable after publish");
    }
    TestResult::Pass
}
kernel_test_in!("memory/domain_heap", smoke_domain_heap_claim_before_map);

/// The first fit skips runs that are too short, keeps the alignment step, and
/// never runs past the end.
fn smoke_domain_heap_first_fit() -> TestResult {
    let mut w = [0u64; 4];
    // Free: 1..10, 60..130, 200..256.
    for (from, to) in [(0, 1), (10, 60), (130, 200)] {
        write_bits(&mut w, true, from, to);
    }
    for (need, step, want) in [
        (9, 1, Some(1)),
        (10, 1, Some(60)),
        (8, 64, Some(64)),
        (70, 1, Some(60)),
        (71, 1, None),
        (3, 128, None),
        (2, 128, Some(128)),
        (56, 200, Some(200)),
        (57, 200, None),
        (257, 1, None),
    ] {
        if find_run(&w, need, step) != want {
            return TestResult::Fail("find_run did not return the first fitting run");
        }
    }
    if find_run(&[u64::MAX; 4], 1, 1).is_some() {
        return TestResult::Fail("find_run found room in a full window");
    }
    TestResult::Pass
}
kernel_test_in!("memory/domain_heap", smoke_domain_heap_first_fit);

/// A large request that would leave the kernel short of memory is refused, and
/// leaves nothing behind.
#[cfg(feature = "kernel-test")]
fn smoke_domain_heap_large_request_keeps_the_reserve() -> TestResult {
    use crate::buddy::Zone;
    use crate::frame::{frames_above_high_watermark, zone_free};
    use crate::reclaim::{__test_swap_watermark_high, lowmem_reserve_pages};

    let d = DomainId::SCRATCH;
    let pages = 4 * LARGE_PAGES;
    let layout = Layout::from_size_align(pages * PAGE as usize, 4096).unwrap();
    if frames_above_high_watermark() < 2 * pages {
        return TestResult::Skip("not enough free memory");
    }
    let before = (blocks_in_use(d), mapped_bytes(d));
    // Leave half of what the request needs above the mark and the reserve.
    let keep = lowmem_reserve_pages() as usize + pages / 2;
    let zones = [Zone::Dma32, Zone::Normal];
    let saved = zones.map(|zone| {
        let mark = zone_free(zone).saturating_sub(keep) as u64;
        __test_swap_watermark_high(zone, mark)
    });
    let refused = alloc_result(layout, d);
    for (zone, high) in zones.into_iter().zip(saved) {
        __test_swap_watermark_high(zone, high);
    }
    let after = (blocks_in_use(d), mapped_bytes(d));
    if let Ok(p) = refused {
        // SAFETY: matched pair.
        unsafe { free(p, layout) };
        return TestResult::Fail("a large request was served out of the reserve");
    }
    if refused != Err(AllocRefusal::MapFailed) {
        return TestResult::Fail("the refusal has the wrong name");
    }
    // Fewer mapped pages is fine: the request had claimed pages of old ones.
    if after.0 != before.0 || after.1 > before.1 {
        return TestResult::Fail("a refused request left blocks or pages behind");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "memory/domain_heap",
    smoke_domain_heap_large_request_keeps_the_reserve
);

/// Freed blocks are reused, so a module allocating in a loop does not exhaust
/// its window.
///
/// Worth asserting rather than arguing: a bump allocator would satisfy every
/// other test in this file and leak until a long-running module ran out.
fn smoke_domain_heap_frees_are_reusable() -> TestResult {
    use core::alloc::Layout;

    let d = DomainId::SCRATCH;
    let layout = Layout::from_size_align(256, 8).unwrap();
    let before = blocks_in_use(d);
    for _ in 0..64 {
        let Some(p) = alloc(layout, d) else {
            return TestResult::Fail("allocation failed inside the reuse loop");
        };
        // SAFETY: matched pair.
        unsafe { free(p, layout) };
    }
    if blocks_in_use(d) != before {
        return TestResult::Fail("64 alloc/free pairs did not return every block");
    }
    TestResult::Pass
}
kernel_test_in!("memory/domain_heap", smoke_domain_heap_frees_are_reusable);

/// aarch64: an untagged pointer to a module allocation faults inside a domain
/// scope. Without this the tagging is bookkeeping.
#[cfg(target_arch = "aarch64")]
fn smoke_domain_heap_untagged_access_faults_in_scope() -> TestResult {
    use core::alloc::Layout;
    use core::arch::asm;
    use narf_arch::aarch64::probe;
    use narf_arch::DomainPrimitive;

    if !mte::supported() {
        return TestResult::Skip("no MTE on this CPU");
    }
    let d = DomainId::SCRATCH;
    let layout = Layout::from_size_align(64, 8).unwrap();
    let Some(p) = alloc(layout, d) else {
        return TestResult::Fail("domain_heap::alloc failed");
    };
    let plain = mte::with_tag(p as u64, mte::UNTAGGED_KERNEL_TAG);

    let caught = {
        // SAFETY: MTE present; this scope touches only this allocation.
        let saved =
            unsafe { narf_arch::aarch64::Mte::enter_domain(DomainId::FRAME.raw(), d.raw()) };
        let recovery: u64;
        // SAFETY: ADR of a local label.
        unsafe {
            asm!("adr {r}, 99f", r = out(reg) recovery, options(nostack, preserves_flags));
        }
        probe::arm(recovery);
        // SAFETY: expected to raise a synchronous tag check fault; the armed
        // probe redirects ELR_EL1 to `99:` rather than taking the fatal path.
        unsafe {
            asm!(
                "ldr {t}, [{q}]",
                "99:",
                q = in(reg) plain,
                t = out(reg) _,
                options(nostack),
            );
        }
        let c = probe::disarm();
        // SAFETY: matched with the enter above.
        unsafe { narf_arch::aarch64::Mte::exit_domain(saved) };
        c
    };

    // SAFETY: matched pair.
    unsafe { free(p, layout) };

    if !caught.fired {
        return TestResult::Fail("untagged access to a module allocation did not fault in scope");
    }
    const DFSC_TAG_CHECK: u64 = 0b01_0001;
    if caught.esr & 0x3F != DFSC_TAG_CHECK {
        return TestResult::Fail("the fault was not a synchronous tag check fault");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!(
    "memory/domain_heap",
    smoke_domain_heap_untagged_access_faults_in_scope
);

/// x86_64: one domain's allocation is unreachable from inside another
/// domain's scope, because `IA32_PKRS` denies its protection key.
///
/// The PKS mirror of the aarch64 test above, and the same load-bearing
/// assertion: without it, `pk(D)` on the leaves is a field nothing consults.
/// Note the shape differs — MTE denies a *mismatched pointer*, PKS denies a
/// *key in the wrong scope* — so this enters a DIFFERENT domain's scope and
/// touches SCRATCH's memory, where the aarch64 test enters SCRATCH's own
/// scope and uses a wrong pointer.
#[cfg(target_arch = "x86_64")]
fn smoke_domain_heap_cross_domain_access_faults() -> TestResult {
    use core::alloc::Layout;
    use core::arch::asm;
    use narf_arch::x86_64::probe;
    use narf_arch::DomainPrimitive;

    if !narf_arch::x86_64::pks::is_active() {
        return TestResult::Skip("PKS not active on this CPU");
    }
    let owner_domain = DomainId::SCRATCH;
    let other = DomainId::KEYS;
    let layout = Layout::from_size_align(64, 8).unwrap();
    let Some(p) = alloc(layout, owner_domain) else {
        return TestResult::Fail("domain_heap::alloc failed");
    };

    // Control: reachable with PKRS all-allow, so a fault below is the key
    // being denied rather than the page being absent.
    // SAFETY: 64 bytes just allocated.
    unsafe { core::ptr::write_volatile(p as *mut u64, 0xA5A5_A5A5) };

    let caught = {
        // SAFETY: PKS is active; entering another domain's scope narrows PKRS
        // to FRAME + that domain, which must exclude SCRATCH's key.
        let saved =
            unsafe { narf_arch::x86_64::Pks::enter_domain(DomainId::FRAME.raw(), other.raw()) };
        let recovery: u64;
        // SAFETY: LEA of a local label.
        unsafe {
            asm!("lea {r}, [99f + rip]", r = out(reg) recovery, options(nostack, preserves_flags));
        }
        probe::arm(recovery);
        // SAFETY: expected to #PF on the protection key; the armed probe
        // redirects RIP to `99:` instead of taking the fatal path.
        unsafe {
            asm!(
                "mov {t}, qword ptr [{q}]",
                "99:",
                q = in(reg) p,
                t = out(reg) _,
                options(nostack),
            );
        }
        let c = probe::disarm();
        // SAFETY: matched with the enter above.
        unsafe { narf_arch::x86_64::Pks::exit_domain(saved) };
        c
    };

    // SAFETY: matched pair.
    unsafe { free(p, layout) };

    match caught.vector {
        Some(14) => TestResult::Pass,
        Some(_) => TestResult::Fail("a fault other than #PF was raised"),
        None => TestResult::Fail("another domain reached this domain's allocation"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "memory/domain_heap",
    smoke_domain_heap_cross_domain_access_faults
);

/// #4165 slice 1: refusals are named, distinct and counted — and the
/// caller-side reasons (FRAME, oversized, invalid) refuse on every
/// machine, backend or not, because they are policy, not capacity.
/// Before this slice each of these silently landed in the shared heap.
fn smoke_domain_heap_refusals_are_named_and_counted() -> TestResult {
    use core::alloc::Layout;

    // Names are the census: unique, non-empty, kebab-case stable.
    for (i, a) in AllocRefusal::ALL.iter().enumerate() {
        if a.name().is_empty() {
            return TestResult::Fail("a refusal has no name");
        }
        for b in &AllocRefusal::ALL[i + 1..] {
            if a.name() == b.name() {
                return TestResult::Fail("two refusals share a name");
            }
        }
    }

    let small = Layout::from_size_align(64, 8).unwrap();
    let frame_before = refusal_count(AllocRefusal::FrameContext);
    if alloc_result(small, DomainId::FRAME) != Err(AllocRefusal::FrameContext) {
        return TestResult::Fail("FRAME-context allocation was not refused by name");
    }
    if refusal_count(AllocRefusal::FrameContext) != frame_before + 1 {
        return TestResult::Fail("FRAME-context refusal was not counted");
    }

    let oversized = Layout::from_size_align((DOMAIN_STRIDE + BLOCK) as usize, 8).unwrap();
    let over_before = refusal_count(AllocRefusal::Oversized);
    if alloc_result(oversized, DomainId::SCRATCH) != Err(AllocRefusal::Oversized) {
        return TestResult::Fail("oversized allocation was not refused by name");
    }
    if refusal_count(AllocRefusal::Oversized) != over_before + 1 {
        return TestResult::Fail("oversized refusal was not counted");
    }

    let zero = Layout::from_size_align(0, 8).unwrap();
    if alloc_result(zero, DomainId::SCRATCH) != Err(AllocRefusal::InvalidLayout) {
        return TestResult::Fail("zero-sized allocation was not refused by name");
    }

    TestResult::Pass
}
kernel_test_in!(
    "memory/domain_heap",
    smoke_domain_heap_refusals_are_named_and_counted
);

/// #4165 slice 1: the window grows. A 2 MiB allocation — twice the old
/// fixed 1 MiB window, which used to fall through to the shared heap —
/// is served from the domain's own window, mapped on demand, and its pages go
/// back to the kernel when it is freed.
fn smoke_domain_heap_window_grows_beyond_one_mib() -> TestResult {
    use core::alloc::Layout;

    let d = DomainId::SCRATCH;
    let size = 2usize << 20;
    let layout = Layout::from_size_align(size, 4096).unwrap();
    let before = mapped_bytes(d);
    let p = match alloc_result(layout, d) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("2 MiB domain allocation was refused"),
    };
    let owned = owner(p) == Some(d);
    let grown = mapped_bytes(d) >= size as u64;
    // First and last bytes: the tail is past the old window edge, so
    // it only works if growth really mapped those pages.
    // SAFETY: `size` bytes just allocated to this domain.
    unsafe {
        core::ptr::write_volatile(p, 0xA5);
        core::ptr::write_volatile(p.add(size - 1), 0x5A);
    }
    // SAFETY: same allocation.
    let (head, tail) = unsafe {
        (
            core::ptr::read_volatile(p),
            core::ptr::read_volatile(p.add(size - 1)),
        )
    };
    // SAFETY: matched pair.
    unsafe { free(p, layout) };

    if mapped_bytes(d) > before {
        return TestResult::Fail("freeing a large allocation kept its pages");
    }
    // The same blocks, on fresh pages.
    let Ok(again) = alloc_result(layout, d) else {
        return TestResult::Fail("the window did not grow a second time");
    };
    // SAFETY: `size` bytes just allocated to this domain.
    unsafe { core::ptr::write_volatile(again.add(size / 2), 0xA5) };
    // SAFETY: matched pair.
    unsafe { free(again, layout) };

    if !owned {
        return TestResult::Fail("grown allocation is not in its domain's window");
    }
    if !grown {
        return TestResult::Fail("window did not grow to cover the allocation");
    }
    if head != 0xA5 || tail != 0x5A {
        return TestResult::Fail("grown allocation did not hold what was written");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/domain_heap",
    smoke_domain_heap_window_grows_beyond_one_mib
);

/// Without PKS or MTE a domain still gets memory of its own. The usual test
/// machines have a backend, so this asks for the unprotected mapping by hand, in FRAME's window:
/// `alloc_result` refuses FRAME, so nothing else ever maps a page there.
fn smoke_domain_heap_serves_without_a_backend() -> TestResult {
    let d = DomainId::FRAME;
    let layout = Layout::from_size_align(3 * PAGE as usize, 64).unwrap();
    let before = blocks_in_use(d);
    let p = match alloc_in(layout, d, Protection::None) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("an allocation without a backend was refused"),
    };
    let last = layout.size() - 1;
    // SAFETY: `layout.size()` bytes were just allocated.
    unsafe {
        core::ptr::write_volatile(p, 0xA5);
        core::ptr::write_volatile(p.add(last), 0x5A);
    }
    // SAFETY: same allocation.
    let (head, tail) = unsafe {
        (
            core::ptr::read_volatile(p),
            core::ptr::read_volatile(p.add(last)),
        )
    };
    let owned = owns(p) && owner(p) == Some(d);
    let plain = canonical(p as u64) == p as u64;
    // SAFETY: matched pair.
    unsafe { free(p, layout) };

    if head != 0xA5 || tail != 0x5A {
        return TestResult::Fail("the allocation did not hold what was written");
    }
    if !owned || !plain {
        return TestResult::Fail("not an ordinary pointer into the domain's own window");
    }
    if blocks_in_use(d) != before {
        return TestResult::Fail("the allocation was not released");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/domain_heap",
    smoke_domain_heap_serves_without_a_backend
);
