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
//! A second out-of-band bitmap marks each live allocation's first block.
//! That makes an invalid free detectable rather than corrupting: a
//! double free, an interior or misaligned pointer, and a layout whose
//! size does not exactly match the allocation (smaller, or reaching
//! into a neighbour or into free blocks) are all refused, counted as
//! [`AllocRefusal::InvalidFree`], and leak the blocks instead of
//! clearing another allocation's bits. A third bitmap says which of
//! them may be freed: that bit is cleared under
//! the pool lock before the blocks are released, so two concurrent
//! frees of one allocation cannot both validate. The first block stays
//! marked from the claim of the blocks to their release, so an
//! allocation can be freed while the one above it is still being mapped
//! or unmapped. This is defence in
//! depth behind `free`'s contract, not a licence to break it: a forged
//! pointer that exactly names a live allocation is indistinguishable
//! from its owner's free, by design — ownership is derived from the
//! address, so a buffer may be freed outside its allocating scope.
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

use crate::leaf_lock::LeafLock;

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

/// Bitmap and claim-owner bytes of one domain: block bits, allocation
/// start bits, live bits, mapped bits, claiming bits, then one owner CPU
/// per page. The start and live bitmaps cost a bit per block each
/// (128 KiB each per domain that allocates) and buy exact invalid-free
/// detection; see the module docs.
const BITMAP_BYTES: usize = (3 * WORDS + 2 * PAGE_WORDS) * 8 + PAGES * 2;
/// Word offset of each bitmap inside the pool allocation, in layout
/// order. The claim-owner array follows the bitmaps.
const USED_WORDS: usize = 0;
const STARTS_WORDS: usize = WORDS;
const LIVE_WORDS: usize = 2 * WORDS;
const MAPPED_WORDS: usize = 3 * WORDS;
const CLAIMING_WORDS: usize = 3 * WORDS + PAGE_WORDS;
const OWNERS_BYTES: usize = (3 * WORDS + 2 * PAGE_WORDS) * 8;
/// `claim_owner` value for a page nobody has claimed.
const NO_CLAIM_OWNER: u16 = u16::MAX;

const _: () = assert!(OWNERS_BYTES + PAGES * 2 == BITMAP_BYTES);
const _: () = assert!(BLOCKS == WORDS * 64 && PAGES == PAGE_WORDS * 64);

/// One domain's out-of-band allocator metadata.
///
/// Stored as the integer base of its `valloc` allocation, never as
/// slices: a stored `&'static mut` would claim exclusive access for
/// the allocation's whole life, which only the pool lock actually
/// provides. Every access reconstructs the slices from the integer
/// through [`DomainPool::parts`], which
/// re-validates the base (non-null, aligned, offsets checked) and fails
/// closed — the caller refuses or leaks — if it does not check out.
///
/// Invariant: `base` is a live `valloc(BITMAP_BYTES)` allocation,
/// initialised by [`ensure_pool`] before publication, never freed
/// while published, and only ever accessed under the `POOLS` lock.
struct DomainPool {
    base: usize,
}

/// The pool's bitmaps, reconstructed for one lock hold.
struct PoolParts<'a> {
    /// One bit per 64-byte block; 1 = in use.
    used: &'a mut [u64],
    /// One bit per block; 1 = first block of an allocation. Set and
    /// cleared with the `used` bits, so that a run always ends at a free
    /// block or at the start of the next one, whatever is being done to
    /// that one meanwhile.
    starts: &'a mut [u64],
    /// The start bits of the allocations that may be freed.
    /// Set after the window has grown, just before the pointer is
    /// handed out; cleared under the lock at the start of a
    /// validated free, before the blocks themselves are released.
    live: &'a mut [u64],
    /// One bit per page; 1 = mapped and protected. Published only
    /// after the mapping exists, under the pool lock.
    mapped_pages: &'a mut [u64],
    /// One bit per page; 1 = claimed by a growth that is mapping it
    /// outside the pool lock. Disjoint from `mapped_pages`: publish
    /// sets the mapped bit and clears the claim in one lock hold.
    claiming_pages: &'a mut [u64],
    /// CPU that claimed each page, or [`NO_CLAIM_OWNER`]. Lets a
    /// waiter tell "another CPU is mapping this" (wait, bounded)
    /// from "this CPU already claimed it and re-entered" (refuse at
    /// once — waiting would deadlock against itself).
    claim_owner: &'a mut [u16],
}

impl DomainPool {
    /// The guarded reconstruction: checked offsets from the integer
    /// base, alignment re-validated, `None` (fail closed) on any
    /// mismatch. The one place pool slices are minted.
    fn checked_base(&self) -> Option<usize> {
        if self.base == 0 || self.base % 8 != 0 {
            return None;
        }
        // The whole allocation must be addressable without wrapping.
        self.base.checked_add(BITMAP_BYTES)?;
        Some(self.base)
    }

    fn parts(&mut self) -> Option<PoolParts<'_>> {
        let base = self.checked_base()?;
        let word = |off: usize| base.checked_add(off * 8).map(|a| a as *mut u64);
        let owners = base.checked_add(OWNERS_BYTES)? as *mut u16;
        // SAFETY: `base` satisfies the pool invariant (a live,
        // initialised `valloc(BITMAP_BYTES)` allocation, accessed
        // only under the `POOLS` lock, which the `&mut self` borrow
        // of the locked slot witnesses for this hold); the offsets
        // are the layout constants the allocation was initialised
        // with, each bitmap inside `BITMAP_BYTES`, 8-byte aligned
        // for the `u64` bitmaps and 2-byte for the owners, and the
        // six regions are disjoint by construction.
        unsafe {
            Some(PoolParts {
                used: core::slice::from_raw_parts_mut(word(USED_WORDS)?, WORDS),
                starts: core::slice::from_raw_parts_mut(word(STARTS_WORDS)?, WORDS),
                live: core::slice::from_raw_parts_mut(word(LIVE_WORDS)?, WORDS),
                mapped_pages: core::slice::from_raw_parts_mut(word(MAPPED_WORDS)?, PAGE_WORDS),
                claiming_pages: core::slice::from_raw_parts_mut(word(CLAIMING_WORDS)?, PAGE_WORDS),
                claim_owner: core::slice::from_raw_parts_mut(owners, PAGES),
            })
        }
    }
}

/// Whether `domain` names a window at all. `DomainId::new` is an
/// unchecked constructor, so every entry point validates before
/// indexing `POOLS` or deriving a key from the raw value.
#[inline]
const fn valid_domain(domain: u8) -> bool {
    (domain as usize) < NUM_DOMAINS
}

/// Give `domain` its bitmaps if it has none. They are allocated without the
/// pool lock; of two first allocations at once, one keeps its pair. They come
/// from `valloc` and not the kernel heap, whose slab may belong to the domain
/// that is running (`slab::domain`), and because it needs no contiguous frames.
fn ensure_pool(domain: u8) -> bool {
    if !valid_domain(domain) {
        return false;
    }
    if POOLS.lock()[domain as usize].is_some() {
        return true;
    }
    let Some(memory) = crate::vmalloc::valloc(BITMAP_BYTES) else {
        return false;
    };
    let base = memory.as_ptr() as usize;
    if base % 8 != 0 || base.checked_add(BITMAP_BYTES).is_none() {
        // Not a base the guarded reconstruction would accept; leak
        // rather than publish or free through a suspect pointer.
        return false;
    }
    // SAFETY: `memory` is a page-aligned allocation of
    // `BITMAP_BYTES`, ours alone and not yet published. It is
    // initialised before publication: bitmaps zeroed, claim owners
    // set to `NO_CLAIM_OWNER` (all-ones). The owner array follows
    // the bitmaps at an 8-byte boundary, so its `u16` alignment is
    // met. No slice is minted here; `parts` reconstructs them from
    // the integer base under the pool lock.
    unsafe {
        core::ptr::write_bytes(base as *mut u8, 0, BITMAP_BYTES);
        core::ptr::write_bytes((base + OWNERS_BYTES) as *mut u16, 0xFF, PAGES);
    }
    {
        let mut g = POOLS.lock();
        let slot = &mut g[domain as usize];
        if slot.is_none() {
            *slot = Some(DomainPool { base });
            return true;
        }
    }
    // Lost the first-allocation race: our allocation was never
    // published, so nothing references it.
    // SAFETY: from `valloc` above with this size; never published.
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
    /// A domain value with no window (`DomainId::new` is unchecked,
    /// so a raw value past the sixteen hardware domains can reach
    /// here). Refused before it can index a pool or derive a key.
    InvalidDomain,
    /// A free naming this heap's window but no live allocation
    /// exactly: double free, interior or misaligned pointer, or a
    /// layout size that does not match the allocation. The blocks
    /// leak; no bitmap bit is cleared.
    InvalidFree,
}

impl AllocRefusal {
    /// Every refusal, for censuses and first-occurrence logging.
    pub const ALL: [Self; 9] = [
        Self::InvalidLayout,
        Self::FrameContext,
        Self::UntaggableDomain,
        Self::Oversized,
        Self::WindowFull,
        Self::MapFailed,
        Self::ForeignPointer,
        Self::InvalidDomain,
        Self::InvalidFree,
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
            Self::InvalidDomain => "invalid-domain",
            Self::InvalidFree => "invalid-free",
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
            Self::InvalidDomain => 7,
            Self::InvalidFree => 8,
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
static POOLS: LeafLock<[Option<DomainPool>; NUM_DOMAINS]> =
    LeafLock::new([const { None }; NUM_DOMAINS]);

/// End of the region (one past the last window). A constant, so the
/// range checks below cannot overflow at runtime.
const HEAP_END: u64 = HEAP_BASE + (NUM_DOMAINS as u64) * DOMAIN_STRIDE;
const _: () =
    assert!(HEAP_END > HEAP_BASE && HEAP_END - HEAP_BASE == (NUM_DOMAINS as u64) * DOMAIN_STRIDE);

/// Base VA of `domain`'s window, untagged. Callers validate
/// `valid_domain(domain)` first; the checked form is for entry
/// points that have not.
#[inline]
const fn window_base(domain: u8) -> u64 {
    HEAP_BASE + (domain as u64) * DOMAIN_STRIDE
}

#[inline]
fn window_base_checked(domain: u8) -> Option<u64> {
    if !valid_domain(domain) {
        return None;
    }
    HEAP_BASE.checked_add((domain as u64).checked_mul(DOMAIN_STRIDE)?)
}

/// Whether `ptr` points inside this region. Tag-insensitive: callers hold the
/// tagged pointer, and the answer must not depend on that.
#[inline]
#[must_use]
pub fn owns(ptr: *const u8) -> bool {
    let a = canonical(ptr as u64);
    (HEAP_BASE..HEAP_END).contains(&a)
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
/// Safe, because the claim contract is checked rather than trusted:
/// the page must be claimed in `claiming_pages` and not yet mapped,
/// verified under the pool lock before mapping. The claim bit stays
/// set for the whole map (only the claimer's publish clears it), so
/// no second growth can map the page meanwhile, and the blocks
/// covering it stay claimed by their owners, so no release can be
/// unmapping it. The pool lock is dropped before mapping: mapping
/// allocates frames and page tables and may wait on other CPUs,
/// none of which may happen under that lock.
fn map_page(domain: u8, protection: Protection, page: usize) -> bool {
    if page >= PAGES || !protection_valid(protection) {
        return false;
    }
    let Some(base) = window_base_checked(domain).and_then(|b| {
        (page as u64)
            .checked_mul(PAGE)
            .and_then(|o| b.checked_add(o))
    }) else {
        return false;
    };
    {
        let mut g = POOLS.lock();
        let Some(pool) = &mut g[domain as usize] else {
            return false;
        };
        let Some(parts) = pool.parts() else {
            return false;
        };
        if !bit(parts.claiming_pages, page) || bit(parts.mapped_pages, page) {
            return false;
        }
    }
    let Ok(frame) = crate::frame::alloc_frame() else {
        return false;
    };
    // SAFETY: the claim check above established this page is
    // claimed by the calling growth and unmapped, inside the
    // reserved heap slot; the fresh frame is exclusively ours.
    if unsafe { map_domain_page(base, protection, frame) } {
        true
    } else {
        crate::frame::free_frame(frame);
        false
    }
}

/// Whether a protection value can be applied at all: a key/tag is a
/// 4-bit hardware field on both backends, and a wider value would
/// truncate into another domain's key or corrupt address bits.
#[inline]
const fn protection_valid(protection: Protection) -> bool {
    match protection {
        Protection::Key(key) => (key as usize) < NUM_DOMAINS,
        Protection::None => true,
    }
}

/// Whether `base` can name a page to map: page-aligned, canonical
/// (untagged — a tagged base would map the wrong VA), non-null.
#[inline]
fn mappable_base(base: u64) -> bool {
    base != 0 && base % PAGE == 0 && canonical(base) == base && base.checked_add(PAGE).is_some()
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
/// owns `frame`. Alignment, canonical form and key range are
/// validated here and refuse with `false`; which slot `base` names
/// and whether it is unmapped remain the caller's contract, because
/// the slab window shares this mechanism.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn map_domain_page(
    base: u64,
    protection: Protection,
    frame: crate::frame::PhysFrame,
) -> bool {
    use crate::aarch64::paging::PtFlags;
    if !mappable_base(base) || !protection_valid(protection) {
        return false;
    }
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
        // `mappable_base` checked `base + PAGE` cannot wrap, and a
        // page-aligned base plus a sub-page offset cannot carry
        // into the tag; on the unreachable failure the page is
        // already mapped, so ownership must stay with the mapping
        // (returning `false` would have the caller free a mapped
        // frame).
        let Some(addr) = tagged.checked_add(off) else {
            return true;
        };
        // SAFETY: inside the page just mapped RW at EL1; `off`
        // steps by one 16-byte granule and stays below `PAGE`.
        unsafe { mte::stg(addr as *mut u8) };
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
    if !mappable_base(base) || !protection_valid(protection) {
        return false;
    }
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

/// Bitmap helpers are total: out-of-range indices read as clear,
/// writes clamp to the bitmap, and degenerate runs find nothing.
/// Callers validate their ranges at the entry points; these guards
/// are what keep a corrupt or forged range from panicking — or,
/// worse, wrapping — inside the pool lock.
#[inline]
fn bit(w: &[u64], i: usize) -> bool {
    match w.get(i / 64) {
        Some(word) => word & (1 << (i % 64)) != 0,
        None => false,
    }
}

/// Bits addressable in `w`, saturating rather than wrapping.
#[inline]
fn bitmap_bits(w: &[u64]) -> usize {
    w.len().saturating_mul(64)
}

/// The first index in `from..to` whose bit equals `value`.
fn next_bit(w: &[u64], value: bool, from: usize, to: usize) -> Option<usize> {
    let to = to.min(bitmap_bits(w));
    let mut i = from;
    while i < to {
        let word = if value { w[i / 64] } else { !w[i / 64] };
        let rest = word >> (i % 64);
        if rest != 0 {
            let found = i.checked_add(rest.trailing_zeros() as usize)?;
            return (found < to).then_some(found);
        }
        i = (i / 64).checked_add(1)?.checked_mul(64)?;
    }
    None
}

/// Set (or clear) the bits `from..to`, clamped to the bitmap.
fn write_bits(w: &mut [u64], value: bool, from: usize, to: usize) {
    let to = to.min(bitmap_bits(w));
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
    if need == 0 || step == 0 {
        return None;
    }
    let blocks = bitmap_bits(used);
    let mut start = 0usize;
    loop {
        let clear = next_bit(used, false, start, blocks)?;
        // Round up to the alignment step, checked: a step past the
        // end of the window is `WindowFull`, not a wrap or panic.
        let rem = clear % step;
        start = if rem == 0 {
            clear
        } else {
            clear.checked_add(step - rem)?
        };
        let end = start.checked_add(need)?;
        if end > blocks {
            return None;
        }
        match next_bit(used, true, start, end) {
            Some(taken) => start = taken.checked_add(1)?,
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
    if cpu == NO_CLAIM_OWNER {
        // A claim recorded under the sentinel would be
        // indistinguishable from no claim; refuse to make one.
        return (0, None);
    }
    // Clamp to what every array can actually describe.
    let limit = bitmap_bits(mapped_pages)
        .min(bitmap_bits(claiming_pages))
        .min(claim_owner.len());
    let pages = pages.start.min(limit)..pages.end.min(limit);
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
        if let Some(end) = page.checked_add(1) {
            write_bits(mapped_pages, true, page, end);
        }
    }
    for &page in batch {
        if let Some(end) = page.checked_add(1) {
            write_bits(claiming_pages, false, page, end);
        }
        if let Some(owner) = claim_owner.get_mut(page) {
            *owner = NO_CLAIM_OWNER;
        }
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
    if !valid_domain(domain)
        || !protection_valid(protection)
        || pages.start > pages.end
        || pages.end > PAGES
    {
        return false;
    }
    let missing = {
        let mut g = POOLS.lock();
        let Some(pool) = &mut g[domain as usize] else {
            return false;
        };
        let Some(parts) = pool.parts() else {
            return false;
        };
        pages
            .clone()
            .filter(|&page| !bit(parts.mapped_pages, page))
            .count()
    };
    if missing == 0 {
        return true;
    }
    let large = pages.len() >= LARGE_PAGES;
    let tables = missing.div_ceil(512).saturating_add(3);
    if large && missing.saturating_add(tables) > crate::frame::frames_above_high_watermark() {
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
            let Some(parts) = pool.parts() else {
                return false;
            };
            claim_batch(
                parts.mapped_pages,
                parts.claiming_pages,
                parts.claim_owner,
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
                    // The claimer may be waiting for this CPU to
                    // flush its TLB before it can go on, and with
                    // interrupts masked nothing else answers it.
                    narf_lib::sync::service_masked_spin();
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
            // `map_page` re-verifies the claim under the lock.
            if map_page(domain, protection, page) {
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
            let Some(parts) = pool.parts() else {
                // Claims leak rather than publish through a pool
                // that failed validation: fail closed.
                return false;
            };
            publish_batch(
                parts.mapped_pages,
                parts.claiming_pages,
                parts.claim_owner,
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
    if !valid_domain(domain) || from > end || end > PAGES {
        return None;
    }
    let mut g = POOLS.lock();
    let parts = g[domain as usize].as_mut()?.parts()?;
    let pages = parts.mapped_pages;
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
///
/// So do the pages when the caller is an interrupt or holds a spinlock: the
/// unmap waits for every CPU, and one of them may be waiting for that lock.
/// They keep the domain's key and serve its next allocation of these blocks.
fn release(domain: u8, start: usize, need: usize) {
    // Fail closed on any range that is not exactly inside the
    // window: leak the blocks rather than clear another
    // allocation's bits or unmap another window's pages.
    let Some(end_block) = start.checked_add(need) else {
        return;
    };
    if !valid_domain(domain) || need == 0 || end_block > BLOCKS {
        return;
    }
    let first = start.div_ceil(BLOCKS_PER_PAGE);
    let end = end_block / BLOCKS_PER_PAGE;
    let root = crate::bpf_text::kernel_root_for_mapping();
    let unmap =
        end >= first.saturating_add(LARGE_PAGES) && !crate::context::inline_reclaim_unsafe();
    if let (Some(root), true) = (root, unmap) {
        let mut next = first;
        while let Some(run) = take_mapped(domain, next, end) {
            let Some(base) = window_base_checked(domain).and_then(|b| {
                (run.start as u64)
                    .checked_mul(PAGE)
                    .and_then(|o| b.checked_add(o))
            }) else {
                break;
            };
            // SAFETY: `map_page` mapped these non-global leaves in
            // this domain's window; the owner is done with the
            // blocks, which stay claimed until the unmap returns,
            // and `take_mapped` took exactly the mapped run off
            // the books under the lock.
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
        if let Some(parts) = pool.parts() {
            // `live` was already cleared by a validated free, or
            // never set where the growth failed.
            write_bits(parts.starts, false, start, end_block);
            write_bits(parts.live, false, start, end_block);
            write_bits(parts.used, false, start, end_block);
        }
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
    if !valid_domain(domain.raw()) {
        return None;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // Must be the tag the domain's *image* carries: module code reaches
        // its buffers through pointers derived from that image. A tag
        // outside the 4-bit field is no tag at all.
        crate::module_text::domain_tag_of(domain).filter(|&key| (key as usize) < NUM_DOMAINS)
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
    if !valid_domain(domain.raw()) {
        return None;
    }
    if is_protected() {
        domain_key(domain).map(Protection::Key)
    } else {
        Some(Protection::None)
    }
}

/// Turn a window address into the pointer a caller should hold.
/// Null for a key outside the 4-bit hardware field: tagging with a
/// truncated key would hand out a pointer into another domain.
#[inline]
pub(crate) fn caller_ptr(va: u64, protection: Protection) -> *mut u8 {
    if !protection_valid(protection) {
        return core::ptr::null_mut();
    }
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
    if !valid_domain(domain.raw()) {
        return Err(refuse(AllocRefusal::InvalidDomain));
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
    // `alloc_in` is also reached directly (the no-backend smoke), so
    // it re-validates rather than trusting `alloc_result`'s checks.
    if !valid_domain(d) {
        return Err(AllocRefusal::InvalidDomain);
    }
    if layout.size() == 0 {
        return Err(AllocRefusal::InvalidLayout);
    }
    if layout.size() as u64 > DOMAIN_STRIDE || layout.align() as u64 > DOMAIN_STRIDE {
        return Err(AllocRefusal::Oversized);
    }
    if !protection_valid(protection) {
        return Err(AllocRefusal::UntaggableDomain);
    }
    if !ensure_pool(d) {
        return Err(AllocRefusal::MapFailed);
    }
    let need = layout.size().div_ceil(BLOCK as usize);
    // Alignments up to BLOCK are free; beyond it, only every Nth block starts
    // on a suitable boundary.
    let step = layout.align().div_ceil(BLOCK as usize);
    // Claim the blocks first, so that the window can grow without the lock
    // held throughout. The live bit is *not* set yet: until the
    // pointer is handed out there is no live allocation to free,
    // and a forged free of the claimed run must refuse.
    let start = {
        let mut g = POOLS.lock();
        let Some(pool) = &mut g[d as usize] else {
            return Err(AllocRefusal::MapFailed);
        };
        let Some(parts) = pool.parts() else {
            return Err(AllocRefusal::MapFailed);
        };
        let Some(start) = find_run(parts.used, need, step) else {
            return Err(AllocRefusal::WindowFull);
        };
        let Some(end) = start.checked_add(need) else {
            return Err(AllocRefusal::WindowFull);
        };
        write_bits(parts.used, true, start, end);
        write_bits(parts.starts, true, start, start + 1);
        start
    };
    let Some(end) = start.checked_add(need) else {
        release(d, start, need);
        return Err(AllocRefusal::MapFailed);
    };
    let pages = start / BLOCKS_PER_PAGE..end.div_ceil(BLOCKS_PER_PAGE);
    if !grow(d, protection, pages) {
        release(d, start, need);
        return Err(AllocRefusal::MapFailed);
    }
    let Some(va) = window_base_checked(d).and_then(|b| {
        (start as u64)
            .checked_mul(BLOCK)
            .and_then(|o| b.checked_add(o))
    }) else {
        release(d, start, need);
        return Err(AllocRefusal::MapFailed);
    };
    // Publish the allocation: set its live bit under the lock,
    // then hand out the pointer. From here a matched free
    // validates; before here it refused.
    {
        let mut g = POOLS.lock();
        let published = match &mut g[d as usize] {
            Some(pool) => match pool.parts() {
                Some(parts) => {
                    write_bits(parts.live, true, start, start + 1);
                    true
                }
                None => false,
            },
            None => false,
        };
        if !published {
            drop(g);
            release(d, start, need);
            return Err(AllocRefusal::MapFailed);
        }
    }
    let ptr = caller_ptr(va, protection);
    if ptr.is_null() {
        // Unreachable after `protection_valid` above; fail closed
        // rather than hand out null as an allocation.
        release(d, start, need);
        return Err(AllocRefusal::MapFailed);
    }
    Ok(ptr)
}

/// Validate `start..start + need` as exactly one live allocation in
/// `domain`'s pool and consume its live bit, atomically under the
/// pool lock. This is the invalid-free gate: the live bit must be
/// set at `start`, no start bit inside the range, every block in the
/// range must be in use, and the block after the range must not be
/// the continuation of this allocation (in use with no start of its
/// own) — together those admit exactly the allocation's true size.
/// Clearing the live bit here, before the blocks are released, is
/// what makes a concurrent second free refuse instead of racing
/// the release. The start bit stays until then, so the allocation
/// below can be freed meanwhile.
fn take_start(domain: u8, start: usize, need: usize) -> bool {
    let Some(end) = start.checked_add(need) else {
        return false;
    };
    if !valid_domain(domain) || need == 0 || end > BLOCKS {
        return false;
    }
    let mut g = POOLS.lock();
    let Some(pool) = &mut g[domain as usize] else {
        return false;
    };
    let Some(parts) = pool.parts() else {
        return false;
    };
    if !bit(parts.live, start) || !bit(parts.starts, start) {
        return false;
    }
    if next_bit(parts.starts, true, start + 1, end).is_some() {
        return false;
    }
    if next_bit(parts.used, false, start, end).is_some() {
        return false;
    }
    if end < BLOCKS && bit(parts.used, end) && !bit(parts.starts, end) {
        return false;
    }
    write_bits(parts.live, false, start, start + 1);
    true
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
/// Invalid frees fail closed and are counted, never corrupt: a
/// foreign pointer records [`AllocRefusal::ForeignPointer`]; a
/// pointer into a window that does not name exactly one live
/// allocation — double free, interior or misaligned pointer, zero
/// or mismatched layout size, a range running past the window —
/// records [`AllocRefusal::InvalidFree`] and leaks the blocks. The
/// pointer is never dereferenced, only its address arithmetic and
/// the out-of-band bitmaps are consulted.
///
/// # Safety
/// `ptr` and `layout` must be a matched pair from [`alloc`], freed
/// at most once. The validation above is defence in depth against
/// a caller that breaks this, not a substitute for it: a forged
/// pointer exactly naming another live allocation cannot be told
/// apart from that allocation's own free.
pub unsafe fn free(ptr: *mut u8, layout: Layout) {
    let Some(domain) = owner(ptr) else {
        record_refusal(AllocRefusal::ForeignPointer);
        return;
    };
    let invalid = || {
        record_refusal(AllocRefusal::InvalidFree);
    };
    if layout.size() == 0
        || layout.size() as u64 > DOMAIN_STRIDE
        || layout.align() as u64 > DOMAIN_STRIDE
    {
        invalid();
        return;
    }
    let a = canonical(ptr as u64);
    let Some(base) = window_base_checked(domain.raw()) else {
        invalid();
        return;
    };
    let Some(off) = a.checked_sub(base) else {
        invalid();
        return;
    };
    // Block alignment, and the layout's own alignment: an interior
    // pointer into an over-aligned allocation fails the second even
    // where it passes the first.
    if off % BLOCK != 0 || a % (layout.align() as u64) != 0 {
        invalid();
        return;
    }
    let start = (off / BLOCK) as usize;
    let need = layout.size().div_ceil(BLOCK as usize);
    if !take_start(domain.raw(), start, need) {
        invalid();
        return;
    }
    release(domain.raw(), start, need);
}

/// Blocks currently allocated to `domain`. Diagnostics and tests.
#[must_use]
pub fn blocks_in_use(domain: DomainId) -> usize {
    if !valid_domain(domain.raw()) {
        return 0;
    }
    let mut g = POOLS.lock();
    g[domain.raw() as usize].as_mut().map_or(0, |pool| {
        pool.parts().map_or(0, |parts| {
            parts.used.iter().map(|w| w.count_ones() as usize).sum()
        })
    })
}

/// Bytes of `domain`'s window currently mapped — its grown footprint,
/// as opposed to the [`DOMAIN_STRIDE`] capacity. Diagnostics and tests.
#[must_use]
pub fn mapped_bytes(domain: DomainId) -> u64 {
    if !valid_domain(domain.raw()) {
        return 0;
    }
    let mut g = POOLS.lock();
    let pages: u64 = g[domain.raw() as usize].as_mut().map_or(0, |pool| {
        pool.parts().map_or(0, |parts| {
            let count = |w: &u64| u64::from(w.count_ones());
            parts.mapped_pages.iter().map(count).sum()
        })
    });
    pages.saturating_mul(PAGE)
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
    // Totality: out-of-range reads are clear, writes clamp, and
    // degenerate runs find nothing instead of panicking or wrapping.
    if bit(&w, 256) || bit(&w, usize::MAX) {
        return TestResult::Fail("bit read a set bit out of range");
    }
    write_bits(&mut w, true, 250, usize::MAX);
    if next_bit(&w, true, 0, usize::MAX) != Some(250) || !bit(&w, 255) {
        return TestResult::Fail("write_bits did not clamp to the bitmap");
    }
    write_bits(&mut w, false, 0, usize::MAX);
    if w != [0; 4] || find_run(&w, 0, 1).is_some() || find_run(&w, 1, 0).is_some() {
        return TestResult::Fail("degenerate bitmap run was not refused");
    }
    write_bits(&mut w, true, 0, 1);
    if find_run(&w, 1, usize::MAX).is_some() {
        return TestResult::Fail("find_run wrapped on a huge step");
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
/// touches the owner's memory, where the aarch64 test enters the owner's own
/// scope and uses a wrong pointer.
///
/// The owner is a driver domain. `SCRATCH` cannot be: its key is
/// `FRAME_TCB`'s, which every scope allows, and with frame confinement no
/// module is placed there (`narf_modules::domain`).
#[cfg(target_arch = "x86_64")]
fn smoke_domain_heap_cross_domain_access_faults() -> TestResult {
    use core::alloc::Layout;
    use core::arch::asm;
    use narf_arch::x86_64::{pks, probe, Pks};
    use narf_arch::DomainPrimitive;

    if !pks::is_active() {
        return TestResult::Skip("PKS not active on this CPU");
    }
    let owner_domain = DomainId::DRIVER_0;
    let other = DomainId::KEYS;
    let layout = Layout::from_size_align(64, 8).unwrap();
    let Some(p) = alloc(layout, owner_domain) else {
        return TestResult::Fail("domain_heap::alloc failed");
    };
    // One read of the allocation from inside the scope of `domain`.
    let read_in = |domain: DomainId| {
        // SAFETY: PKS is active; the scope is FRAME and `domain`, and is
        // closed below.
        let saved = unsafe { Pks::enter_domain(DomainId::FRAME.raw(), domain.raw()) };
        let recovery: u64;
        // SAFETY: LEA of a local label.
        unsafe {
            asm!("lea {r}, [99f + rip]", r = out(reg) recovery, options(nostack, preserves_flags));
        }
        probe::arm(recovery);
        // SAFETY: the page is mapped. Where the scope denies its key the read
        // raises #PF, and the armed probe redirects RIP to `99:` instead of
        // taking the fatal path.
        unsafe {
            asm!(
                "mov {t}, qword ptr [{q}]",
                "99:",
                q = in(reg) p,
                t = out(reg) _,
                options(nostack),
            );
        }
        let caught = probe::disarm();
        // SAFETY: matched with the enter above.
        unsafe { Pks::exit_domain(saved) };
        caught
    };
    // Control: the owner reaches it, so a fault below is the key being denied
    // rather than the page being absent.
    let own = read_in(owner_domain);
    let foreign = read_in(other);

    // SAFETY: matched pair.
    unsafe { free(p, layout) };

    // #PF error code, P and PK: a protection key refused a present page.
    const PF_PRESENT_KEY: u64 = 0x21;
    if own.vector.is_some() {
        return TestResult::Fail("a domain cannot reach its own allocation");
    }
    match foreign.vector {
        Some(14) if foreign.error_code & PF_PRESENT_KEY == PF_PRESENT_KEY => TestResult::Pass,
        Some(_) => TestResult::Fail("the fault was not the protection key's"),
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

/// Invalid frees fail closed: counted, leaking, clearing nothing.
///
/// Every case below formerly cleared bitmap bits — a double free
/// freed whatever had reused the blocks, an interior pointer freed
/// the allocation's tail, a short layout freed a prefix and left
/// the rest owned by nobody. The start bitmap is what tells these
/// apart from the one matched free, so this asserts the blocks
/// survive each invalid attempt and only the matched free (and a
/// later reallocation) moves the count.
fn smoke_domain_heap_invalid_frees_are_refused() -> TestResult {
    use core::alloc::Layout;

    let d = DomainId::SCRATCH;
    let layout = Layout::from_size_align(256, 8).unwrap();
    let before = blocks_in_use(d);
    let Some(p) = alloc(layout, d) else {
        return TestResult::Fail("domain_heap::alloc failed");
    };
    let live = blocks_in_use(d);
    if live != before + 4 {
        // SAFETY: matched pair.
        unsafe { free(p, layout) };
        return TestResult::Fail("allocation did not claim four blocks");
    }
    let invalid_before = refusal_count(AllocRefusal::InvalidFree);
    let foreign_before = refusal_count(AllocRefusal::ForeignPointer);

    // Deliberately invalid frees. `free` never dereferences the
    // pointer, and each of these must refuse without clearing a
    // bit; that refusal is exactly what is under test.
    // SAFETY: see above — the invalid-free gate is the subject.
    unsafe {
        // Misaligned: inside the allocation, off the block grid.
        free(p.add(8), layout);
        // Interior: on the grid, but not the allocation's start.
        free(
            p.add(BLOCK as usize),
            Layout::from_size_align(192, 8).unwrap(),
        );
        // Short layout: a prefix of the allocation.
        free(p, Layout::from_size_align(128, 8).unwrap());
        // Long layout: reaches past the allocation, into a
        // neighbour or into free blocks either way.
        free(p, Layout::from_size_align(512, 8).unwrap());
        // Zero-sized layout at a live allocation.
        free(p, Layout::from_size_align(0, 8).unwrap());
        // Foreign and null: not this heap's to free at all.
        free((HEAP_BASE - PAGE) as *mut u8, layout);
        free(core::ptr::null_mut(), layout);
    }
    if blocks_in_use(d) != live {
        // SAFETY: matched pair, still live if the gate held.
        unsafe { free(p, layout) };
        return TestResult::Fail("an invalid free cleared blocks");
    }
    if refusal_count(AllocRefusal::InvalidFree) != invalid_before + 5 {
        // SAFETY: matched pair.
        unsafe { free(p, layout) };
        return TestResult::Fail("invalid frees were not counted by name");
    }
    if refusal_count(AllocRefusal::ForeignPointer) != foreign_before + 2 {
        // SAFETY: matched pair.
        unsafe { free(p, layout) };
        return TestResult::Fail("foreign frees were not counted by name");
    }

    // The matched free still works, exactly once.
    // SAFETY: matched pair.
    unsafe { free(p, layout) };
    if blocks_in_use(d) != before {
        return TestResult::Fail("the matched free did not release the blocks");
    }
    // SAFETY: deliberate double free; the gate must refuse it.
    unsafe { free(p, layout) };
    if blocks_in_use(d) != before || refusal_count(AllocRefusal::InvalidFree) != invalid_before + 6
    {
        return TestResult::Fail("a double free was not refused and counted");
    }

    // An invalid domain refuses by name instead of indexing a pool.
    let domain_before = refusal_count(AllocRefusal::InvalidDomain);
    if alloc_result(layout, DomainId::new(NUM_DOMAINS as u8)) != Err(AllocRefusal::InvalidDomain)
        || alloc_result(layout, DomainId::new(u8::MAX)) != Err(AllocRefusal::InvalidDomain)
        || refusal_count(AllocRefusal::InvalidDomain) != domain_before + 2
    {
        return TestResult::Fail("an invalid domain was not refused by name");
    }
    if blocks_in_use(DomainId::new(u8::MAX)) != 0 || mapped_bytes(DomainId::new(u8::MAX)) != 0 {
        return TestResult::Fail("diagnostics answered for an invalid domain");
    }

    // And the window still serves after all of that.
    let Some(again) = alloc(layout, d) else {
        return TestResult::Fail("allocation failed after invalid frees");
    };
    // SAFETY: matched pair.
    unsafe { free(again, layout) };
    if blocks_in_use(d) != before {
        return TestResult::Fail("blocks leaked across the invalid-free smoke");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/domain_heap",
    smoke_domain_heap_invalid_frees_are_refused
);

/// An allocation is freed while the one above it is on its way out or in, which
/// maps and unmaps pages with the pool unlocked. Regression: the one above had
/// no start meanwhile, so this one seemed to go on into it, its free was
/// refused, and its blocks were lost.
fn smoke_domain_heap_frees_below_a_neighbour_in_transit() -> TestResult {
    let d = DomainId::SCRATCH;
    let raw = d.raw();
    let need = 4;
    let layout = Layout::from_size_align(need * BLOCK as usize, 8).unwrap();
    let Some(base) = window_base_checked(raw) else {
        return TestResult::Skip("no window");
    };
    let before = blocks_in_use(d);
    let mut held = [core::ptr::null_mut(); 8];
    for ptr in &mut held {
        *ptr = alloc(layout, d).unwrap_or(core::ptr::null_mut());
    }
    let start = |ptr: *mut u8| ((canonical(ptr as u64) - base) / BLOCK) as usize;
    let pair = (1..held.len()).find(|&at| {
        !held[at - 1].is_null()
            && !held[at].is_null()
            && start(held[at - 1]) + need == start(held[at])
    });
    let mut refused = None;
    if let Some(at) = pair {
        let (below, above) = (start(held[at - 1]), start(held[at]));
        // Halfway through its free.
        if !take_start(raw, above, need) {
            refused = Some("a matched free was refused");
        } else if !take_start(raw, below, need) {
            refused = Some("a free was refused while the one above was being freed");
        } else {
            release(raw, below, need);
            held[at - 1] = core::ptr::null_mut();
        }
        if refused != Some("a matched free was refused") {
            if take_start(raw, above, need) {
                refused = Some("an allocation was freed twice");
            }
            release(raw, above, need);
            held[at] = core::ptr::null_mut();
        }
    }
    for ptr in held {
        if !ptr.is_null() {
            // SAFETY: allocated above with this layout, and not freed yet.
            unsafe { free(ptr, layout) };
        }
    }
    match (pair, refused) {
        (None, _) => TestResult::Skip("no two allocations side by side"),
        (_, Some(why)) => TestResult::Fail(why),
        _ if blocks_in_use(d) != before => TestResult::Fail("blocks were lost"),
        _ => TestResult::Pass,
    }
}
kernel_test_in!(
    "memory/domain_heap",
    smoke_domain_heap_frees_below_a_neighbour_in_transit
);

/// A large free under a spinlock gives the blocks back and leaves the pages
/// mapped: the unmap waits for every CPU, one of which may wait for that
/// lock. The next allocation of the blocks uses the same pages.
fn smoke_domain_heap_large_free_under_a_spinlock_keeps_the_pages() -> TestResult {
    let d = DomainId::SCRATCH;
    let layout = Layout::from_size_align(2 * LARGE_PAGES * PAGE as usize, 64).unwrap();
    let blocks = blocks_in_use(d);
    let Some(p) = alloc(layout, d) else {
        return TestResult::Fail("domain_heap::alloc failed");
    };
    let mapped = mapped_bytes(d);
    let lock = narf_lib::sync::IrqSafeSpinLock::new(());
    {
        let _held = lock.lock();
        // SAFETY: matched pair, freed once.
        unsafe { free(p, layout) };
    }
    let kept = mapped_bytes(d) == mapped;
    let released = blocks_in_use(d) == blocks;
    let again = alloc(layout, d);
    let reused = mapped_bytes(d) == mapped;
    if let Some(again) = again {
        // SAFETY: matched pair, freed once.
        unsafe { free(again, layout) };
    }
    if !released {
        return TestResult::Fail("the blocks were not given back");
    }
    if !kept {
        return TestResult::Fail("pages were unmapped with a spinlock held");
    }
    if again.is_none() || !reused {
        return TestResult::Fail("the kept pages did not serve the next allocation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/domain_heap",
    smoke_domain_heap_large_free_under_a_spinlock_keeps_the_pages
);
