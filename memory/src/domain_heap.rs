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
//! The stride is the window's *capacity* (16 MiB), not its footprint: pages
//! are mapped and protected on demand, only where an allocation lands, so a
//! window grows with use and a domain that allocates 64 bytes costs one page,
//! not sixteen megabytes of frames. That growth is what lets
//! `narf_kmalloc` refuse instead of falling back to the shared heap
//! (#4165 slice 1): size and fullness stop being reasons to decline until
//! the capacity itself is exhausted, and every decline is a named
//! [`AllocRefusal`], counted, never a silent shared-heap allocation.
//!
//! Allocation is a first-fit run over 64-byte blocks with the bitmap in
//! ordinary kernel memory. Coarse, and deliberately so: modules allocate
//! rarely, and the property being bought is isolation, not throughput.
//!
//! # What it does not do
//!
//! Tags are written once, when a window page is first mapped, and are not
//! rotated on free. This buys domain isolation — a pointer derived outside the
//! domain carries a different tag — not use-after-free detection, which would
//! need a fresh tag per allocation and a matching pointer handed back.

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
pub const DOMAIN_STRIDE: u64 = 16 << 20;
/// Allocation granularity. Also the minimum alignment any allocation gets.
pub const BLOCK: u64 = 64;
/// Blocks in one domain's window.
const BLOCKS: usize = (DOMAIN_STRIDE / BLOCK) as usize;
const WORDS: usize = BLOCKS / 64;
const PAGE: u64 = 4096;
const PAGES: usize = (DOMAIN_STRIDE / PAGE) as usize;
const PAGE_WORDS: usize = PAGES / 64;
const NUM_DOMAINS: usize = 16;

struct DomainPool {
    /// One bit per 64-byte block; 1 = in use.
    used: [u64; WORDS],
    /// One bit per page; 1 = mapped and protected. Pages are never
    /// unmapped: a freed allocation's page stays for reuse, so the
    /// footprint is the domain's high-water mark, not its live bytes.
    mapped_pages: [u64; PAGE_WORDS],
}

impl DomainPool {
    const fn new() -> Self {
        Self {
            used: [0; WORDS],
            mapped_pages: [0; PAGE_WORDS],
        }
    }
}

/// Why a domain-heap allocation (or free) was refused.
///
/// #4165 slice 1: there is no shared-heap fallback behind
/// `narf_kmalloc`, so every decline is one of these, by name, counted
/// in [`refusal_count`]. A refusal is the isolation policy working —
/// the alternative was a module buffer in memory every domain can
/// reach — but it must never be silent, or a module that stops
/// allocating on a no-MTE / no-PKS machine looks like a module bug.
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
    /// No hardware protection backend on this CPU (no MTE on aarch64,
    /// PKS inactive on x86_64). Refused rather than served unprotected:
    /// the non-MTE unsupported lean recorded under #4011/#4165.
    NoProtectionBackend,
    /// The domain has no protection key/tag (aarch64 domain with no
    /// image tag).
    UntaggableDomain,
    /// Larger than a whole window's capacity, or aligned beyond it.
    Oversized,
    /// No free run of blocks fits inside the window's capacity.
    WindowFull,
    /// Growing the window failed: frame allocation or page mapping.
    MapFailed,
    /// `narf_kfree` handed a pointer this heap does not own. Formerly
    /// forwarded to the shared heap's `dealloc`; now refused, because
    /// no `narf_kmalloc` allocation lives there any more and freeing a
    /// foreign pointer into any allocator is corruption.
    ForeignPointer,
}

impl AllocRefusal {
    /// Every refusal, for censuses and first-occurrence logging.
    pub const ALL: [Self; 8] = [
        Self::InvalidLayout,
        Self::FrameContext,
        Self::NoProtectionBackend,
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
            Self::NoProtectionBackend => "no-protection-backend",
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
            Self::NoProtectionBackend => 2,
            Self::UntaggableDomain => 3,
            Self::Oversized => 4,
            Self::WindowFull => 5,
            Self::MapFailed => 6,
            Self::ForeignPointer => 7,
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

static POOLS: IrqSafeSpinLock<[DomainPool; NUM_DOMAINS]> =
    IrqSafeSpinLock::new([const { DomainPool::new() }; NUM_DOMAINS]);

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
fn canonical(a: u64) -> u64 {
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
/// Caller holds the pool lock and has established the page is unmapped.
#[cfg(target_arch = "aarch64")]
unsafe fn map_page(domain: u8, key: u8, page: usize) -> bool {
    use crate::aarch64::paging::PtFlags;
    let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
        return false;
    };
    let base = window_base(domain) + (page as u64) * PAGE;
    // Tagged Normal, RW at EL1, never executable. `ATTR_TAGGED` replaces
    // `ATTR_NORMAL` rather than joining it: AttrIndx is a 3-bit field.
    let flags = PtFlags::AP_RW_EL1 | PtFlags::UXN | PtFlags::PXN | PtFlags::ATTR_TAGGED;
    // SAFETY: `root` is the live kernel root and the caller established
    // that this reserved domain page is currently unmapped.
    if !unsafe { map_one(root, base, flags) } {
        return false;
    }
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
unsafe fn map_page(domain: u8, key: u8, page: usize) -> bool {
    use crate::x86_64::paging::PtFlags;
    let Ok(root) = kernel_root_x86() else {
        return false;
    };
    let flags = PtFlags::PRESENT | PtFlags::WRITABLE | PtFlags::NO_EXEC | PtFlags::pk(key);
    // SAFETY: forwarded.
    unsafe { map_one(root, window_base(domain) + (page as u64) * PAGE, flags) }
}

/// No protection backend exists on other architectures, and
/// `alloc_result` refuses before reaching here; this arm only keeps
/// the function total.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
unsafe fn map_page(_domain: u8, _key: u8, _page: usize) -> bool {
    false
}

/// The live kernel PML4, as `bpf_text` recorded it at boot.
#[cfg(target_arch = "x86_64")]
fn kernel_root_x86() -> Result<crate::PhysAddr, ()> {
    crate::bpf_text::kernel_root_for_mapping().ok_or(())
}

/// Map one fresh frame at `base` with `flags`.
///
/// # Safety
/// `base` must name an unmapped page inside the reserved slot.
unsafe fn map_one(root: crate::PhysAddr, base: u64, flags: crate::paging::PtFlags) -> bool {
    let Ok(frame) = crate::frame::alloc_frame() else {
        return false;
    };
    let va = crate::VirtAddr::new(base);
    // SAFETY: `root` is the live kernel root, the slot was reserved at
    // boot, and `frame` is freshly allocated and exclusively ours.
    if unsafe { crate::paging::map_4kb(root, va, frame.start_address(), flags) }.is_err() {
        crate::frame::free_frame(frame);
        return false;
    }
    true
}

#[inline]
fn bit(w: &[u64], i: usize) -> bool {
    w[i / 64] & (1 << (i % 64)) != 0
}

#[inline]
fn set(w: &mut [u64], i: usize) {
    w[i / 64] |= 1 << (i % 64);
}

#[inline]
fn clear(w: &mut [u64], i: usize) {
    w[i / 64] &= !(1 << (i % 64));
}

/// Grow `domain`'s window to cover pages `first..=last`, mapping and
/// protecting the ones not yet present. Pages mapped before a failure
/// stay mapped (and marked): they are valid window pages a later,
/// smaller allocation can use, so there is nothing to roll back.
///
/// # Safety
/// Caller holds the pool lock; `pool` is `domain`'s pool.
unsafe fn ensure_pages(
    pool: &mut DomainPool,
    domain: u8,
    key: u8,
    first: usize,
    last: usize,
) -> bool {
    for page in first..=last {
        if bit(&pool.mapped_pages, page) {
            continue;
        }
        // SAFETY: lock held and the page's bit says unmapped.
        if !unsafe { map_page(domain, key, page) } {
            return false;
        }
        set(&mut pool.mapped_pages, page);
    }
    true
}

/// Whether this CPU can protect the region at all. Without it every
/// allocation is refused by name; there is no unprotected fallback.
#[inline]
fn protection_available() -> bool {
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

/// Turn a window offset into the pointer a caller should hold.
#[inline]
fn protected_ptr(va: u64, key: u8) -> *mut u8 {
    #[cfg(target_arch = "aarch64")]
    {
        mte::with_tag(va, key) as *mut u8
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        // x86: protection is in the PTE, so the pointer is ordinary.
        let _ = key;
        va as *mut u8
    }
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
    // FRAME before the backend check: a FRAME-context call is a caller
    // bug on every machine, and naming it so keeps the census honest
    // on machines that also lack a backend.
    if domain == DomainId::FRAME {
        return Err(refuse(AllocRefusal::FrameContext));
    }
    if layout.size() as u64 > DOMAIN_STRIDE || layout.align() as u64 > DOMAIN_STRIDE {
        return Err(refuse(AllocRefusal::Oversized));
    }
    if !protection_available() {
        return Err(refuse(AllocRefusal::NoProtectionBackend));
    }
    let Some(key) = domain_key(domain) else {
        return Err(refuse(AllocRefusal::UntaggableDomain));
    };
    let need = layout.size().div_ceil(BLOCK as usize);
    // Alignments up to BLOCK are free; beyond it, only every Nth block starts
    // on a suitable boundary.
    let step = if layout.align() as u64 <= BLOCK {
        1
    } else {
        (layout.align() as u64 / BLOCK) as usize
    };

    let d = domain.raw();
    let mut g = POOLS.lock();
    let pool = &mut g[d as usize];

    let mut start = 0usize;
    while start + need <= BLOCKS {
        if start % step != 0 {
            start += 1;
            continue;
        }
        if let Some(i) = (start..start + need).find(|&i| bit(&pool.used, i)) {
            start = i + 1;
        } else {
            // Grow first, mark used second: a map failure must not
            // leak blocks, and pages mapped before the failure stay
            // as valid window for the next attempt.
            let first_page = (start as u64 * BLOCK / PAGE) as usize;
            let last_page = (((start + need) as u64 * BLOCK - 1) / PAGE) as usize;
            // SAFETY: lock held; `pool` is `d`'s pool.
            if !unsafe { ensure_pages(pool, d, key, first_page, last_page) } {
                return Err(refuse(AllocRefusal::MapFailed));
            }
            for i in start..start + need {
                set(&mut pool.used, i);
            }
            let va = window_base(d) + (start as u64) * BLOCK;
            return Ok(protected_ptr(va, key));
        }
    }
    Err(refuse(AllocRefusal::WindowFull))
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
    let mut g = POOLS.lock();
    let pool = &mut g[domain.raw() as usize];
    for i in start..start + need {
        clear(&mut pool.used, i);
    }
}

/// Blocks currently allocated to `domain`. Diagnostics and tests.
#[must_use]
pub fn blocks_in_use(domain: DomainId) -> usize {
    let g = POOLS.lock();
    g[domain.raw() as usize]
        .used
        .iter()
        .map(|w| w.count_ones() as usize)
        .sum()
}

/// Bytes of `domain`'s window currently mapped — its grown footprint,
/// as opposed to the [`DOMAIN_STRIDE`] capacity. Diagnostics and tests.
#[must_use]
pub fn mapped_bytes(domain: DomainId) -> u64 {
    let g = POOLS.lock();
    let pages: u64 = g[domain.raw() as usize]
        .mapped_pages
        .iter()
        .map(|w| u64::from(w.count_ones()))
        .sum();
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

    if !protection_available() {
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

    if !protection_available() {
        return TestResult::Skip("no domain protection backend on this CPU");
    }
    let layout = Layout::from_size_align(64, 8).unwrap();
    let (a, b) = (DomainId::SCRATCH, DomainId::KEYS);
    let (Some(pa), Some(pb)) = (alloc(layout, a), alloc(layout, b)) else {
        return TestResult::Fail("domain_heap::alloc failed for one of two domains");
    };
    let distinct_windows = owner(pa) != owner(pb);
    let distinct_keys = domain_key(a) != domain_key(b);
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

/// Freed blocks are reused, so a module allocating in a loop does not exhaust
/// its window.
///
/// Worth asserting rather than arguing: a bump allocator would satisfy every
/// other test in this file and leak until a long-running module ran out.
fn smoke_domain_heap_frees_are_reusable() -> TestResult {
    use core::alloc::Layout;

    if !protection_available() {
        return TestResult::Skip("no domain protection backend on this CPU");
    }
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

    // Without a backend the answer is the named refusal, never a
    // pointer into unprotected memory.
    if !protection_available()
        && alloc_result(small, DomainId::SCRATCH) != Err(AllocRefusal::NoProtectionBackend)
    {
        return TestResult::Fail("no-backend allocation was not refused by name");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/domain_heap",
    smoke_domain_heap_refusals_are_named_and_counted
);

/// #4165 slice 1: the window grows. A 2 MiB allocation — twice the old
/// fixed 1 MiB window, which used to fall through to the shared heap —
/// is served from the domain's own window, mapped on demand.
fn smoke_domain_heap_window_grows_beyond_one_mib() -> TestResult {
    use core::alloc::Layout;

    if !protection_available() {
        return TestResult::Skip("no domain protection backend on this CPU");
    }
    let d = DomainId::SCRATCH;
    let size = 2usize << 20;
    let layout = Layout::from_size_align(size, 4096).unwrap();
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
