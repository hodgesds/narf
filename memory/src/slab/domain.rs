// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-domain slab backing — slice 2 of #4165 (Asterinas-style isolation).
//!
//! Behind the `domain_slab` boot flag (on by default, `domain_slab=off` opts
//! out; also toggleable at runtime through
//! `/sys/kernel/mm/domain_slab/enabled`), an allocation made while a domain
//! that has its own slab ([`has_own_slab`]) is current is served from that
//! domain's pages instead of the shared heap. FRAME and USERSPACE_K, where
//! the kernel's own code and every system call run, stay on the shared heap:
//!
//!   * One central free list per `(domain, class)` — 16 domains × 9 size
//!     classes, each with its own lock, so allocation and reclaim for
//!     different domains proceed in parallel and never share a page.
//!     There is deliberately no `(cpu, domain, class)` magazine layer yet:
//!     at `MAX_CPUS = 1024` that static array would cost tens of MiB of BSS
//!     before a single domain allocates. Slice 2 measures footprint and
//!     central-lock throughput first; magazines are the follow-up if the
//!     numbers demand them.
//!   * Slab pages are uniform per-domain pages on both architectures (the
//!     #4165 lean), never shared between domains, and they are keyed:
//!     each page is mapped in this module's own VA window (slot
//!     [`SLAB_L0_SLOT`], a fixed-stride sub-window per domain) through
//!     `domain_heap::map_domain_page`, so where a protection backend is
//!     live the leaf carries the domain's PKS key (x86_64) or the page
//!     is `ATTR_TAGGED` with the domain's MTE tag on every granule and
//!     allocations return tagged pointers (aarch64) — the same key/tag
//!     the domain's module heap carries, so one scope reaches both.
//!     Where no backend is live (AMD / pre-SPR Intel without PKS, PCID
//!     clones, aarch64 without MTE) the window page is ordinary kernel
//!     memory: still the domain's own, never shared, but reachable
//!     from other scopes, exactly as `domain_heap` behaves there.
//!     The FRAME key stays open; closing it is slice 4's gate, not
//!     this. The direct-map alias of a slab frame remains key 0 /
//!     untagged Normal — the alias audit is FRAME confinement's, and
//!     no claim here covers a pointer forged through it.
//!   * Cross-domain free routing: the owning `(domain, class)` is recovered
//!     from the permanent PFN frame record (see `central::frame_owner`),
//!     never from whoever happens to be running, so a block allocated in
//!     domain A and freed from domain B or frame context returns to A's
//!     central list — via a frame-owned deferred ring, never by touching
//!     A's page from B's scope: enqueue records only `(ptr, class)` in
//!     frame memory (no canary read, no link write), and the block is
//!     pushed onto A's central list when the ring drains on A's next
//!     allocation or reclaim. That is the shape slice 4 page keying
//!     needs; ring overflow leaks the block (counted in
//!     `deferred_overflow` / `deferred_leaked_bytes`) rather than
//!     direct-writing it from foreign scope, so no cross-domain free
//!     path touches the owner page — the prerequisite page keying
//!     required. A leaked block is never reused and its page
//!     can never become fully empty, so overflow pins footprint
//!     (still bounded by the domain limit and the global budget)
//!     until reboot; that is the deliberate price of never writing
//!     through a foreign domain's key.
//!   * Large allocations (> largest class) in a domain get domain-owned
//!     contiguous buddy pages recorded in a fixed registry, with no vmalloc
//!     scatter. If the registry is full the domain's slab refuses.
//!   * Per-domain watermarks and quotas: `limit_bytes` is a hard cap on
//!     both live usage and footprint of the domain's own pages (0 =
//!     unlimited); an allocation that would cross it is refused with
//!     `NoMemory`, once reclaiming the domain's empty pages cannot make room.
//!     For a driver the global allocator then serves the allocation from
//!     the domain's own `domain_heap` window — keyed/tagged where a
//!     backend is live, charged to the domain's usage over the limit,
//!     and counted in `quarantine_fallbacks` / `quarantine_bytes`
//!     ([`alloc_past_quota`]). There is no shared-heap fallback any
//!     more: a null there is a kernel panic, and what runs in a
//!     driver's scope includes the kernel's own code that the driver
//!     called, so past-quota memory is quarantined in the domain's
//!     window rather than refused — but it is never uncharged and
//!     never lands in memory another domain's scope can reach. Only
//!     when the quarantine window itself refuses (capacity, registry
//!     full) does the allocation fail. `watermark_bytes` is the soft threshold that
//!     flags the domain for background reclaim of its empty pages.
//!     Both are root-writable through sysfs (`domain<N>/limit_bytes`,
//!     `domain<N>/watermark_bytes`); lowering a limit below current usage
//!     evicts nothing live — new allocations are refused there until
//!     usage falls back under the cap.
//!   * Parallel reclaim hooks: `claim_reclaim_work` hands distinct
//!     over-watermark domains to distinct callers (per-domain claim flag +
//!     rotating cursor), so several CPUs can reclaim several domains
//!     concurrently; `install_reclaim_hook` lets a subsystem replace the
//!     default per-domain empty-page reclaim.
//!   * Early-boot bootstrap: the allocator starts in a pre-domain phase
//!     (bump allocator, then the shared FRAME slab) where no domain scope
//!     may allocate at all. `mark_domains_ready` — called once the standard
//!     domains are installed, before any driver probe — runs the
//!     transition (domain allocation refused, footprint verified zero by
//!     construction) and opens the ready phase. With the flag on,
//!     such an allocation before ready fails closed with `NoMemory`
//!     rather than silently landing in the shared heap; FRAME and
//!     USERSPACE_K allocations are unaffected in every phase.
//!   * Small-machine footprint budget: one reserve page per
//!     `(domain, class)` is pre-grown when domains become ready (see
//!     [`prewarm_atomic_reserve`]) so a cold allocation from IRQ or
//!     spinlock-held context — where growing would take `pt_lock`
//!     against a possible holder and is refused — hits the central
//!     list instead of failing an infallible allocation; pages beyond
//!     the reserve are lazy, empty pages above the reserve floor are
//!     reclaimed on watermark drain, quota pressure and shrink, and
//!     the defaults are tight — 2 MiB limit /
//!     1 MiB watermark per domain with its own slab and a 16 MiB global domain
//!     footprint budget — all root-raisable through sysfs when a driver
//!     legitimately needs more (`quota_rejects` shows when it does).
//!   * Footprint accounting: per-domain usage (live bytes charged at class
//!     size / large page count), footprint (pages held, slab + large),
//!     peak usage, live objects, empty pages, quota rejects, cross-domain
//!     frees and reclaimed pages — all readable through sysfs.

use core::alloc::Layout;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::alloc_lock::AllocLock;
use crate::leaf_lock::LeafLock;

use super::central;
use super::{
    canary_arm, canary_matches, canary_on_alloc, canary_set_fresh, canary_word, class_for,
    class_size, pages_to_order, CentralList, FreeBlock, SlabError, MIN_BLOCK, N_CLASSES,
    PAGE_SIZE_USIZE,
};
use crate::frame::{alloc_frame, alloc_pages_on, current_cpu_node, free_pages, PhysFrame};

/// Protection domains are a 4-bit hardware budget (PKS keys / MTE tags).
pub const N_DOMAINS: usize = 16;

/// PML4 (x86_64) / L0 (aarch64) slot holding the per-domain slab
/// window. 278 is the module heap, 279 guarded kernel stacks; this
/// slot's top-level table is reserved at boot beside theirs
/// (`bpf_text::reserve_kernel_slots`) so every address space and PCID
/// clone shares the sub-tables populated here.
pub const SLAB_L0_SLOT: usize = 280;
/// Base kernel VA of the slab window.
const SLAB_BASE: u64 = 0xFFFF_8C00_0000_0000;
const _: () = assert!(
    ((SLAB_BASE >> 39) & 0x1FF) as usize == SLAB_L0_SLOT,
    "SLAB_BASE does not decode to SLAB_L0_SLOT"
);

/// Capacity of one domain's slab sub-window. Pages are mapped on
/// demand where a slab page grows, so this bounds a domain's slab
/// footprint (64 MiB, the module heap's stride), not its resident
/// cost; the quota defaults (2 MiB/domain, 16 MiB global) sit far
/// below it, and a root who raises both past it gets `NoMemory` from
/// the grow path, then quarantine, then refusal — never a shared
/// page. A domain that never allocates costs its VA bitmap only.
const SLAB_STRIDE: u64 = 64 << 20;
const SLAB_PAGES_PER_DOMAIN: usize = (SLAB_STRIDE as usize) / PAGE_SIZE_USIZE;
const SLAB_VA_WORDS: usize = SLAB_PAGES_PER_DOMAIN / 64;

/// Which window pages of each domain are claimed (mapped or being
/// mapped). One bit per page; the mapping itself is the record of
/// which frame backs a claimed page (`window_phys` walks it).
static SLAB_VA_USED: [LeafLock<[u64; SLAB_VA_WORDS]>; N_DOMAINS] =
    [const { LeafLock::new([0; SLAB_VA_WORDS]) }; N_DOMAINS];

const fn slab_window_base(domain: DomainId) -> u64 {
    SLAB_BASE + (domain.raw() as u64) * SLAB_STRIDE
}

/// Whether `addr` (tagged or not) names a page of the slab window.
/// Public so owners of kernel-global objects can assert in smokes
/// that a shared allocation did not land in a domain window.
pub fn in_slab_window(addr: usize) -> bool {
    let a = crate::domain_heap::canonical(addr as u64);
    (SLAB_BASE..SLAB_BASE + (N_DOMAINS as u64) * SLAB_STRIDE).contains(&a)
}

/// The frame backing the slab-window page containing `addr`, by
/// walking the live kernel root. `None` outside the window or where
/// the page is not mapped. This is how the central free lists recover
/// a window page's permanent PFN record (`central::state`): the
/// record is indexed by frame, the blocks are named by window VA.
pub(crate) fn window_phys(addr: usize) -> Option<crate::PhysAddr> {
    if !in_slab_window(addr) {
        return None;
    }
    let root = crate::bpf_text::kernel_root_for_mapping()?;
    let page = crate::domain_heap::canonical(addr as u64) & !(PAGE_SIZE_USIZE as u64 - 1);
    // SAFETY: `root` is the recorded live kernel root; the walk only
    // reads page tables, reached through the direct map.
    unsafe { crate::paging::translate(root, crate::VirtAddr::new(page)) }
}

/// Physical address of a domain slab allocation, for the callers that
/// legitimately need the frame (KASAN shadow, diagnostics). `None`
/// for a pointer that is not a live slab-window allocation. This is
/// not a DMA address: slab memory is CPU memory, and handing its
/// frame to a device still needs the DMA mapping machinery.
#[must_use]
pub fn phys_of(ptr: NonNull<u8>) -> Option<crate::PhysAddr> {
    let page_phys = window_phys(ptr.as_ptr() as usize)?;
    let offset = crate::domain_heap::canonical(ptr.as_ptr() as u64) & (PAGE_SIZE_USIZE as u64 - 1);
    Some(crate::PhysAddr::new(page_phys.raw() + offset))
}

/// First run of `n` clear bits in `used[..total]`, first fit, word
/// at a time. The bit-at-a-time scan this replaces ran under the
/// IRQ-masking `SLAB_VA_USED` lock over a 16K-page window: a nearly
/// full window cost a lock hold proportional to pages scanned, paid
/// by every concurrent grow of the domain spinning with IRQs masked.
/// Whole clear words extend the current run in O(1); a mixed word is
/// walked segment by segment with trailing-zero/one counts, so the
/// scan is O(words + segments), never O(bits).
fn find_clear_run(used: &[u64], total: usize, n: usize) -> Option<usize> {
    if n == 0 || n > total {
        return None;
    }
    // Clear run ending at the previous bit examined, if any.
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    for (wi, &word) in used.iter().enumerate() {
        let base = wi * 64;
        if base >= total {
            break;
        }
        // Bits past `total` read as claimed, so a run never crosses
        // the end of the window.
        let valid = (total - base).min(64);
        let tail_mask = if valid == 64 {
            u64::MAX
        } else {
            (1u64 << valid) - 1
        };
        let mut clear = !word & tail_mask;
        if clear == tail_mask {
            if run_len == 0 {
                run_start = base;
            }
            run_len += valid;
            if run_len >= n {
                return Some(run_start);
            }
            continue;
        }
        while clear != 0 {
            let skip = clear.trailing_zeros() as usize;
            let seg = (clear >> skip).trailing_ones() as usize;
            // A segment at the word's first bit continues the run
            // from the previous word; any other segment starts fresh
            // (the claimed bits before it broke the run).
            let (start, len) = if skip == 0 && run_len > 0 {
                (run_start, run_len + seg)
            } else {
                (base + skip, seg)
            };
            if len >= n {
                return Some(start);
            }
            // Only a segment reaching the word's end can continue
            // into the next word.
            if skip + seg == valid {
                run_start = start;
                run_len = len;
            } else {
                run_len = 0;
            }
            if seg == 64 {
                break;
            }
            clear &= !(((1u64 << seg) - 1) << skip);
        }
        if clear == 0 && word & tail_mask == tail_mask {
            // Fully claimed word: any run is broken.
            run_len = 0;
        }
    }
    None
}

/// Set or clear the bits `start..start + n`, word at a time.
fn write_va_bits(used: &mut [u64], value: bool, start: usize, n: usize) {
    let mut i = start;
    let end = start + n;
    while i < end {
        let take = (64 - i % 64).min(end - i);
        let mask = if take == 64 {
            u64::MAX
        } else {
            ((1u64 << take) - 1) << (i % 64)
        };
        if value {
            used[i / 64] |= mask;
        } else {
            used[i / 64] &= !mask;
        }
        i += take;
    }
}

/// Claim a run of `n` consecutive window pages for `domain`, first
/// fit. Returns the first page index, or `None` when the sub-window
/// has no such run (capacity exhausted — a refusal, not a fallback).
/// The claim is the reservation: mapping happens after this returns,
/// with no VA lock held, and no second grow can claim the same pages.
fn claim_va_pages(domain: DomainId, n: usize) -> Option<usize> {
    if n == 0 || n > SLAB_PAGES_PER_DOMAIN {
        return None;
    }
    let mut used = SLAB_VA_USED[usize::from(domain.raw()) % N_DOMAINS].lock();
    let start = find_clear_run(&*used, SLAB_PAGES_PER_DOMAIN, n)?;
    write_va_bits(&mut *used, true, start, n);
    Some(start)
}

/// Release a claim from [`claim_va_pages`]. The pages must already be
/// unmapped (or never mapped): releasing first would let a concurrent
/// grow claim and map the same VA over a live leaf.
fn release_va_pages(domain: DomainId, start: usize, n: usize) {
    let mut used = SLAB_VA_USED[usize::from(domain.raw()) % N_DOMAINS].lock();
    write_va_bits(&mut *used, false, start, n);
}

/// Page index of canonical window VA `va` inside `domain`'s sub-window.
fn va_page_index(domain: DomainId, va: u64) -> usize {
    ((va - slab_window_base(domain)) / PAGE_SIZE_USIZE as u64) as usize
}

/// Map `frame` at window VA `va` with `domain`'s key/tag. `None`
/// when a backend is live but the domain has no key/tag, or the map
/// failed; nothing is mapped then and the caller still owns `frame`.
fn map_window_page(
    domain: DomainId,
    va: u64,
    frame: PhysFrame,
) -> Option<crate::domain_heap::Protection> {
    let protection = crate::domain_heap::protection_for(domain)?;
    // SAFETY: `va` is a claimed, unmapped page of the reserved slab
    // slot and `frame` is exclusively the caller's.
    if unsafe { crate::domain_heap::map_domain_page(va, protection, frame) } {
        Some(protection)
    } else {
        None
    }
}

/// Unmap `n` window pages at canonical VA `va` of `domain`, handing
/// each backing frame to `release`, then release the VA claim. The
/// unmap invalidates every CPU's TLB for the range before any frame
/// is released, so no stale translation can reach a recycled frame.
fn unmap_window_pages(
    domain: DomainId,
    va: u64,
    n: usize,
    release: &mut dyn FnMut(crate::PhysAddr),
) {
    if let Some(root) = crate::bpf_text::kernel_root_for_mapping() {
        // SAFETY: the pages were mapped by `map_window_page` in the
        // reserved slot, hold no global leaf, and the caller proved
        // nothing references them any more.
        unsafe {
            crate::paging::unmap_kernel_pages(root, crate::VirtAddr::new(va), n as u64, release)
        };
    }
    release_va_pages(domain, va_page_index(domain, va), n);
}

/// Unmap `n` window pages at canonical VA `va` without releasing
/// their frames (the large-allocation free returns the whole buddy
/// block itself), then release the VA claim.
fn unmap_window_range(domain: DomainId, va: u64, n: usize) {
    if let Some(root) = crate::bpf_text::kernel_root_for_mapping() {
        // SAFETY: as `unmap_window_pages`.
        unsafe {
            crate::paging::unmap_kernel_range(root, crate::VirtAddr::new(va), n as u64);
        }
    }
    release_va_pages(domain, va_page_index(domain, va), n);
}

/// Return one detached slab page (named by its possibly tagged window
/// VA) to the buddy: unmap, clear KASAN poison, free the frame.
fn release_slab_page(va: usize) {
    let canon = crate::domain_heap::canonical(va as u64);
    let domain = DomainId::new(((canon - SLAB_BASE) / SLAB_STRIDE) as u8);
    unmap_window_pages(domain, canon, 1, &mut |phys| {
        #[cfg(feature = "kasan")]
        // SAFETY: clear the slab poison so the buddy hands out clean shadow.
        unsafe {
            crate::kasan::unpoison(phys.kernel_ptr::<u8>() as u64, PAGE_SIZE_USIZE);
        }
        let frame = PhysFrame::new(phys);
        super::count_pages(frame, -1);
        crate::frame::free_frame(frame);
    });
}

/// Run `f` with rights that reach `domain`'s keyed/tagged pages:
/// FRAME plus the owner, the same narrowing a domain scope itself
/// runs under. Reclaim and deferred-free drain touch the owner
/// page's canary chain from whatever scope called them — a foreign
/// module scope, a syscall (USERSPACE_K), the maintenance tick — and
/// under PKS every one of those except FRAME/owner would fault on
/// the key. Entering owner rights for the touch, then restoring the
/// caller's, keeps reclaim working from any scope without widening
/// what the caller itself can reach: `f` allocates nothing and the
/// recorded current domain does not change, so no allocation is
/// misrouted by the flip. Where no backend is live the pages are
/// unkeyed and `f` runs as-is. PCID is deliberately not entered: its
/// pages here are unkeyed, and a CR3 swap inside reclaim would be
/// cost and risk for nothing.
///
/// The flip is pinned: IRQs are masked for the whole enter/run/exit,
/// which also pins preemption and migration on this CPU (the timer
/// that would preempt cannot fire). Unpinned, an IRQ handler would
/// run under FRAME+owner rights the trap path did not grant it, and
/// a preemption mid-flip would let the scheduler save the flipped
/// PKRS/TCF as this task's domain state — or restore the caller's
/// original rights on resume, leaving `f` to fault on the owner key
/// it was entered to reach. `f` must therefore be bounded and
/// non-allocating, and callers with bulk work chunk it (the
/// deferred drain runs [`DRAIN_CHUNK`] entries per flip) so the
/// mask is never held for a whole ring. The class locks `f` takes
/// are IRQ-safe and nest inside the mask.
fn with_owner_rights<R>(domain: DomainId, f: impl FnOnce() -> R) -> R {
    narf_lib::sync::without_interrupts(|| with_owner_rights_pinned(domain, f))
}

/// [`with_owner_rights`] for the domain that `block`, a live heap block of
/// any kind, belongs to; `f` runs as it is for a shared one.
pub(crate) fn with_block_owner_rights<R>(block: *const u8, f: impl FnOnce() -> R) -> R {
    if !crate::domain_heap::is_protected() {
        return f();
    }
    match crate::heap_backend::allocation_domain(block) {
        Some(domain) if domain != DomainId::FRAME => with_owner_rights(domain, f),
        _ => f(),
    }
}

/// [`with_owner_rights`] with the IRQ/preempt pin already held.
fn with_owner_rights_pinned<R>(domain: DomainId, f: impl FnOnce() -> R) -> R {
    if !crate::domain_heap::is_protected() {
        return f();
    }
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::DomainPrimitive;
        // SAFETY: `is_protected` on x86_64 means PKS is active, which
        // is `enter_domain`'s precondition; both ids are 0..=15.
        let saved = unsafe {
            <narf_arch::x86_64::Pks as DomainPrimitive>::enter_domain(
                DomainId::FRAME.raw(),
                domain.raw(),
            )
        };
        let out = f();
        // SAFETY: `saved` is the matching entry's state.
        unsafe {
            <narf_arch::x86_64::Pks as DomainPrimitive>::exit_domain(saved);
        }
        out
    }
    #[cfg(target_arch = "aarch64")]
    {
        use narf_arch::DomainPrimitive;
        // SAFETY: `is_protected` on aarch64 means MTE is supported;
        // both ids are 0..=15. TCF flips to Sync for the touch, and
        // every pointer `f` dereferences carries the owner's tag.
        let saved = unsafe {
            <narf_arch::aarch64::Mte as DomainPrimitive>::enter_domain(
                DomainId::FRAME.raw(),
                domain.raw(),
            )
        };
        let out = f();
        // SAFETY: `saved` is the matching entry's state.
        unsafe {
            <narf_arch::aarch64::Mte as DomainPrimitive>::exit_domain(saved);
        }
        out
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = domain;
        f()
    }
}

/// Master switch. Off until boot sets it from the `domain_slab` flag, which
/// defaults to on; sysfs can change it. Turning it off stops new domain
/// allocations; frees of existing domain blocks keep routing by owner
/// regardless (see `ever_used`).
static ENABLED: AtomicBool = AtomicBool::new(false);
/// Latched once any domain allocation has happened, so the free path knows
/// it must consult the frame-owner record. Before that, frees pay nothing.
static EVER_USED: AtomicBool = AtomicBool::new(false);

/// Bootstrap phase of the domain allocator (see module docs).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BootstrapPhase {
    /// Bump/shared FRAME slab only; domain allocation refused.
    PreDomain,
    /// Domains being installed; domain allocation still refused.
    Transition,
    /// Domains installed; domain allocation open (subject to the flag).
    Ready,
}

static PHASE: AtomicUsize = AtomicUsize::new(0);

pub fn phase() -> BootstrapPhase {
    match PHASE.load(Ordering::Acquire) {
        1 => BootstrapPhase::Transition,
        2 => BootstrapPhase::Ready,
        _ => BootstrapPhase::PreDomain,
    }
}

/// Run the pre-domain → ready transition. Called once the standard domains
/// are installed and before driver probe; idempotent. No domain page can
/// exist before this point (allocation was refused), so there is nothing
/// to migrate — the transition is a quiesce-and-open gate, not a copy.
pub fn mark_domains_ready() {
    if PHASE
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        debug_assert_eq!(slab_pages_held(), 0, "domain pages before ready");
        PHASE.store(2, Ordering::Release);
        if enabled() {
            prewarm_atomic_reserve();
        }
    }
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

pub fn set_enabled(on: bool) {
    if on {
        EVER_USED.store(true, Ordering::Relaxed);
    }
    ENABLED.store(on, Ordering::Relaxed);
    if on && phase() == BootstrapPhase::Ready {
        prewarm_atomic_reserve();
    }
}

/// Whether allocations made in `domain` come from slab pages of its own.
///
/// Not FRAME's, and not USERSPACE_K's: the kernel side of every user task
/// runs in USERSPACE_K, so what it allocates are the kernel's own objects
/// (mappings, page tables' metadata, open files, sockets, page-cache nodes).
/// They live as long as any program needs them and are freed by whichever
/// kernel task drops them last. A quota there would be one for all programs
/// together, and reaching it is a failed kernel allocation, not an error for
/// one program; frees from kernel tasks would fill the deferred ring and leak.
/// What one program may use is limited by its memory cgroup and its rlimits.
pub const fn has_own_slab(domain: DomainId) -> bool {
    domain.raw() != DomainId::FRAME.raw() && domain.raw() != DomainId::USERSPACE_K.raw()
}

/// Whether an allocation made here and now comes from slab pages of the current
/// domain. In a window of shared allocation it does not.
pub(crate) fn serves_caller() -> bool {
    enabled() && has_own_slab(narf_lib::assert::current_domain())
}

/// Print what `domain`'s quota stands at, for the report of a failed
/// allocation. Loads only, no lock. Out of line, because that report ends the
/// kernel's deepest call path.
#[cold]
#[inline(never)]
pub(crate) fn write_quota(out: &mut impl core::fmt::Write, domain: DomainId) -> core::fmt::Result {
    let st = state(domain);
    writeln!(
        out,
        "frame: domain {} slab: usage {} footprint {} limit {}, all domains {} of {}, refused {}",
        domain.raw(),
        st.usage_bytes.load(Ordering::Relaxed),
        st.footprint(),
        st.limit_bytes.load(Ordering::Relaxed),
        global_footprint(),
        global_limit(),
        st.quota_rejects.load(Ordering::Relaxed),
    )
}

pub(crate) fn ever_used() -> bool {
    EVER_USED.load(Ordering::Relaxed)
}

/// One `(domain, class)` central pool. No magazines (see module docs).
struct DomainClass {
    head: AllocLock<CentralList>,
    grown: AtomicUsize,
    central_free: AtomicUsize,
}

impl DomainClass {
    const fn new() -> Self {
        Self {
            head: AllocLock::new(CentralList::new()),
            grown: AtomicUsize::new(0),
            central_free: AtomicUsize::new(0),
        }
    }
}

// SAFETY: as `SizeClass` — the lock guards the free list; the pointers it
// holds reference frames the allocator owns for the kernel's lifetime.
unsafe impl Sync for DomainClass {}

static DOMAIN_CLASSES: [[DomainClass; N_CLASSES]; N_DOMAINS] =
    [const { [const { DomainClass::new() }; N_CLASSES] }; N_DOMAINS];

/// Deferred cross-domain frees per domain. 128 entries x 16 domains
/// of frame-owned `(ptr, class)` records: bounded BSS, no allocation
/// on the free path, and — the point — enqueue never dereferences
/// the block, so it stays sound when slice 4 keys the owner page
/// against the freeing domain.
const DEFERRED_CAP: usize = 128;

/// Deferred frees drained per [`with_owner_rights`] flip. The flip
/// masks IRQs (see there), so a full 128-entry ring drains as eight
/// bounded chunks with the caller's rights and IRQ state restored
/// between them, never one ring-long mask.
const DRAIN_CHUNK: usize = 16;

#[derive(Copy, Clone)]
struct DeferredFree {
    ptr: usize,
    class: u8,
}

struct DeferredRing {
    entries: [DeferredFree; DEFERRED_CAP],
    head: usize,
    len: usize,
}

impl DeferredRing {
    const fn new() -> Self {
        Self {
            entries: [DeferredFree { ptr: 0, class: 0 }; DEFERRED_CAP],
            head: 0,
            len: 0,
        }
    }

    fn contains(&self, ptr: usize) -> bool {
        (0..self.len).any(|i| self.entries[(self.head + i) % DEFERRED_CAP].ptr == ptr)
    }

    /// `false` when full (caller falls back, counted) or when `ptr`
    /// is already queued (double free — caller panics).
    fn push(&mut self, ptr: usize, class: usize) -> Result<(), DeferredPush> {
        if self.contains(ptr) {
            return Err(DeferredPush::DoubleFree);
        }
        if self.len == DEFERRED_CAP {
            return Err(DeferredPush::Full);
        }
        let tail = (self.head + self.len) % DEFERRED_CAP;
        self.entries[tail] = DeferredFree {
            ptr,
            class: class as u8,
        };
        self.len += 1;
        Ok(())
    }
}

enum DeferredPush {
    DoubleFree,
    Full,
}

static DEFERRED: [LeafLock<DeferredRing>; N_DOMAINS] =
    [const { LeafLock::new(DeferredRing::new()) }; N_DOMAINS];

/// Drain `domain`'s deferred cross-domain frees onto its central
/// lists. Runs on the owner's next allocation and before reclaim,
/// so a queued block becomes reusable/reclaimable without the
/// freeing domain ever touching the owner page. Returns blocks
/// drained. Lock order: the ring lock is released before any class
/// lock is taken (batch copy-out), so enqueue (ring only) and the
/// central paths (class only) cannot deadlock against it.
pub fn drain_deferred(domain: DomainId) -> usize {
    let d = usize::from(domain.raw()) % N_DOMAINS;
    let mut batch = [DeferredFree { ptr: 0, class: 0 }; DEFERRED_CAP];
    let n = {
        let mut ring = DEFERRED[d].lock();
        let n = ring.len;
        for (i, slot) in batch.iter_mut().take(n).enumerate() {
            *slot = ring.entries[(ring.head + i) % DEFERRED_CAP];
        }
        ring.head = 0;
        ring.len = 0;
        n
    };
    // The push writes the free-list link into the owner page, which
    // is keyed/tagged against whoever called the drain. Chunked:
    // each flip masks IRQs, so no chunk holds the mask for the
    // whole ring.
    for chunk in batch[..n].chunks(DRAIN_CHUNK) {
        with_owner_rights(domain, || {
            for entry in chunk {
                // SAFETY: queued exactly once by dealloc_in_domain under
                // its contract; accounting was settled at enqueue.
                unsafe {
                    dealloc_direct(
                        NonNull::new_unchecked(entry.ptr as *mut u8),
                        domain,
                        usize::from(entry.class),
                        true,
                    )
                };
            }
        });
    }
    if n > 0 {
        state(domain)
            .deferred_drained
            .fetch_add(n as u64, Ordering::Relaxed);
    }
    n
}

/// Blocks currently queued for `domain` (stats/sysfs).
pub fn deferred_pending(domain: DomainId) -> usize {
    DEFERRED[usize::from(domain.raw()) % N_DOMAINS].lock().len
}

/// Per-domain accounting and policy. All counters are relaxed atomics:
/// exact when quiescent, a close snapshot under concurrency — the same
/// contract as the shared slab's stats.
struct DomainState {
    limit_bytes: AtomicUsize,
    watermark_bytes: AtomicUsize,
    usage_bytes: AtomicUsize,
    slab_footprint_bytes: AtomicUsize,
    large_footprint_bytes: AtomicUsize,
    peak_usage_bytes: AtomicUsize,
    live_objects: AtomicUsize,
    large_live: AtomicUsize,
    allocs: AtomicU64,
    frees: AtomicU64,
    cross_domain_frees: AtomicU64,
    deferred_queued: AtomicU64,
    deferred_drained: AtomicU64,
    deferred_overflow: AtomicU64,
    deferred_leaked_bytes: AtomicU64,
    quota_rejects: AtomicU64,
    quarantine_fallbacks: AtomicU64,
    quarantine_bytes: AtomicUsize,
    reclaim_pages: AtomicU64,
    wants_reclaim: AtomicBool,
    reclaim_claimed: AtomicBool,
}

/// Tight small-machine defaults (root-raisable via sysfs): per-domain
/// hard limit and soft watermark, in force for every domain that has its
/// own slab ([`has_own_slab`]).
pub const DEFAULT_LIMIT_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_WATERMARK_BYTES: usize = 1024 * 1024;
/// Global cap on summed domain footprint, so 15 domains at their
/// per-domain limits cannot collectively exhaust a small machine with
/// their own pages. What [`alloc_past_quota`] serves is charged to the
/// domain's usage but not to this footprint budget: quarantine pages
/// are the module heap's, bounded by its window capacity instead.
pub const DEFAULT_GLOBAL_LIMIT_BYTES: usize = 16 * 1024 * 1024;

static GLOBAL_LIMIT_BYTES: AtomicUsize = AtomicUsize::new(DEFAULT_GLOBAL_LIMIT_BYTES);
static GLOBAL_FOOTPRINT_BYTES: AtomicUsize = AtomicUsize::new(0);

pub fn global_limit() -> usize {
    GLOBAL_LIMIT_BYTES.load(Ordering::Relaxed)
}

/// Set the global domain footprint budget (0 = unlimited).
/// Lowering it below the current footprint flags every
/// domain for reclaim (parity with [`set_limit`]): the
/// budget is a hard cap on new footprint, and empty pages
/// are the only footprint that can leave without evicting
/// live objects, so the reclaim hooks must hear about it
/// instead of the excess pinning silently (#4165).
pub fn set_global_limit(bytes: usize) {
    GLOBAL_LIMIT_BYTES.store(bytes, Ordering::Relaxed);
    if bytes != 0 && global_footprint() > bytes {
        for st in &DOMAINS {
            st.wants_reclaim.store(true, Ordering::Relaxed);
        }
    }
}

pub fn global_footprint() -> usize {
    GLOBAL_FOOTPRINT_BYTES.load(Ordering::Relaxed)
}

fn charge_global(bytes: usize) -> bool {
    let limit = GLOBAL_LIMIT_BYTES.load(Ordering::Relaxed);
    loop {
        let cur = GLOBAL_FOOTPRINT_BYTES.load(Ordering::Relaxed);
        if limit != 0 && cur.saturating_add(bytes) > limit {
            return false;
        }
        if GLOBAL_FOOTPRINT_BYTES
            .compare_exchange_weak(cur, cur + bytes, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            return true;
        }
    }
}

fn uncharge_global(bytes: usize) {
    GLOBAL_FOOTPRINT_BYTES.fetch_sub(bytes, Ordering::Relaxed);
}

impl DomainState {
    const fn new(domain: usize) -> Self {
        // A domain on the shared heap is never charged; every other one
        // starts tight.
        let (limit, watermark) = if has_own_slab(DomainId::new(domain as u8)) {
            (DEFAULT_LIMIT_BYTES, DEFAULT_WATERMARK_BYTES)
        } else {
            (0, 0)
        };
        Self {
            limit_bytes: AtomicUsize::new(limit),
            watermark_bytes: AtomicUsize::new(watermark),
            usage_bytes: AtomicUsize::new(0),
            slab_footprint_bytes: AtomicUsize::new(0),
            large_footprint_bytes: AtomicUsize::new(0),
            peak_usage_bytes: AtomicUsize::new(0),
            live_objects: AtomicUsize::new(0),
            large_live: AtomicUsize::new(0),
            allocs: AtomicU64::new(0),
            frees: AtomicU64::new(0),
            cross_domain_frees: AtomicU64::new(0),
            deferred_queued: AtomicU64::new(0),
            deferred_drained: AtomicU64::new(0),
            deferred_overflow: AtomicU64::new(0),
            deferred_leaked_bytes: AtomicU64::new(0),
            quota_rejects: AtomicU64::new(0),
            quarantine_fallbacks: AtomicU64::new(0),
            quarantine_bytes: AtomicUsize::new(0),
            reclaim_pages: AtomicU64::new(0),
            wants_reclaim: AtomicBool::new(false),
            reclaim_claimed: AtomicBool::new(false),
        }
    }

    fn footprint(&self) -> usize {
        self.slab_footprint_bytes
            .load(Ordering::Relaxed)
            .saturating_add(self.large_footprint_bytes.load(Ordering::Relaxed))
    }
}

const fn make_domains() -> [DomainState; N_DOMAINS] {
    let mut out = [const { DomainState::new(0) }; N_DOMAINS];
    let mut d = 1;
    while d < N_DOMAINS {
        out[d] = DomainState::new(d);
        d += 1;
    }
    out
}

static DOMAINS: [DomainState; N_DOMAINS] = make_domains();

fn state(domain: DomainId) -> &'static DomainState {
    &DOMAINS[usize::from(domain.raw()) % N_DOMAINS]
}

/// Why a policy write was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DomainSlabError {
    /// Watermark above a nonzero limit: the soft threshold must be
    /// reachable before the hard cap starts rejecting.
    WatermarkAboveLimit,
}

/// Set the hard per-domain cap in bytes (0 = unlimited). Enforced on both
/// live usage and footprint; see module docs.
pub fn set_limit(domain: DomainId, bytes: usize) -> Result<(), DomainSlabError> {
    let st = state(domain);
    let wm = st.watermark_bytes.load(Ordering::Relaxed);
    if bytes != 0 && wm > bytes {
        return Err(DomainSlabError::WatermarkAboveLimit);
    }
    st.limit_bytes.store(bytes, Ordering::Relaxed);
    if bytes != 0 && st.footprint() > bytes {
        st.wants_reclaim.store(true, Ordering::Relaxed);
    }
    Ok(())
}

/// Set the soft reclaim watermark in bytes (0 = disabled). Crossing it
/// flags the domain for background empty-page reclaim.
pub fn set_watermark(domain: DomainId, bytes: usize) -> Result<(), DomainSlabError> {
    let st = state(domain);
    let limit = st.limit_bytes.load(Ordering::Relaxed);
    if limit != 0 && bytes > limit {
        return Err(DomainSlabError::WatermarkAboveLimit);
    }
    st.watermark_bytes.store(bytes, Ordering::Relaxed);
    if bytes != 0 && st.usage_bytes.load(Ordering::Relaxed) >= bytes {
        st.wants_reclaim.store(true, Ordering::Relaxed);
    }
    Ok(())
}

/// Reserve `bytes` of live usage against the domain's limit. On success the
/// caller owns the charge and must `uncharge_usage` if the allocation then
/// fails for another reason.
fn charge_usage(domain: DomainId, bytes: usize) -> bool {
    let st = state(domain);
    let limit = st.limit_bytes.load(Ordering::Relaxed);
    loop {
        let cur = st.usage_bytes.load(Ordering::Relaxed);
        if limit != 0 && cur.saturating_add(bytes) > limit {
            st.quota_rejects.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if st
            .usage_bytes
            .compare_exchange_weak(cur, cur + bytes, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            st.peak_usage_bytes
                .fetch_max(cur + bytes, Ordering::Relaxed);
            let wm = st.watermark_bytes.load(Ordering::Relaxed);
            if wm != 0 && cur + bytes >= wm {
                st.wants_reclaim.store(true, Ordering::Relaxed);
            }
            return true;
        }
    }
}

fn uncharge_usage(domain: DomainId, bytes: usize) {
    state(domain)
        .usage_bytes
        .fetch_sub(bytes, Ordering::Relaxed);
}

/// Pages one inline (allocation-path) domain reclaim may return.
/// Inline reclaim runs inside somebody else's allocation, so its
/// latency is that allocation's latency: one detach batch is enough
/// to unstick a quota/global-budget refusal (the caller needs one
/// page, or one large block's worth), and the rest is background
/// work. This replaces the unbounded `usize::MAX` inline reclaim,
/// which could unmap every empty domain page — each unmap taking
/// `pt_lock` and shooting down TLBs — inside a single allocation.
pub(crate) const DOMAIN_INLINE_RECLAIM_PAGES: usize = 64;

/// Pages one background-drain visit may return across all claimed
/// domains, so a maintenance tick cannot monopolise the executor
/// unmapping a hoard; the remainder stays flagged for the next tick.
const DOMAIN_DRAIN_RECLAIM_PAGES: usize = 256;

/// Inline-reclaim calls deferred by the context gate.
static DOMAIN_INLINE_RECLAIM_DEFERRED: AtomicU64 = AtomicU64::new(0);

/// How many inline domain-reclaim calls the gate has deferred.
pub fn inline_reclaim_deferred() -> u64 {
    DOMAIN_INLINE_RECLAIM_DEFERRED.load(Ordering::Relaxed)
}

/// Bounded, gated inline reclaim of one domain's empty pages, for
/// the allocation path (`charge_slab_page`, `alloc_large`). Domain
/// reclaim unmaps window pages, which takes `pt_lock`: entered
/// under `pt_lock`, any spinlock, or from IRQ context it deadlocks
/// against the holder, so those contexts flag the domain for the
/// background drain, publish a background reclaim request, and
/// return 0 — the allocation then refuses/quarantines instead of
/// hanging. A clean caller reclaims at most
/// [`DOMAIN_INLINE_RECLAIM_PAGES`] pages inline.
fn inline_reclaim_domain(domain: DomainId) -> usize {
    inline_reclaim_with_flag(domain, &state(domain).wants_reclaim)
}

#[inline]
fn inline_reclaim_with_flag(domain: DomainId, wants_reclaim: &AtomicBool) -> usize {
    if crate::context::inline_reclaim_unsafe() {
        DOMAIN_INLINE_RECLAIM_DEFERRED.fetch_add(1, Ordering::Relaxed);
        wants_reclaim.store(true, Ordering::Relaxed);
        crate::reclaim::request_reclaim(current_cpu_node(), DOMAIN_INLINE_RECLAIM_PAGES);
        return 0;
    }
    reclaim_domain(domain, DOMAIN_INLINE_RECLAIM_PAGES)
}

/// [`inline_reclaim_domain`] across all domains, same bound and gate
/// (the global-budget refusal path).
fn inline_reclaim_all_domains() -> usize {
    if crate::context::inline_reclaim_unsafe() {
        DOMAIN_INLINE_RECLAIM_DEFERRED.fetch_add(1, Ordering::Relaxed);
        for st in &DOMAINS {
            st.wants_reclaim.store(true, Ordering::Relaxed);
        }
        crate::reclaim::request_reclaim(current_cpu_node(), DOMAIN_INLINE_RECLAIM_PAGES);
        return 0;
    }
    reclaim_all_domains(None, DOMAIN_INLINE_RECLAIM_PAGES)
}

/// Reserve one slab page of footprint against the limit, reclaiming the
/// domain's empty pages once before refusing.
fn charge_slab_page(domain: DomainId) -> bool {
    let st = state(domain);
    for attempt in 0..2 {
        let limit = st.limit_bytes.load(Ordering::Relaxed);
        if limit == 0 || st.footprint().saturating_add(PAGE_SIZE_USIZE) <= limit {
            if charge_global(PAGE_SIZE_USIZE) {
                st.slab_footprint_bytes
                    .fetch_add(PAGE_SIZE_USIZE, Ordering::Relaxed);
                return true;
            }
            // Global budget exhausted: reclaim empty pages everywhere once.
            if attempt == 0 && inline_reclaim_all_domains() > 0 {
                continue;
            }
            st.quota_rejects.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if attempt == 0 && inline_reclaim_domain(domain) > 0 {
            continue;
        }
        st.quota_rejects.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    false
}

/// Allocate `layout` from `domain`'s slab. The caller (the shared slab
/// dispatcher) has already decided this allocation belongs to the domain;
/// there is no shared-heap fallback from here — failure is `NoMemory`. The
/// global allocator has one, see [`alloc_past_quota`].
pub fn alloc_in_domain(layout: Layout, domain: DomainId) -> Result<NonNull<u8>, SlabError> {
    if layout.align() > PAGE_SIZE_USIZE {
        return Err(SlabError::LayoutUnsupported);
    }
    // No allocation before domains are ready: fail closed, never fall
    // back to the shared heap (see bootstrap phase docs).
    if phase() != BootstrapPhase::Ready {
        return Err(SlabError::NoMemory);
    }
    EVER_USED.store(true, Ordering::Relaxed);
    // Owner-scope drain: cross-domain frees queued against this
    // domain become central-list blocks before we charge/grow, so
    // deferred frees relieve quota and footprint pressure instead
    // of stranding pages until reclaim. A gated context (IRQ /
    // spinlock held) skips it: the drain spins on the ring and
    // class locks a holder this context interrupted may own, and
    // the pre-grown reserve is what serves the gated allocation.
    if !crate::context::inline_reclaim_unsafe() {
        let _ = drain_deferred(domain);
    }
    let need = layout.size().max(layout.align()).max(MIN_BLOCK);
    match class_for(need) {
        Some(c) => alloc_class(domain, c),
        // Large gated allocations draw the pre-mapped large reserve;
        // mapping a fresh window page would take `pt_lock`.
        None if crate::context::inline_reclaim_unsafe() => {
            try_alloc_large_atomic(layout, domain).ok_or(SlabError::NoMemory)
        }
        None => alloc_large(domain, layout),
    }
}

/// One live quarantine allocation: a past-quota block served from the
/// domain's `domain_heap` window, with the usage charge to settle
/// when it frees. The registry is what makes the charge exact —
/// without it the free path could not tell a quarantine block (charged
/// over the limit) from a module's own `narf_kmalloc` block in the
/// same window (not this allocator's charge at all).
#[derive(Copy, Clone)]
struct QuarantineEntry {
    /// Canonical (untagged) block address; 0 = empty slot.
    ptr: usize,
    domain: u8,
    /// Usage bytes charged over the limit for this block.
    charged: usize,
    /// Size handed to `domain_heap`, which refuses zero: the free
    /// must present the same layout the allocation used.
    alloc_size: usize,
    align: usize,
}

const QUARANTINE_REGISTRY: usize = 256;

static QUARANTINE_ENTRIES: LeafLock<[QuarantineEntry; QUARANTINE_REGISTRY]> = LeafLock::new(
    [QuarantineEntry {
        ptr: 0,
        domain: 0,
        charged: 0,
        alloc_size: 0,
        align: 0,
    }; QUARANTINE_REGISTRY],
);

/// Charge `bytes` of live usage with no limit check: the quarantine
/// charge. Usage deliberately goes over `limit_bytes` — the limit
/// still bounds the domain's own slab pages, and the overage is
/// exactly the quarantined bytes, visible in sysfs until they free.
fn charge_usage_over_limit(domain: DomainId, bytes: usize) {
    let st = state(domain);
    let cur = st.usage_bytes.fetch_add(bytes, Ordering::AcqRel) + bytes;
    st.peak_usage_bytes.fetch_max(cur, Ordering::Relaxed);
    st.quarantine_bytes.fetch_add(bytes, Ordering::Relaxed);
    st.wants_reclaim.store(true, Ordering::Relaxed);
}

/// What the global allocator does when [`super::alloc`] refused `layout`:
/// in the scope of a driver whose own slab is at its limit, serve it
/// from that domain's `domain_heap` window — the same keyed/tagged
/// window `narf_kmalloc` uses — charged to the domain over its limit
/// and counted, instead of the shared heap. The other domains (KEYS,
/// BPF) are kept to their quota, before the domains are ready the
/// refusal stands, and with `domain_slab` off there is no domain
/// policy to quarantine under, so the refusal stands too. When the
/// window itself refuses (capacity, oversized, registry full) the
/// original refusal is returned and the allocation fails: that is
/// the bounded remainder of the old panic-avoidance, now reached
/// only past a 64 MiB window or 256 live quarantine blocks instead
/// of past a 2 MiB quota.
pub(crate) fn alloc_past_quota(
    layout: Layout,
    refusal: SlabError,
) -> Result<NonNull<u8>, SlabError> {
    let domain = narf_lib::assert::current_domain();
    if refusal != SlabError::NoMemory
        || !is_driver(domain)
        || !enabled()
        || phase() != BootstrapPhase::Ready
    {
        return Err(refusal);
    }
    if crate::context::inline_reclaim_unsafe() {
        // Quarantine may map a fresh window page, which takes
        // `pt_lock`; under a spinlock/IRQ that deadlocks against the
        // holder. The refusal stands and the allocation fails
        // instead of hanging.
        state(domain).wants_reclaim.store(true, Ordering::Relaxed);
        return Err(refusal);
    }
    // Charge what the domain slab would have charged: the class size,
    // or the buddy-rounded large size.
    let need = layout.size().max(layout.align()).max(MIN_BLOCK);
    let charged = match class_for(need) {
        Some(c) => class_size(c),
        None => match pages_to_order(layout.size().div_ceil(PAGE_SIZE_USIZE)) {
            Ok(order) => (1usize << order) * PAGE_SIZE_USIZE,
            Err(_) => layout.size(),
        },
    };
    let alloc_size = layout.size().max(64);
    let alloc_layout = Layout::from_size_align(alloc_size, layout.align()).map_err(|_| refusal)?;
    let block = crate::domain_heap::alloc_result(alloc_layout, domain).map_err(|_| refusal)?;
    let canon = crate::domain_heap::canonical(block as u64) as usize;
    {
        let mut entries = QUARANTINE_ENTRIES.lock();
        match entries.iter_mut().find(|e| e.ptr == 0) {
            Some(slot) => {
                *slot = QuarantineEntry {
                    ptr: canon,
                    domain: domain.raw(),
                    charged,
                    alloc_size,
                    align: layout.align(),
                };
            }
            None => {
                drop(entries);
                // SAFETY: just allocated above with `alloc_layout`.
                unsafe { crate::domain_heap::free(block, alloc_layout) };
                return Err(refusal);
            }
        }
    }
    charge_usage_over_limit(domain, charged);
    let st = state(domain);
    st.quarantine_fallbacks.fetch_add(1, Ordering::Relaxed);
    st.live_objects.fetch_add(1, Ordering::Relaxed);
    st.allocs.fetch_add(1, Ordering::Relaxed);
    // SAFETY: `domain_heap` returned a non-null block for the layout.
    Ok(unsafe { NonNull::new_unchecked(block) })
}

/// Free `ptr` if it is a live quarantine allocation, settling its
/// over-limit charge. Returns false when the pointer is not one —
/// including a module's own `narf_kmalloc` block in the same window,
/// which is not this allocator's to free or uncharge.
///
/// # Safety
/// Same contract as `slab::dealloc`: `ptr`/`layout` from a matching
/// allocation, freed exactly once.
pub unsafe fn dealloc_quarantine(ptr: NonNull<u8>) -> bool {
    // Range check first: this runs on every free once the domain
    // slab has been used, and only quarantine blocks live there.
    if !crate::domain_heap::owns(ptr.as_ptr()) {
        return false;
    }
    let canon = crate::domain_heap::canonical(ptr.as_ptr() as u64) as usize;
    let entry = {
        let mut entries = QUARANTINE_ENTRIES.lock();
        match entries.iter_mut().find(|e| e.ptr == canon) {
            Some(slot) => {
                let e = *slot;
                slot.ptr = 0;
                e
            }
            None => return false,
        }
    };
    let domain = DomainId::new(entry.domain);
    if let Ok(layout) = Layout::from_size_align(entry.alloc_size, entry.align) {
        // SAFETY: the registry recorded the exact allocation layout;
        // the caller contract proves this is that block, freed once.
        unsafe { crate::domain_heap::free(ptr.as_ptr(), layout) };
    }
    let st = state(domain);
    st.quarantine_bytes
        .fetch_sub(entry.charged, Ordering::Relaxed);
    st.live_objects.fetch_sub(1, Ordering::Relaxed);
    st.frees.fetch_add(1, Ordering::Relaxed);
    if narf_lib::assert::current_domain() != domain {
        st.cross_domain_frees.fetch_add(1, Ordering::Relaxed);
    }
    uncharge_usage(domain, entry.charged);
    true
}

fn is_driver(domain: DomainId) -> bool {
    (DomainId::DRIVER_0..=DomainId::DRIVER_4).contains(&domain)
}

/// Pop one central block for `domain`/`c`. The caller has already
/// charged usage for the block and uncharges on a miss. `gated`
/// selects the atomic form: it waits for a class lock that another CPU
/// holds, and one that this CPU has is a miss
/// ([`AllocLock::lock_atomic`]). The list touch
/// runs under owner rights — the free-list link and canary live in
/// the owner's keyed/tagged page, which a foreign or neutral scope
/// (the reserve prewarm, an explicit-domain allocation) may not
/// reach; the flip is bounded, allocates nothing, and does not
/// change the recorded current domain.
fn pop_central(domain: DomainId, c: usize, gated: bool) -> Option<NonNull<u8>> {
    let d = usize::from(domain.raw()) % N_DOMAINS;
    let class = &DOMAIN_CLASSES[d][c];
    let popped = with_owner_rights(domain, || {
        let guard = if gated {
            class.head.lock_atomic()
        } else {
            Some(class.head.lock())
        };
        guard.and_then(|mut g| {
            // SAFETY: the class lock covers the tracked central list.
            let head = unsafe { g.front() }?;
            // SAFETY: `head` is the live central queue head under the
            // lock; `pop_front` re-verifies its canary.
            let blk = unsafe { g.pop_front() }.expect("head present");
            debug_assert!(core::ptr::eq(blk.as_ptr(), head.as_ptr()));
            // SAFETY: just popped; sole reference.
            unsafe { canary_on_alloc(blk, c) };
            class.central_free.fetch_sub(1, Ordering::Relaxed);
            Some(blk)
        })
    });
    popped.map(|blk| {
        let st = state(domain);
        st.live_objects.fetch_add(1, Ordering::Relaxed);
        st.allocs.fetch_add(1, Ordering::Relaxed);
        blk.cast()
    })
}

/// Grow one fresh slab page for `domain`/`c` and park every block on
/// the central list. Sleepable, lock-free context only: mapping the
/// window page takes `pt_lock` and pulling the frame takes the buddy
/// lock, either of which a spinlock/IRQ caller may already hold.
/// The carve runs under owner rights: the canaries and free-list
/// links are written into the owner's keyed/tagged page, and the
/// grower is not necessarily in the owner's scope — the reserve
/// prewarm grows every domain from the neutral boot scope, where
/// the owner key is denied (the #PF 0x23 that killed the first
/// reserve attempt, #5585).
fn grow_class_page(domain: DomainId, c: usize) -> Result<(), SlabError> {
    let d = usize::from(domain.raw()) % N_DOMAINS;
    let class = &DOMAIN_CLASSES[d][c];
    let block = class_size(c);
    // Grow: reserve footprint, pull a frame with no lock held (the buddy
    // can re-enter the allocator), then carve it into this domain's class.
    if !charge_slab_page(domain) {
        return Err(SlabError::NoMemory);
    }
    let frame: PhysFrame = match alloc_frame() {
        Ok(f) => f,
        Err(e) => {
            state(domain)
                .slab_footprint_bytes
                .fetch_sub(PAGE_SIZE_USIZE, Ordering::Relaxed);
            uncharge_global(PAGE_SIZE_USIZE);
            return Err(SlabError::from(e));
        }
    };
    // Every grow failure below unwinds the footprint charges.
    let unwind = |domain: DomainId| {
        state(domain)
            .slab_footprint_bytes
            .fetch_sub(PAGE_SIZE_USIZE, Ordering::Relaxed);
        uncharge_global(PAGE_SIZE_USIZE);
    };
    if !central::frame_tracked(frame.start_address()) {
        // A domain page without a PFN record could never be routed home on
        // a cross-domain free. Refuse it rather than leak it into the
        // shared slab's accounting.
        crate::frame::free_frame(frame);
        unwind(domain);
        return Err(SlabError::NoMemory);
    }
    // Map the frame into the domain's slab sub-window, keyed/tagged
    // where a backend is live. The blocks are carved and handed out
    // by window VA from here on; the direct-map alias is never the
    // allocation pointer.
    let Some(va_page) = claim_va_pages(domain, 1) else {
        crate::frame::free_frame(frame);
        unwind(domain);
        return Err(SlabError::NoMemory);
    };
    let va = slab_window_base(domain) + (va_page as u64) * PAGE_SIZE_USIZE as u64;
    let Some(protection) = map_window_page(domain, va, frame) else {
        release_va_pages(domain, va_page, 1);
        crate::frame::free_frame(frame);
        unwind(domain);
        return Err(SlabError::NoMemory);
    };
    super::count_pages(frame, 1);
    let base = crate::domain_heap::caller_ptr(va, protection);
    let n_blocks = PAGE_SIZE_USIZE / block;
    with_owner_rights(domain, || {
        // SAFETY: `base..base+PAGE_SIZE_USIZE` is a fresh frame
        // exclusively owned by this grow, reached through its keyed
        // window mapping under owner rights.
        unsafe {
            let mut g = class.head.lock();
            let registered = g.frames.register_domain(base as usize, d, c);
            assert!(registered, "tracked frame refused registration");
            for i in 0..n_blocks {
                let blk = NonNull::new_unchecked(base.add(i * block) as *mut FreeBlock);
                canary_set_fresh(blk);
                // SAFETY: freshly carved, exclusively owned, registered above.
                g.push_back(blk);
            }
            class.central_free.fetch_add(n_blocks, Ordering::Relaxed);
            class.grown.fetch_add(n_blocks, Ordering::Relaxed);
        }
    });
    Ok(())
}

fn alloc_class(domain: DomainId, c: usize) -> Result<NonNull<u8>, SlabError> {
    let block = class_size(c);
    if !charge_usage(domain, block) {
        // Live objects cannot be reclaimed, so do not try on every refusal;
        // the background drain sheds the empty pages.
        state(domain).wants_reclaim.store(true, Ordering::Relaxed);
        return Err(SlabError::NoMemory);
    }
    // Grow maps a fresh window page, which takes `pt_lock`: under a
    // spinlock/IRQ that deadlocks against the holder, so a central
    // miss in such a context refuses instead of growing. The reserve
    // pre-grown at ready (and refilled by the maintenance drain) is
    // what makes that refusal unreachable for a cold domain: the
    // first gated allocation hits the central list. Without it the
    // cold-domain infallible allocation panicked the kernel at first
    // task spawn (32 B, DRIVER_1, musl-demo/net on main ec7f5af9).
    let gated = crate::context::inline_reclaim_unsafe();
    if let Some(p) = pop_central(domain, c, gated) {
        return Ok(p);
    }
    if gated {
        uncharge_usage(domain, block);
        state(domain).wants_reclaim.store(true, Ordering::Relaxed);
        return Err(SlabError::NoMemory);
    }
    if let Err(e) = grow_class_page(domain, c) {
        uncharge_usage(domain, block);
        return Err(e);
    }
    match pop_central(domain, c, false) {
        Some(p) => Ok(p),
        None => {
            uncharge_usage(domain, block);
            Err(SlabError::NoMemory)
        }
    }
}

/// Whether the atomic reserve has been armed. Reclaim keeps a
/// reserve floor only once it has, so explicit shrink/reclaim in a
/// harness that never armed it keeps its old exact semantics.
static RESERVE_ARMED: AtomicBool = AtomicBool::new(false);

/// Central blocks kept per `(domain, class)` as the atomic reserve:
/// one page worth, the unit grow/reclaim move in.
fn reserve_blocks(c: usize) -> usize {
    PAGE_SIZE_USIZE / class_size(c)
}

/// Pre-grow one reserve page per `(domain, class)` for every domain
/// with its own slab. Called when domains become ready and when the
/// slab is enabled after that.
///
/// Why: a gated context (IRQ, spinlock held) may not grow — mapping
/// the window page takes `pt_lock` against a possible holder — so
/// without a reserve the first allocation in a cold domain from
/// such a context fails although memory is plentiful, and an
/// infallible `Box`/`Vec` allocation panics the kernel. One page
/// per class bounds the cost at 14 domains × 9 classes × 4 KiB =
/// 504 KiB of footprint, charged against each domain's limit and
/// the global budget like any other domain page; a domain whose
/// quota refuses the page simply has no reserve for that class.
/// Idempotent. Entered from a gated context it only arms the
/// reserve and flags every domain for the maintenance drain, which
/// refills in a clean context.
pub fn prewarm_atomic_reserve() {
    if phase() != BootstrapPhase::Ready || !enabled() {
        return;
    }
    RESERVE_ARMED.store(true, Ordering::Release);
    if crate::context::inline_reclaim_unsafe() {
        for st in &DOMAINS {
            st.wants_reclaim.store(true, Ordering::Relaxed);
        }
        return;
    }
    refill_atomic_reserve();
}

/// Top every `(domain, class)` central list back up to its reserve
/// floor. Sleepable, lock-free context only (the maintenance
/// drain); a quota/buddy refusal leaves that class short until the
/// next tick.
pub fn refill_atomic_reserve() {
    if phase() != BootstrapPhase::Ready
        || !enabled()
        || !RESERVE_ARMED.load(Ordering::Relaxed)
        || crate::context::inline_reclaim_unsafe()
    {
        return;
    }
    for (d, classes) in DOMAIN_CLASSES.iter().enumerate() {
        let domain = DomainId::new(d as u8);
        if !has_own_slab(domain) {
            continue;
        }
        for (c, class) in classes.iter().enumerate() {
            while class.central_free.load(Ordering::Relaxed) < reserve_blocks(c) {
                if grow_class_page(domain, c).is_err() {
                    break;
                }
            }
        }
        refill_large_reserve(domain);
    }
}

/// Large atomic reserve: one pre-mapped block per order 1..=3
/// (8/16/32 KiB) per domain, parked in these slots (0 = empty).
/// Footprint is charged at refill; usage is charged only when an
/// atomic allocation pops the block, so a parked reserve does not
/// eat the domain's live-usage quota. 14 domains x 56 KiB worst case.
const LARGE_RESERVE_ORDERS: usize = 3;
static LARGE_RESERVE: [AllocLock<[usize; LARGE_RESERVE_ORDERS]>; N_DOMAINS] =
    [const { AllocLock::new([0; LARGE_RESERVE_ORDERS]) }; N_DOMAINS];

fn refill_large_reserve(domain: DomainId) {
    let d = usize::from(domain.raw()) % N_DOMAINS;
    for i in 0..LARGE_RESERVE_ORDERS {
        if LARGE_RESERVE[d].lock()[i] != 0 {
            continue;
        }
        let order = (i + 1) as u8;
        let bytes = (1usize << order) * PAGE_SIZE_USIZE;
        let Ok(layout) = Layout::from_size_align(bytes, PAGE_SIZE_USIZE) else {
            continue;
        };
        let Ok(ptr) = alloc_large(domain, layout) else {
            continue;
        };
        // Parked: footprint stays charged, usage/live do not.
        uncharge_usage(domain, bytes);
        state(domain).live_objects.fetch_sub(1, Ordering::Relaxed);
        let mut slots = LARGE_RESERVE[d].lock();
        if slots[i] == 0 {
            slots[i] = ptr.as_ptr() as usize;
        } else {
            drop(slots);
            // Raced refill won; return ours through the normal free
            // (re-charge first so its uncharge balances).
            charge_usage_over_limit(domain, bytes);
            state(domain).live_objects.fetch_add(1, Ordering::Relaxed);
            // SAFETY: just allocated above with `layout`, freed once.
            unsafe { dealloc_large(ptr, layout) };
        }
    }
}

/// Pop a pre-mapped large reserve block for `layout`. `None` on an empty
/// slot or quota refusal (maintenance refill is armed either way), and
/// where [`AllocLock::lock_atomic`] cannot wait.
fn try_alloc_large_atomic(layout: Layout, domain: DomainId) -> Option<NonNull<u8>> {
    let n_pages = layout.size().div_ceil(PAGE_SIZE_USIZE);
    let order = pages_to_order(n_pages).ok()?;
    if order == 0 || order as usize > LARGE_RESERVE_ORDERS {
        state(domain).wants_reclaim.store(true, Ordering::Relaxed);
        return None;
    }
    let d = usize::from(domain.raw()) % N_DOMAINS;
    let bytes = (1usize << order) * PAGE_SIZE_USIZE;
    let ptr = {
        let mut slots = LARGE_RESERVE[d].lock_atomic()?;
        let slot = &mut slots[order as usize - 1];
        if *slot == 0 {
            state(domain).wants_reclaim.store(true, Ordering::Relaxed);
            return None;
        }
        if !charge_usage(domain, bytes) {
            state(domain).wants_reclaim.store(true, Ordering::Relaxed);
            return None;
        }
        let ptr = *slot;
        *slot = 0;
        ptr
    };
    let st = state(domain);
    st.live_objects.fetch_add(1, Ordering::Relaxed);
    st.allocs.fetch_add(1, Ordering::Relaxed);
    st.wants_reclaim.store(true, Ordering::Relaxed);
    // SAFETY: parked reserve block, page-aligned window VA, exclusively
    // popped under the slot lock.
    Some(unsafe { NonNull::new_unchecked(ptr as *mut u8) })
}

/// GFP_ATOMIC domain allocation: pop the pre-grown reserve/central
/// list (small) or the pre-mapped large reserve, under
/// [`AllocLock::lock_atomic`] and owner rights. Never grows, maps,
/// reclaims, or spins on a lock a holder this context interrupted may
/// own; a lock that another CPU holds it waits for. `None` is
/// exhaustion; the maintenance drain refills.
pub fn try_alloc_atomic(layout: Layout, domain: DomainId) -> Option<NonNull<u8>> {
    if phase() != BootstrapPhase::Ready || layout.align() > PAGE_SIZE_USIZE {
        return None;
    }
    let need = layout.size().max(layout.align()).max(MIN_BLOCK);
    match class_for(need) {
        Some(c) => {
            if !charge_usage(domain, class_size(c)) {
                state(domain).wants_reclaim.store(true, Ordering::Relaxed);
                return None;
            }
            match pop_central(domain, c, true) {
                Some(p) => Some(p),
                None => {
                    uncharge_usage(domain, class_size(c));
                    state(domain).wants_reclaim.store(true, Ordering::Relaxed);
                    None
                }
            }
        }
        None => try_alloc_large_atomic(layout, domain),
    }
}

/// GFP_ATOMIC domain free (small classes): push back onto the owner's
/// central list under a try-lock and owner rights, replenishing the
/// reserve. `false` = contended; caller defers the free. Large frees
/// unmap (shootdowns) and always defer to sleepable context.
///
/// # Safety
/// Same contract as [`dealloc_in_domain`]; `domain`/`c` are the
/// block's owner and class.
pub unsafe fn try_dealloc_atomic(ptr: NonNull<u8>, domain: DomainId, c: usize) -> bool {
    let d = usize::from(domain.raw()) % N_DOMAINS;
    let class = &DOMAIN_CLASSES[d][c];
    let blk = ptr.cast::<FreeBlock>();
    let pushed = with_owner_rights(domain, || {
        let Some(mut g) = class.head.try_lock() else {
            return false;
        };
        // SAFETY: caller owns the block being freed; word 1 is in bounds.
        unsafe {
            let w1 = canary_word(blk).read();
            if canary_matches(blk, w1) && g.frames.contains(blk) {
                panic!(
                    "domain slab: double free of block {:p} (domain {}, class {} B)",
                    blk.as_ptr(),
                    d,
                    class_size(c),
                );
            }
            canary_arm(blk);
            // SAFETY: exclusively owned free block; class lock held.
            g.push_back(blk);
        }
        class.central_free.fetch_add(1, Ordering::Relaxed);
        true
    });
    if !pushed {
        return false;
    }
    let st = state(domain);
    st.live_objects.fetch_sub(1, Ordering::Relaxed);
    st.frees.fetch_add(1, Ordering::Relaxed);
    uncharge_usage(domain, class_size(c));
    true
}

/// Owning `(domain, class)` of a slab block, from its frame record.
/// `None` for shared-slab blocks whose frame is untracked, large
/// allocations, and foreign pointers.
pub fn owner(ptr: NonNull<u8>) -> Option<(DomainId, usize)> {
    let (d, c) = central::frame_owner(ptr.as_ptr() as usize)?;
    if c >= N_CLASSES {
        return None;
    }
    Some((DomainId::new(d as u8), c))
}

/// Free a block known to belong to `domain`'s slab class `c`. Routing is
/// by owner, so this is also the cross-domain free path.
///
/// # Safety
/// `ptr` must be a live block from `alloc_in_domain` for this domain/class
/// (or the dispatcher's equivalent), freed exactly once.
pub unsafe fn dealloc_in_domain(ptr: NonNull<u8>, domain: DomainId, c: usize) {
    if narf_lib::assert::current_domain() != domain {
        // Cross-domain free: queue in frame-owned memory without
        // touching the owner block (no canary read, no link
        // write) — the only shape that survives slice-4 keying.
        // Accounting settles now: the object is dead, so usage
        // and live count drop at enqueue; footprint drops when
        // the drained page is reclaimed.
        let d = usize::from(domain.raw()) % N_DOMAINS;
        let queued = DEFERRED[d].lock().push(ptr.as_ptr() as usize, c);
        match queued {
            Ok(()) => {
                let st = state(domain);
                st.live_objects.fetch_sub(1, Ordering::Relaxed);
                st.frees.fetch_add(1, Ordering::Relaxed);
                st.cross_domain_frees.fetch_add(1, Ordering::Relaxed);
                st.deferred_queued.fetch_add(1, Ordering::Relaxed);
                uncharge_usage(domain, class_size(c));
                let wm = st.watermark_bytes.load(Ordering::Relaxed);
                if wm != 0 && st.footprint() > wm {
                    st.wants_reclaim.store(true, Ordering::Relaxed);
                }
                return;
            }
            Err(DeferredPush::DoubleFree) => {
                panic!(
                    "domain slab: double free of block {:p} (domain {}, class {} B)",
                    ptr.as_ptr(),
                    d,
                    class_size(c),
                );
            }
            Err(DeferredPush::Full) => {
                // Ring full: leak the block. The old fallback
                // direct-pushed it, writing the free-list link
                // into the owner page from foreign scope — sound
                // only while pages are unkeyed, and exactly the
                // write slice 4 page keying forbids. Leaking
                // settles accounting exactly like the queued path
                // (the object is dead) but never touches the
                // block; it is never reused and its page can
                // never become fully empty, pinning footprint
                // under the domain limit until reboot.
                let st = state(domain);
                st.live_objects.fetch_sub(1, Ordering::Relaxed);
                st.frees.fetch_add(1, Ordering::Relaxed);
                st.cross_domain_frees.fetch_add(1, Ordering::Relaxed);
                st.deferred_overflow.fetch_add(1, Ordering::Relaxed);
                st.deferred_leaked_bytes
                    .fetch_add(class_size(c) as u64, Ordering::Relaxed);
                uncharge_usage(domain, class_size(c));
                let wm = st.watermark_bytes.load(Ordering::Relaxed);
                if wm != 0 && st.footprint() > wm {
                    st.wants_reclaim.store(true, Ordering::Relaxed);
                }
                return;
            }
        }
    }
    // SAFETY: same contract as this function.
    unsafe { dealloc_direct(ptr, domain, c, false) }
}

/// Push a freed block onto its owner's central list. With
/// `accounted`, usage/live/frees were already settled at deferred
/// enqueue and only the list push (plus double-free scan against
/// the central list) remains.
///
/// # Safety
/// Same contract as [`dealloc_in_domain`].
unsafe fn dealloc_direct(ptr: NonNull<u8>, domain: DomainId, c: usize, accounted: bool) {
    let d = usize::from(domain.raw()) % N_DOMAINS;
    let class = &DOMAIN_CLASSES[d][c];
    let blk = ptr.cast::<FreeBlock>();
    let mut g = class.head.lock();
    // Double-free disambiguation against THIS domain's central list (the
    // shared slab's scan would never find a domain block). A canary match
    // on a block not parked here is live owner data; see slab.rs.
    // SAFETY: caller owns the block being freed; word 1 is in bounds.
    unsafe {
        let w1 = canary_word(blk).read();
        if canary_matches(blk, w1) && g.frames.contains(blk) {
            panic!(
                "domain slab: double free of block {:p} (domain {}, class {} B)",
                blk.as_ptr(),
                d,
                class_size(c),
            );
        }
        canary_arm(blk);
        // SAFETY: exclusively owned free block; class lock held.
        g.push_back(blk);
    }
    class.central_free.fetch_add(1, Ordering::Relaxed);
    drop(g);
    if accounted {
        return;
    }
    let st = state(domain);
    st.live_objects.fetch_sub(1, Ordering::Relaxed);
    st.frees.fetch_add(1, Ordering::Relaxed);
    if narf_lib::assert::current_domain() != domain {
        st.cross_domain_frees.fetch_add(1, Ordering::Relaxed);
    }
    uncharge_usage(domain, class_size(c));
    let wm = st.watermark_bytes.load(Ordering::Relaxed);
    if wm != 0 && st.footprint() > wm {
        st.wants_reclaim.store(true, Ordering::Relaxed);
    }
}

// ── Large domain allocations ────────────────────────────────────────

const LARGE_REGISTRY: usize = 256;

#[derive(Copy, Clone)]
struct LargeEntry {
    /// Window VA handed to the caller, tagged on aarch64.
    base: usize,
    /// Buddy block base, for the free; the window VA does not name it.
    phys: u64,
    domain: u8,
    pages: usize,
}

static LARGE_ENTRIES: LeafLock<[LargeEntry; LARGE_REGISTRY]> = LeafLock::new(
    [LargeEntry {
        base: 0,
        phys: 0,
        domain: 0,
        pages: 0,
    }; LARGE_REGISTRY],
);

fn alloc_large(domain: DomainId, layout: Layout) -> Result<NonNull<u8>, SlabError> {
    // A large domain allocation always maps window pages (`pt_lock`);
    // under a spinlock/IRQ that deadlocks against the holder.
    if crate::context::inline_reclaim_unsafe() {
        state(domain).wants_reclaim.store(true, Ordering::Relaxed);
        return Err(SlabError::NoMemory);
    }
    let n_pages = layout.size().div_ceil(PAGE_SIZE_USIZE);
    if n_pages == 0 {
        return Err(SlabError::LayoutUnsupported);
    }
    // Larger than any buddy block: refused here; a driver's global
    // allocation then quarantines in its module-heap window, whose
    // capacity bounds it. No scattered shared pages.
    let order = pages_to_order(n_pages).map_err(|_| SlabError::NoMemory)?;
    let bytes = (1usize << order) * PAGE_SIZE_USIZE;
    // Usage and footprint are the same pages here; charge both against the
    // limit (usage first, footprint checked before reserving).
    if !charge_usage(domain, bytes) {
        return Err(SlabError::NoMemory);
    }
    let st = state(domain);
    let limit = st.limit_bytes.load(Ordering::Relaxed);
    if limit != 0 && st.footprint().saturating_add(bytes) > limit {
        let _ = inline_reclaim_domain(domain);
        if st.footprint().saturating_add(bytes) > limit {
            uncharge_usage(domain, bytes);
            st.quota_rejects.fetch_add(1, Ordering::Relaxed);
            return Err(SlabError::NoMemory);
        }
    }
    if !charge_global(bytes) {
        let _ = inline_reclaim_all_domains();
        if !charge_global(bytes) {
            uncharge_usage(domain, bytes);
            st.quota_rejects.fetch_add(1, Ordering::Relaxed);
            return Err(SlabError::NoMemory);
        }
    }
    st.large_footprint_bytes.fetch_add(bytes, Ordering::Relaxed);
    // Contiguous buddy pages only: the vmalloc scatter fallback would mix
    // this domain's pages into a shared VA window with no owner record.
    let frame = match alloc_pages_on(current_cpu_node(), order) {
        Ok(f) => f,
        Err(e) => {
            st.large_footprint_bytes.fetch_sub(bytes, Ordering::Relaxed);
            uncharge_global(bytes);
            uncharge_usage(domain, bytes);
            return Err(SlabError::from(e));
        }
    };
    // Map the buddy block into the domain's slab sub-window, every
    // page keyed/tagged, and hand out the window VA. Contiguous VA
    // over contiguous frames: the allocation stays one object with
    // one owner record, and no page of it is reachable from another
    // domain's scope where a backend is live.
    let pages = 1usize << order;
    let unwind = |st: &DomainState| {
        st.large_footprint_bytes.fetch_sub(bytes, Ordering::Relaxed);
        uncharge_global(bytes);
        uncharge_usage(domain, bytes);
    };
    let Some(va_page) = claim_va_pages(domain, pages) else {
        free_pages(frame, order);
        unwind(st);
        return Err(SlabError::NoMemory);
    };
    let va = slab_window_base(domain) + (va_page as u64) * PAGE_SIZE_USIZE as u64;
    let mut protection = None;
    let mut mapped = 0usize;
    while mapped < pages {
        let page_frame = PhysFrame::new(crate::PhysAddr::new(
            frame.start_address().raw() + (mapped * PAGE_SIZE_USIZE) as u64,
        ));
        match map_window_page(domain, va + (mapped * PAGE_SIZE_USIZE) as u64, page_frame) {
            Some(p) => {
                protection = Some(p);
                mapped += 1;
            }
            None => break,
        }
    }
    let Some(protection) = protection.filter(|_| mapped == pages) else {
        if mapped > 0 {
            unmap_window_range(domain, va, mapped);
            // `unmap_window_range` released only the mapped prefix's
            // claim; release the rest of the run.
            release_va_pages(domain, va_page + mapped, pages - mapped);
        } else {
            release_va_pages(domain, va_page, pages);
        }
        free_pages(frame, order);
        unwind(st);
        return Err(SlabError::NoMemory);
    };
    let base = crate::domain_heap::caller_ptr(va, protection);
    {
        let mut entries = LARGE_ENTRIES.lock();
        match entries.iter_mut().find(|e| e.base == 0) {
            Some(slot) => {
                *slot = LargeEntry {
                    base: base as usize,
                    phys: frame.start_address().raw(),
                    domain: domain.raw(),
                    pages,
                };
            }
            None => {
                drop(entries);
                unmap_window_range(domain, va, pages);
                free_pages(frame, order);
                unwind(st);
                return Err(SlabError::NoMemory);
            }
        }
    }
    super::note_large_alloc(frame, order);
    st.large_live.fetch_add(1, Ordering::Relaxed);
    st.live_objects.fetch_add(1, Ordering::Relaxed);
    st.allocs.fetch_add(1, Ordering::Relaxed);
    // SAFETY: page-aligned window VA of the mapped buddy block.
    Ok(unsafe { NonNull::new_unchecked(base) })
}

/// Free `ptr` if it is a registered large domain allocation. Returns false
/// when it is not one (the shared large path then owns it).
///
/// # Safety
/// Same contract as `slab::dealloc` for large layouts.
pub unsafe fn dealloc_large(ptr: NonNull<u8>, _layout: Layout) -> bool {
    let entry = {
        let mut entries = LARGE_ENTRIES.lock();
        match entries.iter_mut().find(|e| e.base == ptr.as_ptr() as usize) {
            Some(slot) => {
                let e = *slot;
                slot.base = 0;
                slot.pages = 0;
                e
            }
            None => return false,
        }
    };
    let domain = DomainId::new(entry.domain);
    let order = entry.pages.trailing_zeros() as u8;
    let bytes = entry.pages * PAGE_SIZE_USIZE;
    // Unmap first (every CPU's TLB invalidated inside), then return
    // the buddy block: no stale window translation may reach a
    // recycled frame. The free itself touches no allocation bytes,
    // so it needs no owner rights from a foreign scope.
    let canon = crate::domain_heap::canonical(ptr.as_ptr() as u64);
    unmap_window_range(domain, canon, entry.pages);
    let frame = PhysFrame::new(crate::PhysAddr::new(entry.phys));
    super::note_large_free(frame, order);
    free_pages(frame, order);
    let st = state(domain);
    st.large_footprint_bytes.fetch_sub(bytes, Ordering::Relaxed);
    uncharge_global(bytes);
    st.large_live.fetch_sub(1, Ordering::Relaxed);
    st.live_objects.fetch_sub(1, Ordering::Relaxed);
    st.frees.fetch_add(1, Ordering::Relaxed);
    if narf_lib::assert::current_domain() != domain {
        st.cross_domain_frees.fetch_add(1, Ordering::Relaxed);
    }
    uncharge_usage(domain, bytes);
    true
}

// ── Reclaim ─────────────────────────────────────────────────────────

/// Return up to `target_pages` fully-empty slab pages of `domain` to the
/// buddy, largest class first. Safe to run concurrently for different
/// domains (disjoint locks); concurrent runs for the same domain serialize
/// on its class locks. Sleepable, lock-free context only — it calls the
/// buddy.
pub fn reclaim_domain(domain: DomainId, target_pages: usize) -> usize {
    reclaim_domain_on(None, domain, target_pages)
}

/// [`reclaim_domain`], with `node` only of the pages that lie there.
fn reclaim_domain_on(node: Option<usize>, domain: DomainId, target_pages: usize) -> usize {
    // Queued cross-domain frees must land on the central lists
    // first, or their pages look non-empty and never reclaim.
    let _ = drain_deferred(domain);
    let d = usize::from(domain.raw()) % N_DOMAINS;
    let mut freed = 0usize;
    for c in (0..N_CLASSES).rev() {
        if freed >= target_pages {
            break;
        }
        let class = &DOMAIN_CLASSES[d][c];
        let n_blocks = PAGE_SIZE_USIZE / class_size(c);
        loop {
            if freed >= target_pages {
                break;
            }
            let mut frames = [0usize; 64];
            let mut want = (target_pages - freed).min(frames.len());
            if RESERVE_ARMED.load(Ordering::Relaxed) {
                // Keep the atomic reserve floor: detaching a page
                // removes `n_blocks` central blocks, and the reserve
                // must survive reclaim or the next gated cold
                // allocation fails exactly as it did before the
                // reserve existed.
                let central = class.central_free.load(Ordering::Relaxed);
                want = want.min(central.saturating_sub(reserve_blocks(c)) / n_blocks);
                if want == 0 {
                    break;
                }
            }
            // Detach validates the page's canary chain, which lives
            // behind the owner's key/tag; reclaim runs from any scope.
            let detached = with_owner_rights(domain, || {
                let mut g = class.head.lock();
                // SAFETY: class lock held; detached frames are consumed
                // exactly once below, after unlocking.
                let (n, _examined) = unsafe {
                    g.frames.detach(
                        node,
                        d,
                        c,
                        &mut frames[..want],
                        super::SLAB_RECLAIM_SCAN_BLOCKS,
                    )
                };
                if n > 0 {
                    class
                        .central_free
                        .fetch_sub(n * n_blocks, Ordering::Relaxed);
                    class.grown.fetch_sub(n * n_blocks, Ordering::Relaxed);
                }
                n
            });
            if detached == 0 {
                break;
            }
            // Unmap each detached window page and return its frame,
            // exactly the detached prefix, once, no class lock held.
            for &va in &frames[..detached] {
                release_slab_page(va);
            }
            freed += detached;
        }
    }
    if freed > 0 {
        let st = state(domain);
        st.slab_footprint_bytes
            .fetch_sub(freed * PAGE_SIZE_USIZE, Ordering::Relaxed);
        uncharge_global(freed * PAGE_SIZE_USIZE);
        st.reclaim_pages.fetch_add(freed as u64, Ordering::Relaxed);
    }
    let st = state(domain);
    let wm = st.watermark_bytes.load(Ordering::Relaxed);
    let limit = st.limit_bytes.load(Ordering::Relaxed);
    let still_over = (wm != 0 && st.usage_bytes.load(Ordering::Relaxed) >= wm)
        || (limit != 0 && st.footprint() > limit);
    if !still_over {
        st.wants_reclaim.store(false, Ordering::Relaxed);
    }
    freed
}

/// Empty (fully central-free) slab pages across all domains: the domain
/// shrinker's reclaimable count.
pub fn reclaimable_pages() -> usize {
    let mut n = 0usize;
    for classes in &DOMAIN_CLASSES {
        for class in classes {
            let g = class.head.lock();
            n += g.frames.counts().1;
        }
    }
    n
}

/// Reclaim up to `target_pages` empty domain pages, spreading across
/// domains so one domain's hoard cannot starve the others' share; with `node`, only
/// pages that lie there.
pub fn reclaim_all_domains(node: Option<usize>, target_pages: usize) -> usize {
    let mut freed = 0usize;
    while freed < target_pages {
        let pass_start = freed;
        for d in 0..N_DOMAINS {
            if freed >= target_pages {
                break;
            }
            freed += reclaim_domain_on(node, DomainId::new(d as u8), target_pages - freed);
        }
        if freed == pass_start {
            break;
        }
    }
    freed
}

/// A subsystem reclaim hook for one domain: free up to `target_pages` of
/// that domain's empty pages, return pages freed. The default is
/// [`reclaim_domain`].
pub type DomainReclaimHook = fn(DomainId, usize) -> usize;

static RECLAIM_HOOK: IrqSafeSpinLock<Option<DomainReclaimHook>> = IrqSafeSpinLock::new(None);

/// Install (or clear, with `None`) the per-domain reclaim hook the
/// background drain runs for claimed domains.
pub fn install_reclaim_hook(hook: Option<DomainReclaimHook>) {
    *RECLAIM_HOOK.lock() = hook;
}

fn reclaim_hook() -> DomainReclaimHook {
    RECLAIM_HOOK.lock().unwrap_or(reclaim_domain)
}

/// Rotating cursor so parallel claimants spread across domains instead of
/// convoying on domain 0.
static CLAIM_CURSOR: AtomicUsize = AtomicUsize::new(0);

/// Claim one over-watermark / over-limit domain for reclaim. Distinct
/// callers get distinct domains (per-domain claim flag), so N CPUs reclaim
/// N domains in parallel. Pair with [`finish_reclaim_claim`].
pub fn claim_reclaim_work() -> Option<DomainId> {
    let start = CLAIM_CURSOR.fetch_add(1, Ordering::Relaxed) % N_DOMAINS;
    for i in 0..N_DOMAINS {
        let d = (start + i) % N_DOMAINS;
        let st = &DOMAINS[d];
        if !st.wants_reclaim.load(Ordering::Relaxed) {
            continue;
        }
        if st
            .reclaim_claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            return Some(DomainId::new(d as u8));
        }
    }
    None
}

/// Release a claim from [`claim_reclaim_work`].
pub fn finish_reclaim_claim(domain: DomainId) {
    state(domain)
        .reclaim_claimed
        .store(false, Ordering::Release);
}

/// Background drain: claim over-watermark domains one at a time and run
/// the reclaim hook for each. Several CPUs may run this concurrently;
/// claims keep them on disjoint domains. Returns pages freed by this
/// caller. Called from the slab maintenance tick.
pub fn drain_over_watermark() -> usize {
    // Refill the atomic reserve first: this maintenance point is
    // the sleepable context a gated allocation that missed the
    // reserve (or a gated prewarm) armed `wants_reclaim` for.
    // Reclaim below keeps the floor.
    refill_atomic_reserve();
    let mut freed = 0usize;
    while freed < DOMAIN_DRAIN_RECLAIM_PAGES {
        let Some(domain) = claim_reclaim_work() else {
            break;
        };
        let budget = DOMAIN_DRAIN_RECLAIM_PAGES - freed;
        let n = (reclaim_hook())(domain, budget);
        freed += n;
        finish_reclaim_claim(domain);
        if n >= budget {
            // Budget exhausted with (possibly) empty pages left:
            // keep the flag armed so the next maintenance tick
            // continues, instead of unmapping the whole hoard in
            // this one.
            state(domain).wants_reclaim.store(true, Ordering::Relaxed);
            break;
        }
        // A domain still over its watermark after reclaiming every empty
        // page has live usage above the soft threshold; nothing more the
        // drain can do until frees arrive, and re-claiming it in this loop
        // would spin. Clear the flag — the next charge crossing (or limit
        // write) re-arms it.
        state(domain).wants_reclaim.store(false, Ordering::Relaxed);
    }
    freed
}

// ── Accounting snapshot ─────────────────────────────────────────────

/// Per-domain footprint/policy snapshot behind sysfs.
#[derive(Copy, Clone, Debug, Default)]
pub struct DomainSlabStats {
    pub domain: u8,
    pub limit_bytes: usize,
    pub watermark_bytes: usize,
    pub usage_bytes: usize,
    pub footprint_bytes: usize,
    pub slab_footprint_bytes: usize,
    pub large_footprint_bytes: usize,
    pub peak_usage_bytes: usize,
    pub live_objects: usize,
    pub large_live: usize,
    /// Slab pages currently held.
    pub pages: usize,
    /// Fully-empty slab pages, reclaimable as they stand.
    pub empty_pages: usize,
    pub allocs: u64,
    pub frees: u64,
    pub cross_domain_frees: u64,
    /// Cross-domain frees queued in the frame-owned ring.
    pub deferred_queued: u64,
    pub deferred_drained: u64,
    /// Ring-full cross-domain frees leaked rather than
    /// direct-written into the owner page (slice 4 prerequisite).
    pub deferred_overflow: u64,
    /// Class bytes leaked by ring overflow; footprint stays pinned.
    pub deferred_leaked_bytes: u64,
    pub deferred_pending: usize,
    pub quota_rejects: u64,
    /// Past-quota driver allocations quarantined in the domain's
    /// `domain_heap` window, charged over the limit. The shared-heap
    /// fallback this replaced is closed: nothing is served from the
    /// shared heap past a driver domain's quota.
    pub quarantine_fallbacks: u64,
    /// Live quarantined bytes, charged in `usage_bytes` over the limit.
    pub quarantine_bytes: usize,
    /// Whether this domain's slab pages are keyed/tagged on this CPU
    /// (a PKS/MTE backend is live and the domain has a key/tag).
    /// False means segregated window pages only.
    pub protected: bool,
    pub reclaim_pages: u64,
}

pub fn stats(domain: DomainId) -> DomainSlabStats {
    let d = usize::from(domain.raw()) % N_DOMAINS;
    let st = &DOMAINS[d];
    let slab_fp = st.slab_footprint_bytes.load(Ordering::Relaxed);
    let large_fp = st.large_footprint_bytes.load(Ordering::Relaxed);
    let mut empty_pages = 0usize;
    for class in &DOMAIN_CLASSES[d] {
        let g = class.head.lock();
        empty_pages += g.frames.counts().1;
    }
    DomainSlabStats {
        domain: d as u8,
        limit_bytes: st.limit_bytes.load(Ordering::Relaxed),
        watermark_bytes: st.watermark_bytes.load(Ordering::Relaxed),
        usage_bytes: st.usage_bytes.load(Ordering::Relaxed),
        footprint_bytes: slab_fp.saturating_add(large_fp),
        slab_footprint_bytes: slab_fp,
        large_footprint_bytes: large_fp,
        peak_usage_bytes: st.peak_usage_bytes.load(Ordering::Relaxed),
        live_objects: st.live_objects.load(Ordering::Relaxed),
        large_live: st.large_live.load(Ordering::Relaxed),
        pages: slab_fp / PAGE_SIZE_USIZE,
        empty_pages,
        allocs: st.allocs.load(Ordering::Relaxed),
        frees: st.frees.load(Ordering::Relaxed),
        cross_domain_frees: st.cross_domain_frees.load(Ordering::Relaxed),
        deferred_queued: st.deferred_queued.load(Ordering::Relaxed),
        deferred_drained: st.deferred_drained.load(Ordering::Relaxed),
        deferred_overflow: st.deferred_overflow.load(Ordering::Relaxed),
        deferred_leaked_bytes: st.deferred_leaked_bytes.load(Ordering::Relaxed),
        deferred_pending: deferred_pending(domain),
        quota_rejects: st.quota_rejects.load(Ordering::Relaxed),
        quarantine_fallbacks: st.quarantine_fallbacks.load(Ordering::Relaxed),
        quarantine_bytes: st.quarantine_bytes.load(Ordering::Relaxed),
        protected: matches!(
            crate::domain_heap::protection_for(domain),
            Some(crate::domain_heap::Protection::Key(_))
        ),
        reclaim_pages: st.reclaim_pages.load(Ordering::Relaxed),
    }
}

/// Total slab footprint across domains, in pages. `frames_held` adds this
/// to the shared heap's count (large domain pages are already counted in
/// the shared large counters).
pub fn slab_pages_held() -> usize {
    DOMAINS
        .iter()
        .map(|st| st.slab_footprint_bytes.load(Ordering::Relaxed) / PAGE_SIZE_USIZE)
        .sum()
}

// ── Kernel smokes ───────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// Segregation + cross-domain free routing + footprint/reclaim accounting.
fn smoke_domain_slab_segregation_and_cross_free() -> TestResult {
    // Idempotent: in a normal boot the modules initcall already ran the
    // transition; this keeps the smoke valid in a harness that runs
    // before it.
    mark_domains_ready();
    if phase() != BootstrapPhase::Ready {
        return TestResult::Fail("bootstrap phase did not reach ready");
    }
    // Lazy pages + tight defaults: an untouched domain holds no pages and
    // starts at the small-machine limit/watermark.
    let untouched = stats(DomainId::DRIVER_4);
    if untouched.limit_bytes != DEFAULT_LIMIT_BYTES
        || untouched.watermark_bytes != DEFAULT_WATERMARK_BYTES
    {
        return TestResult::Fail("tight default limit/watermark not in force");
    }
    let domain = DomainId::DRIVER_2;
    let layout = Layout::from_size_align(64, 16).expect("layout");
    let before = stats(domain);
    let ptr = match alloc_in_domain(layout, domain) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("domain alloc failed"),
    };
    match owner(ptr) {
        Some((d, _)) if d == domain => {}
        _ => return TestResult::Fail("owner() did not recover the allocating domain"),
    }
    let mid = stats(domain);
    if mid.usage_bytes != before.usage_bytes + 64 || mid.live_objects != before.live_objects + 1 {
        return TestResult::Fail("usage/live accounting did not charge the object");
    }
    if mid.footprint_bytes < PAGE_SIZE_USIZE {
        return TestResult::Fail("footprint does not cover a slab page");
    }
    // Free from frame context: routing is by owner, not by current domain.
    // SAFETY: matching layout/domain; freed exactly once.
    unsafe { super::dealloc(ptr, layout) };
    let after = stats(domain);
    if after.usage_bytes != before.usage_bytes || after.live_objects != before.live_objects {
        return TestResult::Fail("cross-domain free did not uncharge the owner");
    }
    if after.cross_domain_frees <= before.cross_domain_frees {
        return TestResult::Fail("cross-domain free was not counted");
    }
    // The cross-domain free queued in the frame-owned ring
    // without touching the owner page; it is pending, not yet
    // on the central list.
    if after.deferred_queued != before.deferred_queued + 1
        || after.deferred_pending != before.deferred_pending + 1
        || after.deferred_overflow != before.deferred_overflow
    {
        return TestResult::Fail("cross-domain free did not defer through the ring");
    }
    // Reclaim drains the ring first, then returns the now-empty
    // page(s); footprint must fall.
    let freed = reclaim_domain(domain, usize::MAX);
    let drained = stats(domain);
    if drained.deferred_pending != before.deferred_pending
        || drained.deferred_drained <= before.deferred_drained
    {
        return TestResult::Fail("reclaim did not drain the deferred ring");
    }
    if freed > 0 && drained.footprint_bytes >= after.footprint_bytes {
        return TestResult::Fail("reclaim did not reduce footprint");
    }
    TestResult::Pass
}

/// Install `limit`/`watermark` as `domain`'s policy regardless of the
/// policy currently in force: clear the watermark first so neither
/// write can be refused for crossing the other. Smoke reset/restore
/// helper — the setters re-arm `wants_reclaim` if the domain is
/// genuinely over the restored policy.
fn install_domain_policy(domain: DomainId, limit: usize, watermark: usize) {
    let _ = set_watermark(domain, 0);
    let _ = set_limit(domain, limit);
    let _ = set_watermark(domain, watermark);
}

/// Quota enforcement: a hard limit rejects, sysfs-style setters validate,
/// and raising the limit admits allocations again.
///
/// The smoke is baseline-relative and self-isolating, because in a
/// `domain_slab`-enabled boot DRIVER_3 may already hold live objects
/// and footprint when it runs (the config-shard shape): it resets the
/// policy to unlimited, pre-grows two central-list blocks, then sets
/// the limit to baseline usage + 128. Pre-growing matters — the limit
/// caps footprint as well as usage, so a bare 128-byte limit refuses
/// the very first allocation whenever it has to grow a fresh 4 KiB
/// slab page, which is exactly how this smoke failed on a clean
/// domain. With two blocks already on the central list the two
/// under-limit allocations reuse them and only the third, over the
/// usage cap, is refused. The saved policy is restored on every exit.
fn smoke_domain_slab_quota_and_watermark() -> TestResult {
    mark_domains_ready();
    let domain = DomainId::DRIVER_3;
    let saved = stats(domain);
    install_domain_policy(domain, 0, 0);
    let _ = reclaim_domain(domain, usize::MAX);
    let result = smoke_domain_slab_quota_and_watermark_inner(domain);
    let _ = reclaim_domain(domain, usize::MAX);
    state(domain).wants_reclaim.store(false, Ordering::Relaxed);
    install_domain_policy(domain, saved.limit_bytes, saved.watermark_bytes);
    result
}

fn smoke_domain_slab_quota_and_watermark_inner(domain: DomainId) -> TestResult {
    let layout = Layout::from_size_align(64, 16).expect("layout");
    if set_watermark(domain, 8192).is_err() || set_limit(domain, 4096).is_ok() {
        return TestResult::Fail("limit below watermark was accepted");
    }
    if set_watermark(domain, 0).is_err() {
        return TestResult::Fail("valid watermark write was refused");
    }
    // Pre-grow two blocks under no limit, then free them: the deferred
    // frees drain onto the central list on the next allocation, so the
    // under-limit pair below never has to grow a page against the cap.
    let pregrow_a = alloc_in_domain(layout, domain);
    let pregrow_b = alloc_in_domain(layout, domain);
    match (pregrow_a, pregrow_b) {
        (Ok(a), Ok(b)) => {
            // SAFETY: matching layouts; each freed once.
            unsafe {
                super::dealloc(a, layout);
                super::dealloc(b, layout);
            }
        }
        (Ok(a), Err(_)) | (Err(_), Ok(a)) => {
            // SAFETY: matching layout; freed exactly once.
            unsafe { super::dealloc(a, layout) };
            return TestResult::Fail("quota pre-grow allocation failed");
        }
        (Err(_), Err(_)) => return TestResult::Fail("quota pre-grow allocation failed"),
    }
    let baseline = stats(domain);
    if set_limit(domain, baseline.usage_bytes + 128).is_err() {
        return TestResult::Fail("valid limit write was refused");
    }
    let a = alloc_in_domain(layout, domain);
    let b = alloc_in_domain(layout, domain);
    let c = alloc_in_domain(layout, domain);
    let (a, b) = match (a, b) {
        (Ok(a), Ok(b)) => (a, b),
        (Ok(a), Err(_)) | (Err(_), Ok(a)) => {
            // SAFETY: matching layout; freed exactly once.
            unsafe { super::dealloc(a, layout) };
            return TestResult::Fail("allocations under the limit were refused");
        }
        (Err(_), Err(_)) => {
            return TestResult::Fail("allocations under the limit were refused");
        }
    };
    if let Ok(c) = c {
        // SAFETY: matching layouts; each freed once.
        unsafe {
            super::dealloc(a, layout);
            super::dealloc(b, layout);
            super::dealloc(c, layout);
        }
        return TestResult::Fail("allocation over the limit was admitted");
    }
    if stats(domain).quota_rejects <= baseline.quota_rejects {
        // SAFETY: matching layouts; each freed once.
        unsafe {
            super::dealloc(a, layout);
            super::dealloc(b, layout);
        }
        return TestResult::Fail("quota reject was not counted");
    }
    // Raising the limit (root via sysfs) admits again.
    if set_limit(domain, 0).is_err() {
        // SAFETY: matching layouts; each freed once.
        unsafe {
            super::dealloc(a, layout);
            super::dealloc(b, layout);
        }
        return TestResult::Fail("clearing the limit was refused");
    }
    match alloc_in_domain(layout, domain) {
        Ok(c) => {
            // SAFETY: matching layouts; each freed once.
            unsafe {
                super::dealloc(a, layout);
                super::dealloc(b, layout);
                super::dealloc(c, layout);
            }
            TestResult::Pass
        }
        Err(_) => {
            // SAFETY: matching layouts; each freed once.
            unsafe {
                super::dealloc(a, layout);
                super::dealloc(b, layout);
            }
            TestResult::Fail("allocation after raising the limit was refused")
        }
    }
}

/// Large domain allocation: domain-owned pages, cross-domain free uncharges.
fn smoke_domain_slab_large() -> TestResult {
    mark_domains_ready();
    let domain = DomainId::DRIVER_2;
    let layout = Layout::from_size_align(8192, 16).expect("layout");
    let before = stats(domain);
    let ptr = match alloc_in_domain(layout, domain) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("large domain alloc failed"),
    };
    let mid = stats(domain);
    if mid.large_live != before.large_live + 1 || mid.usage_bytes < before.usage_bytes + 8192 {
        return TestResult::Fail("large allocation was not charged to the domain");
    }
    // SAFETY: matching layout; freed exactly once, from frame context.
    unsafe { super::dealloc(ptr, layout) };
    let after = stats(domain);
    if after.large_live != before.large_live || after.usage_bytes != before.usage_bytes {
        return TestResult::Fail("large cross-domain free did not uncharge");
    }
    TestResult::Pass
}

/// Parallel reclaim claims hand distinct domains to distinct callers.
///
/// Self-isolating like the quota smoke: both domains' policies are
/// reset before arming and restored afterwards, so a tight limit left
/// by an earlier smoke (or a live `domain_slab` boot) cannot refuse
/// the arming allocations. The background drain (`drain_over_watermark`,
/// on the slab maintenance tick) legitimately races this smoke: it can
/// claim one of the domains, and hold it for as long as its CPU is
/// without a host, or clear one between arming and claiming. So each
/// attempt first disarms both and waits for the drain to let go of
/// them, and a pair it still got into is claimed again, a bounded number
/// of times. A genuinely broken claim path fails: at once when two
/// claims name one domain, after the bound when there are never two.
fn smoke_domain_slab_parallel_reclaim_claims() -> TestResult {
    mark_domains_ready();
    let domains = [DomainId::DRIVER_2, DomainId::DRIVER_3];
    let saved = [stats(domains[0]), stats(domains[1])];
    for domain in domains {
        install_domain_policy(domain, 0, 0);
        let _ = reclaim_domain(domain, usize::MAX);
    }
    let result = smoke_domain_slab_parallel_reclaim_claims_inner(domains);
    for (i, domain) in domains.iter().enumerate() {
        let _ = reclaim_domain(*domain, usize::MAX);
        state(*domain).wants_reclaim.store(false, Ordering::Relaxed);
        install_domain_policy(*domain, saved[i].limit_bytes, saved[i].watermark_bytes);
    }
    result
}

fn smoke_domain_slab_parallel_reclaim_claims_inner(domains: [DomainId; 2]) -> TestResult {
    // Arm two domains over a tiny watermark via a live charge.
    let layout = Layout::from_size_align(64, 16).expect("layout");
    let mut ptrs = [None; 2];
    let mut armed = true;
    for (i, domain) in domains.iter().enumerate() {
        if set_watermark(*domain, 64).is_err() {
            armed = false;
            break;
        }
        match alloc_in_domain(layout, *domain) {
            Ok(p) => ptrs[i] = Some(p),
            Err(_) => {
                armed = false;
                break;
            }
        }
    }
    // How many looks to give the drain to finish a claim: seconds of them.
    const CLAIM_LOOKS: u32 = 1 << 28;
    let mut distinct = false;
    let mut same = false;
    let mut stuck = false;
    if armed {
        // Bounded retry against the background drain (see above):
        // re-arm both domains, then claim a pair. Claims from a
        // failed attempt are finished before the next attempt so the
        // retry can claim the same domains again.
        for _ in 0..1024 {
            for domain in domains {
                state(domain).wants_reclaim.store(false, Ordering::Relaxed);
            }
            let claimed =
                |domain: &DomainId| state(*domain).reclaim_claimed.load(Ordering::Acquire);
            let mut looks = 0;
            while domains.iter().any(claimed) && looks < CLAIM_LOOKS {
                looks += 1;
                core::hint::spin_loop();
            }
            if looks == CLAIM_LOOKS {
                stuck = true;
                break;
            }
            for domain in domains {
                state(domain).wants_reclaim.store(true, Ordering::Relaxed);
            }
            let first = claim_reclaim_work();
            let second = claim_reclaim_work();
            if let (Some(a), Some(b)) = (first, second) {
                distinct = a != b;
                same = a == b;
            }
            if let Some(d) = first {
                finish_reclaim_claim(d);
            }
            if let Some(d) = second {
                finish_reclaim_claim(d);
            }
            if distinct || same {
                break;
            }
        }
    }
    for (i, domain) in domains.iter().enumerate() {
        if let Some(p) = ptrs[i].take() {
            // SAFETY: matching layout; freed exactly once.
            unsafe { super::dealloc(p, layout) };
        }
        let _ = reclaim_domain(*domain, usize::MAX);
    }
    if !armed {
        TestResult::Fail("arming a domain for parallel reclaim failed")
    } else if stuck {
        TestResult::Fail("a domain's reclaim claim was never finished")
    } else if same {
        TestResult::Fail("two reclaim claims were given the same domain")
    } else if distinct {
        TestResult::Pass
    } else {
        TestResult::Fail("parallel reclaim claims were not distinct domains")
    }
}

/// Ring overflow leaks, never direct-writes: fill the deferred ring
/// with cross-domain frees, free one more, and verify the overflow
/// is counted as leaked bytes with accounting settled — the shape
/// slice 4 page keying requires (no foreign write to the owner page).
fn smoke_domain_slab_deferred_overflow_leaks() -> TestResult {
    mark_domains_ready();
    let domain = DomainId::DRIVER_4;
    let layout = Layout::from_size_align(64, 16).expect("layout");
    let _ = reclaim_domain(domain, usize::MAX);
    let before = stats(domain);
    if before.deferred_pending != 0 {
        return TestResult::Fail("deferred ring not empty at smoke start");
    }
    // One more live block than the ring holds.
    let mut ptrs = [None; DEFERRED_CAP + 1];
    for slot in ptrs.iter_mut() {
        match alloc_in_domain(layout, domain) {
            Ok(p) => *slot = Some(p),
            Err(_) => return TestResult::Fail("overflow-smoke alloc failed"),
        }
    }
    // Free all from frame context: DEFERRED_CAP queue, the last leaks.
    for slot in ptrs.iter_mut() {
        if let Some(p) = slot.take() {
            // SAFETY: matching layout; each freed exactly once.
            unsafe { super::dealloc(p, layout) };
        }
    }
    let after = stats(domain);
    if after.deferred_overflow != before.deferred_overflow + 1
        || after.deferred_leaked_bytes != before.deferred_leaked_bytes + 64
        || after.deferred_pending != DEFERRED_CAP
    {
        return TestResult::Fail("ring overflow was not leaked and counted");
    }
    if after.usage_bytes != before.usage_bytes
        || after.live_objects != before.live_objects
        || after.cross_domain_frees != before.cross_domain_frees + (DEFERRED_CAP as u64) + 1
    {
        return TestResult::Fail("overflow leak did not settle accounting");
    }
    // Reclaim drains the queued frees; the leaked block's page stays
    // pinned, so footprint need not return to the baseline.
    let _ = reclaim_domain(domain, usize::MAX);
    if stats(domain).deferred_pending != 0 {
        return TestResult::Fail("reclaim did not drain the filled ring");
    }
    TestResult::Pass
}

/// Past its quota a domain's slab still refuses, and the global
/// allocator quarantines the allocation — small and large — in the
/// domain's own module-heap window, charged over the limit, instead
/// of serving it from the shared heap. Freeing settles the charge.
fn smoke_domain_slab_quota_quarantines_charged() -> TestResult {
    use crate::heap_backend::{HeapBackend, SLAB_BACKEND};

    mark_domains_ready();
    let domain = DomainId::DRIVER_3;
    let saved = stats(domain);
    let was_enabled = enabled();
    install_domain_policy(domain, 0, 0);
    // One byte: refuses every size. Zero would be no limit.
    let limited = set_limit(domain, 1).is_ok();
    let before = stats(domain);
    set_enabled(true);
    let mut verdict = TestResult::Pass;
    let mut expected_charge = 0usize;
    for size in [64usize, 4096, 3 * PAGE_SIZE_USIZE] {
        let layout = Layout::from_size_align(size, 16).expect("layout");
        let need = layout.size().max(layout.align()).max(MIN_BLOCK);
        expected_charge += match class_for(need) {
            Some(c) => class_size(c),
            None => {
                let order = pages_to_order(size.div_ceil(PAGE_SIZE_USIZE)).expect("order");
                (1usize << order) * PAGE_SIZE_USIZE
            }
        };
        // The domain is recorded per CPU, so this one is kept for the scope.
        let (refused, block) = narf_lib::sync::without_interrupts(|| {
            let previous = narf_arch::enter_domain_scope(domain.raw());
            let refused = super::alloc(layout).is_err();
            // SAFETY: a valid layout of nonzero size.
            let block = NonNull::new(unsafe { SLAB_BACKEND.alloc(layout) });
            narf_arch::exit_domain_scope(previous);
            (refused, block)
        });
        let Some(block) = block else {
            verdict = TestResult::Fail("an allocation past the quota was refused");
            break;
        };
        // Quarantined: the domain's module-heap window, not its slab
        // page and not the shared heap.
        let quarantined = crate::domain_heap::owner(block.as_ptr()) == Some(domain)
            && !in_slab_window(block.as_ptr() as usize);
        let mid = stats(domain);
        // SAFETY: from this backend with this layout, freed once.
        unsafe { SLAB_BACKEND.dealloc(block.as_ptr(), layout) };
        let after_free = stats(domain);
        if !refused {
            verdict = TestResult::Fail("the domain's slab ignored its quota");
        } else if !quarantined {
            verdict = TestResult::Fail("a block past the quota is not quarantined");
        } else if mid.usage_bytes != before.usage_bytes + expected_charge
            || mid.quarantine_bytes != before.quarantine_bytes + expected_charge
        {
            verdict = TestResult::Fail("quarantine was not charged over the limit");
        } else if after_free.usage_bytes != before.usage_bytes
            || after_free.quarantine_bytes != before.quarantine_bytes
        {
            verdict = TestResult::Fail("quarantine free did not settle the charge");
        }
        // The next size's charge expectation is cumulative only while
        // its block is live; each block freed above.
        expected_charge = 0;
        if !matches!(verdict, TestResult::Pass) {
            break;
        }
    }
    let after = stats(domain);
    set_enabled(was_enabled);
    install_domain_policy(domain, saved.limit_bytes, saved.watermark_bytes);
    if !limited {
        return TestResult::Fail("valid limit write was refused");
    }
    if matches!(verdict, TestResult::Pass)
        && (after.quarantine_fallbacks < before.quarantine_fallbacks + 3
            || after.large_live > before.large_live
            || after.live_objects != before.live_objects)
    {
        return TestResult::Fail("quarantines were not counted, or charged as slab");
    }
    verdict
}

/// Domain slab pages live in the keyed window: a small and a large
/// allocation are window VAs owned by the domain, with a frame
/// behind them, and where a backend is live the leaf/tag carries
/// the domain's key — the property the shared direct-map pages did
/// not have.
fn smoke_domain_slab_pages_are_keyed() -> TestResult {
    mark_domains_ready();
    let domain = DomainId::DRIVER_2;
    let saved = stats(domain);
    install_domain_policy(domain, 0, 0);
    let mut verdict = TestResult::Pass;
    for size in [64usize, 3 * PAGE_SIZE_USIZE] {
        let layout = Layout::from_size_align(size, 16).expect("layout");
        let ptr = match alloc_in_domain(layout, domain) {
            Ok(p) => p,
            Err(_) => {
                verdict = TestResult::Fail("domain alloc failed");
                break;
            }
        };
        if !in_slab_window(ptr.as_ptr() as usize) {
            verdict = TestResult::Fail("domain block is not in the slab window");
        } else if phys_of(ptr).is_none() {
            verdict = TestResult::Fail("domain block has no frame behind its window VA");
        } else if size <= 4096 && owner(ptr).map(|(d, _)| d) != Some(domain) {
            verdict = TestResult::Fail("owner() did not recover the allocating domain");
        } else if stats(domain).protected {
            #[cfg(target_arch = "x86_64")]
            {
                let root = crate::bpf_text::kernel_root_for_mapping();
                // SAFETY: recorded live kernel root; read-only walk.
                let flags = root.and_then(|root| unsafe {
                    crate::paging::flags_at(root, crate::VirtAddr::new(ptr.as_ptr() as u64))
                });
                if flags.map(|f| f.pk_of()) != Some(domain.raw()) {
                    verdict = TestResult::Fail("slab page leaf does not carry the domain key");
                }
            }
            #[cfg(target_arch = "aarch64")]
            {
                let want = crate::module_text::domain_tag_of(domain);
                if want != Some(narf_arch::aarch64::mte::tag_of(ptr.as_ptr() as u64)) {
                    verdict = TestResult::Fail("slab block pointer does not carry the domain tag");
                }
            }
        }
        // SAFETY: matching layout; freed exactly once.
        unsafe { super::dealloc(ptr, layout) };
        if !matches!(verdict, TestResult::Pass) {
            break;
        }
    }
    let _ = reclaim_domain(domain, usize::MAX);
    install_domain_policy(domain, saved.limit_bytes, saved.watermark_bytes);
    verdict
}

/// What a system call allocates is the shared heap's, small and large, and no
/// quota is asked: the domain that user tasks run in has no slab of its own.
fn smoke_domain_slab_user_tasks_use_the_shared_heap() -> TestResult {
    mark_domains_ready();
    let domain = DomainId::USERSPACE_K;
    let saved = stats(domain);
    let was_enabled = enabled();
    install_domain_policy(domain, 0, 0);
    // One byte: a quota that was asked would refuse every size.
    let limited = set_limit(domain, 1).is_ok();
    let before = stats(domain);
    set_enabled(true);
    let mut verdict = TestResult::Pass;
    for size in [64usize, 4096, 66 * PAGE_SIZE_USIZE] {
        let layout = Layout::from_size_align(size, 16).expect("layout");
        // The domain is recorded per CPU, so this one is kept for the scope.
        let block = narf_lib::sync::without_interrupts(|| {
            let previous = narf_arch::enter_domain_scope(domain.raw());
            let block = super::alloc(layout);
            narf_arch::exit_domain_scope(previous);
            block
        });
        let Ok(block) = block else {
            verdict = TestResult::Fail("a user task's allocation was refused");
            break;
        };
        let own =
            class_for(size).is_some() && owner(block).is_some_and(|(owner, _)| owner == domain);
        // SAFETY: from this allocator with this layout, freed once.
        unsafe { super::dealloc(block, layout) };
        if own {
            verdict = TestResult::Fail("a user task's block is not the shared heap's");
        }
    }
    let after = stats(domain);
    set_enabled(was_enabled);
    install_domain_policy(domain, saved.limit_bytes, saved.watermark_bytes);
    if !limited {
        return TestResult::Fail("valid limit write was refused");
    }
    if matches!(verdict, TestResult::Pass)
        && (after.allocs != before.allocs || after.quota_rejects != before.quota_rejects)
    {
        return TestResult::Fail("a user task's allocation was counted in its domain");
    }
    verdict
}

kernel_test_in!(
    "memory/slab/domain",
    smoke_domain_slab_user_tasks_use_the_shared_heap
);
kernel_test_in!(
    "memory/slab/domain",
    smoke_domain_slab_quota_quarantines_charged
);
kernel_test_in!("memory/slab/domain", smoke_domain_slab_pages_are_keyed);
kernel_test_in!(
    "memory/slab/domain",
    smoke_domain_slab_segregation_and_cross_free
);
kernel_test_in!(
    "memory/slab/domain",
    smoke_domain_slab_deferred_overflow_leaks
);
kernel_test_in!("memory/slab/domain", smoke_domain_slab_quota_and_watermark);
kernel_test_in!("memory/slab/domain", smoke_domain_slab_large);
/// Inline domain reclaim is bounded and gated: under a spinlock it
/// must not unmap anything (the unmap takes `pt_lock`), it flags the
/// domain for the background drain, and the inline bound is one
/// detach batch — never the old unbounded `usize::MAX`.
fn smoke_domain_inline_reclaim_bounded_and_gated() -> TestResult {
    if DOMAIN_INLINE_RECLAIM_PAGES == 0 || DOMAIN_INLINE_RECLAIM_PAGES > 64 {
        return TestResult::Fail("inline domain reclaim bound is not one batch");
    }
    let domain = DomainId::DRIVER_4;
    // A maintenance tick on another CPU can consume the live domain's
    // request before this test reads it. Observe a private flag instead
    // and leave concurrent requests on the real domain untouched.
    let requested = AtomicBool::new(false);
    let before = inline_reclaim_deferred();
    let lock = IrqSafeSpinLock::new(());
    let freed = {
        let _guard = lock.lock();
        inline_reclaim_with_flag(domain, &requested)
    };
    let wanted = requested.load(Ordering::Relaxed);
    if freed != 0 {
        return TestResult::Fail("inline domain reclaim ran under a spinlock");
    }
    if inline_reclaim_deferred() <= before {
        return TestResult::Fail("gated inline domain reclaim was not counted");
    }
    if !wanted {
        return TestResult::Fail("gated inline reclaim did not flag background drain");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/slab/domain",
    smoke_domain_inline_reclaim_bounded_and_gated
);
kernel_test_in!(
    "memory/slab/domain",
    smoke_domain_slab_parallel_reclaim_claims
);

/// A gated (spinlock-held) allocation in a cold domain scope pops
/// the pre-grown reserve instead of failing on a grow it may not
/// perform — the 32-byte DRIVER_1 panic at first task spawn
/// (musl-demo/net, main ec7f5af9). The reserve is armed explicitly
/// so the smoke does not depend on boot having enabled it.
fn smoke_domain_atomic_reserve_serves_gated_alloc() -> TestResult {
    mark_domains_ready();
    let was_enabled = enabled();
    set_enabled(true);
    prewarm_atomic_reserve();
    let domain = DomainId::DRIVER_1;
    let layout = Layout::from_size_align(32, 8).expect("layout");
    let lock = IrqSafeSpinLock::new(());
    let ptr = {
        let _guard = lock.lock();
        alloc_in_domain(layout, domain)
    };
    set_enabled(was_enabled);
    let ptr = match ptr {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("gated domain allocation missed the reserve"),
    };
    let owned = owner(ptr).map(|(d, _)| d) == Some(domain);
    // SAFETY: matching layout; freed exactly once.
    unsafe { super::dealloc(ptr, layout) };
    if !owned {
        return TestResult::Fail("reserve block is not owned by the domain");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/slab/domain",
    smoke_domain_atomic_reserve_serves_gated_alloc
);

/// Regression: a domain's allocation under a lock looked at its class lock
/// once, and failed when another CPU had it at that moment.
fn smoke_domain_atomic_alloc_waits_for_a_class_held_elsewhere() -> TestResult {
    use crate::alloc_lock::tests::{got_by_waiting, may_wait, ASK_AGAIN, REFUSED};
    const DOMAIN: DomainId = DomainId::DRIVER_1;
    const SIZE: usize = 32;
    fn ask(_: u64) -> u64 {
        if !may_wait() {
            return ASK_AGAIN;
        }
        let layout = Layout::from_size_align(SIZE, 8).expect("layout");
        try_alloc_atomic(layout, DOMAIN).map_or(REFUSED, |ptr| ptr.as_ptr() as u64)
    }
    mark_domains_ready();
    let was_enabled = enabled();
    set_enabled(true);
    prewarm_atomic_reserve();
    let class = &DOMAIN_CLASSES[usize::from(DOMAIN.raw())][class_for(SIZE).expect("class")];
    let got = got_by_waiting(|| class.head.lock(), ask, 0);
    set_enabled(was_enabled);
    match got {
        Ok(ptr) => {
            let ptr = NonNull::new(ptr as *mut u8).expect("REFUSED is null");
            // SAFETY: `ask` allocated it with this layout and gave it to us.
            unsafe { super::dealloc(ptr, Layout::from_size_align(SIZE, 8).expect("layout")) };
            TestResult::Pass
        }
        Err(result) => result,
    }
}
kernel_test_in!(
    "memory/slab/domain",
    smoke_domain_atomic_alloc_waits_for_a_class_held_elsewhere
);

/// The word-wise VA claim scan agrees with a bit-by-bit first fit,
/// across word edges and a ragged window end, and claim/release
/// round-trips through the word-wise bit writer.
fn smoke_domain_slab_va_claim_word_scan() -> TestResult {
    // Deterministic pseudo-random claimed sets at several densities.
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for total in [1usize, 63, 64, 65, 130, 256, 300] {
        for density in 0..3 {
            let mut used = [0u64; 5];
            for word in &mut used {
                *word = match density {
                    0 => next() & next() & next(),
                    1 => next(),
                    _ => next() | next(),
                };
            }
            for n in [1usize, 2, 17, 64, 65, 129, 300] {
                let brute = (0..=total.saturating_sub(n)).find(|&start| {
                    n <= total && (start..start + n).all(|i| used[i / 64] & (1u64 << (i % 64)) == 0)
                });
                if find_clear_run(&used, total, n) != brute {
                    return TestResult::Fail("find_clear_run disagrees with first fit");
                }
            }
        }
    }
    // Claim then release a run crossing a word edge restores the set.
    let mut used = [0u64; 4];
    write_va_bits(&mut used, true, 60, 130);
    if find_clear_run(&used, 256, 60) != Some(0)
        || find_clear_run(&used, 256, 61) != Some(190)
        || find_clear_run(&used, 256, 67).is_some()
    {
        return TestResult::Fail("write_va_bits claimed the wrong run");
    }
    write_va_bits(&mut used, false, 60, 130);
    if used != [0; 4] {
        return TestResult::Fail("write_va_bits did not release the run");
    }
    TestResult::Pass
}
kernel_test_in!("memory/slab/domain", smoke_domain_slab_va_claim_word_scan);
