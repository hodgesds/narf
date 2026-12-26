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
//!     #4165 lean), never shared between domains. Pages are NOT yet
//!     PKS-keyed / MTE-tagged and the FRAME key stays open — that is
//!     slice 4. What slice 2 buys is segregation, accounting, quotas and
//!     the free-routing machinery slice 4 needs.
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
//!     path touches the owner page — the prerequisite slice 4 page
//!     keying required. A leaked block is never reused and its page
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
//!     For a driver the global allocator then takes the memory from the
//!     shared heap, uncharged and counted in `shared_fallbacks`
//!     ([`alloc_past_quota`]): a null there is a kernel panic, and what runs
//!     in a driver's scope includes the kernel's own code that the driver
//!     called. `watermark_bytes` is the soft threshold that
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
//!   * Small-machine footprint budget: domain pages are lazy (nothing is
//!     preallocated per domain; an unused domain costs only its static
//!     accounting), empty pages are reclaimed on watermark drain, quota
//!     pressure and shrink, and the defaults are tight — 2 MiB limit /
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

use super::central;
use super::{
    canary_arm, canary_clear_fresh, canary_matches, canary_on_alloc, canary_set_fresh, canary_word,
    class_for, class_size, pages_to_order, CentralList, FreeBlock, SlabError, MIN_BLOCK, N_CLASSES,
    PAGE_SIZE_USIZE,
};
use crate::frame::{alloc_frame, alloc_pages_on, current_cpu_node, free_pages, PhysFrame};

/// Protection domains are a 4-bit hardware budget (PKS keys / MTE tags).
pub const N_DOMAINS: usize = 16;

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
    head: IrqSafeSpinLock<CentralList>,
    grown: AtomicUsize,
    central_free: AtomicUsize,
}

impl DomainClass {
    const fn new() -> Self {
        Self {
            head: IrqSafeSpinLock::new(CentralList::new()),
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

static DEFERRED: [IrqSafeSpinLock<DeferredRing>; N_DOMAINS] =
    [const { IrqSafeSpinLock::new(DeferredRing::new()) }; N_DOMAINS];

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
    for entry in &batch[..n] {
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
    shared_fallbacks: AtomicU64,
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
/// their own pages. What [`alloc_past_quota`] serves is not in it.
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
            shared_fallbacks: AtomicU64::new(0),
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
            if attempt == 0 && reclaim_all_domains(usize::MAX) > 0 {
                continue;
            }
            st.quota_rejects.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if attempt == 0 && reclaim_domain(domain, usize::MAX) > 0 {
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
    // of stranding pages until reclaim.
    let _ = drain_deferred(domain);
    let need = layout.size().max(layout.align()).max(MIN_BLOCK);
    match class_for(need) {
        Some(c) => alloc_class(domain, c),
        None => alloc_large(domain, layout),
    }
}

/// What the global allocator does when [`super::alloc`] refused `layout`: in
/// the scope of a driver, whose own slab is at its limit, serve it from the
/// shared heap instead, where the block is freed like any other. The limit
/// still bounds the driver's own pages. The other domains (KEYS, BPF) are kept
/// to their quota, and before the domains are ready the refusal stands too.
pub(crate) fn alloc_past_quota(
    layout: Layout,
    refusal: SlabError,
) -> Result<NonNull<u8>, SlabError> {
    let domain = narf_lib::assert::current_domain();
    if refusal != SlabError::NoMemory || !is_driver(domain) || phase() != BootstrapPhase::Ready {
        return Err(refusal);
    }
    let block = super::alloc_shared(layout)?;
    state(domain)
        .shared_fallbacks
        .fetch_add(1, Ordering::Relaxed);
    Ok(block)
}

fn is_driver(domain: DomainId) -> bool {
    (DomainId::DRIVER_0..=DomainId::DRIVER_4).contains(&domain)
}

fn alloc_class(domain: DomainId, c: usize) -> Result<NonNull<u8>, SlabError> {
    let d = usize::from(domain.raw()) % N_DOMAINS;
    let class = &DOMAIN_CLASSES[d][c];
    let block = class_size(c);
    if !charge_usage(domain, block) {
        // Live objects cannot be reclaimed, so do not try on every refusal;
        // the background drain sheds the empty pages.
        state(domain).wants_reclaim.store(true, Ordering::Relaxed);
        return Err(SlabError::NoMemory);
    }
    // Fast path: pop from the domain's central list. The lock is per
    // (domain, class), so domains never contend with each other.
    {
        let mut g = class.head.lock();
        // SAFETY: the class lock covers the tracked central list.
        if let Some(head) = unsafe { g.front() } {
            // SAFETY: `head` is the live central queue head under the lock;
            // `pop_front` re-verifies its canary.
            let blk = unsafe { g.pop_front() }.expect("head present");
            debug_assert!(core::ptr::eq(blk.as_ptr(), head.as_ptr()));
            // SAFETY: just popped; sole reference.
            unsafe { canary_on_alloc(blk, c) };
            class.central_free.fetch_sub(1, Ordering::Relaxed);
            drop(g);
            let st = state(domain);
            st.live_objects.fetch_add(1, Ordering::Relaxed);
            st.allocs.fetch_add(1, Ordering::Relaxed);
            return Ok(blk.cast());
        }
    }
    // Grow: reserve footprint, pull a frame with no lock held (the buddy
    // can re-enter the allocator), then carve it into this domain's class.
    if !charge_slab_page(domain) {
        uncharge_usage(domain, block);
        return Err(SlabError::NoMemory);
    }
    let frame: PhysFrame = match alloc_frame() {
        Ok(f) => f,
        Err(e) => {
            state(domain)
                .slab_footprint_bytes
                .fetch_sub(PAGE_SIZE_USIZE, Ordering::Relaxed);
            uncharge_global(PAGE_SIZE_USIZE);
            uncharge_usage(domain, block);
            return Err(SlabError::from(e));
        }
    };
    let base = frame.start_address().kernel_mut_ptr::<u8>();
    if !central::frame_tracked(base as usize) {
        // A domain page without a PFN record could never be routed home on
        // a cross-domain free. Refuse it rather than leak it into the
        // shared slab's accounting.
        crate::frame::free_frame(frame);
        state(domain)
            .slab_footprint_bytes
            .fetch_sub(PAGE_SIZE_USIZE, Ordering::Relaxed);
        uncharge_global(PAGE_SIZE_USIZE);
        uncharge_usage(domain, block);
        return Err(SlabError::NoMemory);
    }
    let n_blocks = PAGE_SIZE_USIZE / block;
    // SAFETY: `base..base+PAGE_SIZE_USIZE` is a fresh frame exclusively
    // owned by this grow, reached through the kernel mapping.
    let ret = unsafe {
        let mut g = class.head.lock();
        let registered = g.frames.register_domain(base as usize, d, c);
        debug_assert!(registered, "tracked frame refused registration");
        for i in 0..(n_blocks - 1) {
            let blk = NonNull::new_unchecked(base.add(i * block) as *mut FreeBlock);
            canary_set_fresh(blk);
            // SAFETY: freshly carved, exclusively owned, registered above.
            g.push_back(blk);
        }
        class
            .central_free
            .fetch_add(n_blocks - 1, Ordering::Relaxed);
        class.grown.fetch_add(n_blocks, Ordering::Relaxed);
        drop(g);
        let ret = NonNull::new_unchecked(base.add((n_blocks - 1) * block) as *mut FreeBlock);
        canary_clear_fresh(ret);
        ret
    };
    let st = state(domain);
    st.live_objects.fetch_add(1, Ordering::Relaxed);
    st.allocs.fetch_add(1, Ordering::Relaxed);
    Ok(ret.cast())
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
    base: usize,
    domain: u8,
    pages: usize,
}

static LARGE_ENTRIES: IrqSafeSpinLock<[LargeEntry; LARGE_REGISTRY]> = IrqSafeSpinLock::new(
    [LargeEntry {
        base: 0,
        domain: 0,
        pages: 0,
    }; LARGE_REGISTRY],
);

fn alloc_large(domain: DomainId, layout: Layout) -> Result<NonNull<u8>, SlabError> {
    let n_pages = layout.size().div_ceil(PAGE_SIZE_USIZE);
    if n_pages == 0 {
        return Err(SlabError::LayoutUnsupported);
    }
    // Larger than any buddy block: not from here, but the shared heap has
    // scattered pages for it.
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
        let _ = reclaim_domain(domain, usize::MAX);
        if st.footprint().saturating_add(bytes) > limit {
            uncharge_usage(domain, bytes);
            st.quota_rejects.fetch_add(1, Ordering::Relaxed);
            return Err(SlabError::NoMemory);
        }
    }
    if !charge_global(bytes) {
        let _ = reclaim_all_domains(usize::MAX);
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
    let base = frame.start_address().kernel_mut_ptr::<u8>();
    {
        let mut entries = LARGE_ENTRIES.lock();
        match entries.iter_mut().find(|e| e.base == 0) {
            Some(slot) => {
                *slot = LargeEntry {
                    base: base as usize,
                    domain: domain.raw(),
                    pages: 1usize << order,
                };
            }
            None => {
                drop(entries);
                free_pages(frame, order);
                st.large_footprint_bytes.fetch_sub(bytes, Ordering::Relaxed);
                uncharge_global(bytes);
                uncharge_usage(domain, bytes);
                return Err(SlabError::NoMemory);
            }
        }
    }
    super::note_large_alloc(order);
    st.large_live.fetch_add(1, Ordering::Relaxed);
    st.live_objects.fetch_add(1, Ordering::Relaxed);
    st.allocs.fetch_add(1, Ordering::Relaxed);
    // SAFETY: page-aligned frame start through the kernel mapping.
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
    let phys = crate::PhysAddr::from_kernel_ptr(ptr.as_ptr());
    free_pages(PhysFrame::new(phys), order);
    super::note_large_free(order);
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
            let want = (target_pages - freed).min(frames.len());
            let detached = {
                let mut g = class.head.lock();
                // SAFETY: class lock held; detached frames are consumed
                // exactly once below, after unlocking.
                let (n, _examined) = unsafe {
                    g.frames
                        .detach(d, c, &mut frames[..want], super::SLAB_RECLAIM_SCAN_BLOCKS)
                };
                if n > 0 {
                    class
                        .central_free
                        .fetch_sub(n * n_blocks, Ordering::Relaxed);
                    class.grown.fetch_sub(n * n_blocks, Ordering::Relaxed);
                }
                n
            };
            if detached == 0 {
                break;
            }
            // SAFETY: exactly the detached prefix, once, no class lock held.
            unsafe { super::free_detached_slab_frames(&frames[..detached]) };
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
/// domains so one domain's hoard cannot starve the others' share.
pub fn reclaim_all_domains(target_pages: usize) -> usize {
    let mut freed = 0usize;
    while freed < target_pages {
        let pass_start = freed;
        for d in 0..N_DOMAINS {
            if freed >= target_pages {
                break;
            }
            freed += reclaim_domain(DomainId::new(d as u8), target_pages - freed);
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
    let mut freed = 0usize;
    while let Some(domain) = claim_reclaim_work() {
        freed += (reclaim_hook())(domain, usize::MAX);
        finish_reclaim_claim(domain);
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
    /// Allocations served from the shared heap because the domain's own slab
    /// refused them.
    pub shared_fallbacks: u64,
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
        shared_fallbacks: st.shared_fallbacks.load(Ordering::Relaxed),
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

/// Past its quota a domain's slab still refuses, but the global allocator
/// serves the allocation, small and large, from the shared heap, and the block
/// goes back there.
fn smoke_domain_slab_quota_falls_back_to_shared_heap() -> TestResult {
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
    for size in [64usize, 4096, 3 * PAGE_SIZE_USIZE] {
        let layout = Layout::from_size_align(size, 16).expect("layout");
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
        // A large block has no slab frame; `large_live` below answers for it.
        let own =
            class_for(size).is_some() && owner(block).is_some_and(|(owner, _)| owner == domain);
        // SAFETY: from this backend with this layout, freed once.
        unsafe { SLAB_BACKEND.dealloc(block.as_ptr(), layout) };
        if !refused {
            verdict = TestResult::Fail("the domain's slab ignored its quota");
        } else if own {
            verdict = TestResult::Fail("a block past the quota is the domain's");
        }
    }
    let after = stats(domain);
    set_enabled(was_enabled);
    install_domain_policy(domain, saved.limit_bytes, saved.watermark_bytes);
    if !limited {
        return TestResult::Fail("valid limit write was refused");
    }
    if matches!(verdict, TestResult::Pass)
        && (after.shared_fallbacks < before.shared_fallbacks + 3
            || after.large_live > before.large_live)
    {
        return TestResult::Fail("fallbacks were not counted, or charged to the domain");
    }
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
    smoke_domain_slab_quota_falls_back_to_shared_heap
);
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
kernel_test_in!(
    "memory/slab/domain",
    smoke_domain_slab_parallel_reclaim_claims
);
