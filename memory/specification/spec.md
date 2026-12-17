# memory — Specification

> Status: **v1.0** (Stage 2 design lock). v0.2 covered PKS/MTE
> asymmetry + PKRS save/restore; v1.0 locks the domain
> multiplexing policy, the Folio API as the canonical
> multi-page abstraction, per-CPU slab magazines, and the
> kernel ASLR posture.

## 1. Purpose & scope

**Owns:** Physical frame allocator (buddy), virtual-memory mappings,
page-table manipulation, slab-style kernel allocator, **domain manager**:
tagging regions with PKS keys (x86_64) / MTE tags (aarch64), switching
the active domain key-rights via the Frame.

**Does NOT own:** Which subsystem gets which domain (policy lives in
`security-model/` + `drivers/`), trap handling on domain faults (`frame/`).

## 2. Assumptions

- `boot/` gave us a memory map with usable regions + reserved regions.
- `arch/` provides MMU and cache ops.
- `frame/` will call `enter_domain` on our behalf.

## 3. Public interface

Kernel `ioremap::MmioAttrs::WriteCombining` selects PAT WC on x86_64 and
MAIR Normal-NC on aarch64. Prefetchable PCI BARs and adopted framebuffers
use this same type as their user WC aliases; aarch64 never substitutes WB
for a prefetchable device window. Register mappings keep Device attributes.
Known System RAM in any kernel I/O window retains WB on each leaf, matching
its direct map even when a firmware framebuffer requested WC. The cache
conservatively records the requested type for interval conflict checks.
Kernel ioremap claims include the page-rounded physical interval and requested
attributes. Identical ready mappings reuse their VA; an identical pending
install/teardown returns `Busy`. Any overlapping differently typed claim,
including an in-progress installation, returns `AttributeConflict` before
page-table writes. Claims remain reserved while page-table allocation,
rollback and TLB shootdowns run with the cache lock released. Failure releases
the pending claim only after installed leaves are removed; uncertain rollback
retains the claim and virtual range. ARM rollback and teardown clear actual
PTEs before releasing their claims, as on x86_64.
The x86_64 ioremap window reserves 32 GiB so large resizable PCI BARs fit;
the following 2 GiB remains the frame-backed valloc heap. Aligned 2 MiB
non-RAM spans use large leaves, while unaligned spans and any span intersecting
known System RAM use 4 KiB leaves. This keeps the WC-to-WB RAM clamp exact.

**Guarded kernel stacks (`kstack`, Linux `CONFIG_VMAP_STACK`).** Every kernel
task stack (and each aarch64 CPU's overflow stack) is a `KernelStack`: zeroed
order-0 frames mapped virtually contiguous in top-level slot
`KSTACK_L0_SLOT` (279), reserved with the other shared kernel slots by
`bpf_text::reserve_kernel_slots` and randomized at 2 MiB granularity by
`kstack::randomize_window` before the first stack exists.

```rust
pub const KSTACK_L0_SLOT: usize;          // 279
pub const KSTACK_SHIFT: u32;              // 17
pub const KSTACK_MAX_BYTES: usize;        // 128 KiB = 1 << KSTACK_SHIFT
pub const KSTACK_SLOT_BYTES: u64;         // 256 KiB per stack
pub struct KernelStack;                   // Send + Sync; Deref<[u8]>; Drop unmaps
impl KernelStack {
    pub const fn empty() -> Self;         // len 0, drop is a no-op
    pub fn alloc(len: usize) -> Result<Self, KstackError>; // 0 < len ≤ 128 KiB
    pub fn base(&self) -> u64; pub fn top(&self) -> u64; pub fn len(&self) -> usize;
}
pub struct GuardHit { pub stack_base: u64, pub stack_top: u64 }
pub fn guard_hit(addr: u64) -> Option<GuardHit>;      // lock-free, fault path
pub fn stack_containing(addr: u64) -> Option<(u64, u64)>;
pub fn area_contains(addr: u64) -> bool;
pub fn randomize_window();
```

Each stack occupies the bottom of its 256 KiB-aligned slot; slot 0 is never
allocated. Leaves use `valloc`'s flags (RW, NX, non-global, protection key 0).
`guard_hit` attributes an unmapped address to the stack in the next slot up —
the one whose overflow reaches it — and is what #PF/#DF (x86_64) and the
bad-stack entry (aarch64) consult.

```rust
pub struct PhysFrame;     // owned 4 KiB physical frame (base page)
pub struct VirtAddr(u64);
pub struct DomainId(u8);  // 0..16

pub struct ReclaimTicket {
    pub node: usize,
    pub sequence: u32,
}

pub enum FrameAllocError {
    Exhausted,
    /// User backing was refused before consuming the protected kernel reserve;
    /// the ticket identifies the exact kswapd request that must finish first.
    ReservePressure(ReclaimTicket),
    Uninitialised,
    NotSupported,
    AuthorityRevoked,
}

/// Reserved domain IDs. Authoritative assignment table is in
/// `security-model/specification/spec.md` §4.1; the constants below
/// are the code-side mirror. Any spec referencing one of these
/// constants links to the table for rationale.
impl DomainId {
    pub const FRAME:       DomainId = DomainId(0);
    pub const CAPS:        DomainId = DomainId(1);
    pub const MEMORY_MGR:  DomainId = DomainId(2);
    pub const SCHED:       DomainId = DomainId(3);
    pub const IPC:         DomainId = DomainId(4);
    pub const TRACER:      DomainId = DomainId(5);
    pub const KEYS:        DomainId = DomainId(6);
    pub const OBSERVE:     DomainId = DomainId(7);
    pub const USERSPACE_K: DomainId = DomainId(8);
    /// Driver slots 9..14, allocated by the driver framework.
    pub const fn driver(slot: u8) -> DomainId {
        assert!(slot < 6);
        DomainId(9 + slot)
    }
    pub const SCRATCH:     DomainId = DomainId(15);
}

/// A `Folio` is NARF's multi-page allocation unit, borrowed in spirit
/// from Linux's folio API (5.15+). One `Folio` owns `2^order` contiguous
/// frames and carries a single metadata header — far cheaper than
/// tracking per-frame state for large allocations, and the natural
/// currency for a future `filesystem/` page cache.
pub struct Folio { order: u8, head: PhysFrame }
pub struct PageSize(usize);   // base = 4 KiB; see §5 per-arch table

pub fn alloc_frame() -> Option<PhysFrame>;
/// (feature `cgroup`) Charge a just-allocated page-cache/shmem block to the
/// current task's memory cgroup; uncharged by its final free.
pub fn frame::charge_frame_to_current(frame: PhysFrame, order: u8) -> Result<(), FrameAllocError>;
/// Move a migrating page's memory-cgroup charge to its destination.
pub fn frame::transfer_frame_memcg(old: PhysAddr, new: PhysAddr);
/// (feature `cgroup`) Per-page charge seam installed by the cgroupfs memory
/// controller: charge(pid, bytes, force) -> Result<MemcgId, MemcgId>,
/// uncharge(MemcgId, bytes), memcg OOM(MemcgId, pid) run by the OOM reaper.
pub fn install_page_charge_hooks(
    charge: fn(u64, u64, bool) -> Result<MemcgId, MemcgId>,
    uncharge: fn(MemcgId, u64),
    oom: fn(MemcgId, u64) -> bool,
);
pub fn alloc_folio(order: u8) -> Option<Folio>;     // 2^order base frames
/// Contiguous kernel block with every byte at or below `limit_phys`
/// (inclusive), searched across all online nodes — the frame half of
/// Linux `dma_set_coherent_mask` (32-bit masks: `0xffff_ffff`). No
/// fitting block (incl. a limit below managed RAM) is `Exhausted`, never
/// a frame above the limit. Free with `free_pages`.
pub fn alloc_pages_below(order: u8, limit_phys: u64) -> Result<PhysFrame, FrameAllocError>;
/// Address zones of the buddy allocator (Linux `ZONE_DMA32` / `ZONE_NORMAL`,
/// `include/linux/mmzone.h:862-875`): a frame's zone is a property of its
/// address — `Dma32` below 4 GiB, `Normal` at or above it — never stored
/// state. Buddy blocks are aligned to their size and 4 GiB is a multiple of
/// every block size, so no block straddles the boundary. `HugePage` stays the
/// separate boot-reserved pool, not a zone. Per-node free lists and per-CPU
/// frame caches are split per zone, so a Normal caller can never be handed a
/// cached Dma32 frame. While the early-phys ceiling is in force (direct map
/// not yet covering high RAM), a Normal request is served from Dma32, as
/// before zoning existed; once the ceiling lifts, Normal serves from Normal.
/// The DEFAULT zone for ordinary allocation is `Normal` only on machines
/// with RAM above 4 GiB; on machines without any (all RAM below 4 GiB) the
/// Normal zone is empty by construction, so the default is `Dma32` there
/// (and while the ceiling is in force) — otherwise every default allocation
/// fails on such machines. An explicit `Normal` request stays strict and is
/// never remapped to Dma32 by the caller-facing API.
pub enum Zone { Dma32, Normal }
/// Allocate `2^order` contiguous frames from `zone`. The Dma32 zone is
/// reserved for DMA-constrained callers; an explicit `Normal` request must
/// never take Dma32 frames. Retries (slab reclaim, cache drain, compaction)
/// stay within the requested zone. Fails fast when the zone is exhausted
/// (Linux `__alloc_pages` behaviour); no cross-zone fallback.
pub fn alloc_pages_zoned(zone: Zone, order: u8) -> Result<PhysFrame, FrameAllocError>;
/// `alloc_pages_zoned(default_zone(), order)`: `Normal` when the machine has
/// RAM above 4 GiB (or while the early-phys ceiling is in force, `Dma32` —
/// see `Zone` above), else `Dma32`.
pub fn alloc_pages(order: u8) -> Result<PhysFrame, FrameAllocError>;
/// `alloc_pages_zoned` on one NUMA node (cross-node fallback only when the
/// node cannot supply the zone at all).
pub fn alloc_pages_on_zoned(node: usize, zone: Zone, order: u8) -> Result<PhysFrame, FrameAllocError>;
/// Per-zone free-memory watermarks (Linux `struct zone._watermark[]`,
/// `include/linux/mmzone.h:959`): each zone sizes its own min/low/high
/// from its own total RAM with the existing scale machinery
/// (`min = clamp(4·√total, floor, ceil)`, low/high derived by band).
/// `reserve_permits` is zone-aware (the requested zone's band, mapped
/// through the early-phys ceiling); per-zone checks drive kswapd
/// wakeups. A Normal allocation is refused once granting it would leave
/// Normal free at or below `min + reserve` (Linux `lowmem_reserve`,
/// `mm/page_alloc.c:3653,3715`); Dma32 allocations may consume the
/// reserve. A masked allocation that could be served from Normal skips
/// the Dma32 leg once it would breach `min(Dma32) + reserve`, and takes
/// Normal instead. Reserve = max(64 MiB, Dma32_pages/256) — Linux's
/// `lowmem_reserve_ratio` default (256) with a 64 MiB floor, sized for
/// the active device set (modules allocate lazily) — tunable via the
/// `lowmem_reserve=<MiB>` boot cmdline (`0` = auto). A 32-bit request
/// fails fast when Dma32 is exhausted; no cross-zone fallback.
pub fn watermark_min_zone(zone: Zone) -> u64;
pub fn watermark_low_zone(zone: Zone) -> u64;
pub fn watermark_high_zone(zone: Zone) -> u64;
pub fn zone_free(zone: Zone) -> usize;
pub fn zone_total(zone: Zone) -> usize;
pub fn lowmem_reserve_pages() -> u64;
/// Return independently owned frames; buddy batches COW shard acquisition and
/// bounded no-allocation cache/zone publication, while alternative allocators
/// retain the scalar default.
pub fn free_frame_batch(frames: &[PhysFrame]);
/// The zero page (`ZERO_PAGE()`): one zeroed frame taken on first use and
/// never freed; `None` only if that first allocation fails. `free_frame` and
/// every batch free pass it over; see `demand_alloc_page_for_fault`.
pub fn zero_page() -> Option<PhysAddr>;
pub fn is_zero_page(phys: PhysAddr) -> bool;                // is_zero_pfn
/// Internal final-owner path: caller proves every frame is uniquely owned and
/// absent from COW/page-table registries, allowing allocator implementations
/// to bypass shared-owner lookups.
pub(crate) unsafe fn free_unique_frame_batch(frames: &[PhysFrame]);
/// Retain every non-zero COW backing while locking each touched refcount
/// shard once; duplicate entries represent distinct owners.
pub fn cow::inc_ref_batch(frames: &[PhysAddr]);
/// Return counts in input order while locking each touched shard once.
pub fn cow::count_batch(frames: &[PhysAddr]) -> Vec<u32>;
/// Internal physical lifetime holds, separate from fork's COW transition.
pub(crate) fn cow::pin_ref(phys: PhysAddr);
pub(crate) fn cow::unpin_ref(phys: PhysAddr);
pub(crate) fn cow::is_pinned(phys: PhysAddr) -> bool;
/// Drop one owner per input and return frames whose final owner was removed.
pub fn cow::dec_ref_batch(frames: &[PhysAddr]) -> Vec<PhysAddr>;
/// Install scatter backing under one root lock; the callback index preserves
/// alignment with per-page metadata when zero lazy slots are skipped.
pub unsafe fn x86_64::paging::map_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
) -> Result<(), MapError>;
/// Rewrite scatter backing under one root lock and one local invalidation
/// phase; peer-active address spaces follow with the remote range/full flush.
pub unsafe fn x86_64::paging::rewrite_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
) -> Result<(), MapError>;
/// aarch64 twin: one root lock plus one descriptor-publication barrier for
/// the complete fresh scatter run.
pub unsafe fn aarch64::paging::map_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
) -> Result<(), MapError>;
/// Permission/backing rewrite twin: clear the complete span, finish one
/// all-ASID break-before-make invalidation, then publish non-zero replacements.
pub unsafe fn aarch64::paging::rewrite_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
) -> Result<(), MapError>;
pub fn map(va: VirtAddr, pf: PhysFrame, flags: MapFlags, domain: DomainId);
pub fn map_folio(va: VirtAddr, folio: Folio, flags: MapFlags, domain: DomainId);
pub fn map_huge(va: VirtAddr, folio: Folio, size: PageSize, flags: MapFlags, domain: DomainId);
pub fn unmap(va: VirtAddr);
pub fn assign_domain(region: VirtRange, domain: DomainId);
pub fn set_domain_rights(domain: DomainId, rights: DomainRights); // PKRS write

pub struct Mempolicy {
    pub mode: u32,
    pub nodemask: u64,
    /// Hard boundary supplied by cpuset.mems; allocation never spills out.
    pub allowed: u64,
    /// MPOL_BIND/MPOL_PREFERRED_MANY distance anchor; u32::MAX selects
    /// the policy's default anchor.
    pub home_node: u32,
    /// Task-owned sequence position for interleave policies.
    pub interleave_index: u64,
}
pub fn mempolicy_set(policy: Mempolicy);
pub fn mempolicy_clear();
/// Global Linux MPOL_WEIGHTED_INTERLEAVE ratios (valid weights 1..=255).
pub fn interleave_weight(node: usize) -> Option<u8>;
pub fn set_interleave_weight(node: usize, weight: u8) -> Result<(), ()>;
pub fn interleave_node_at(mask: u64, weighted: bool, index: u64) -> usize;
pub fn interleave_auto() -> bool;
pub fn set_interleave_auto(enabled: bool) -> Result<(), ()>;
pub fn set_interleave_bandwidth(node: usize, bandwidth: u64) -> Result<(), ()>;

/// Runtime memory-hotplug admission. The caller proves the range is real,
/// kernel-mapped RAM that does not overlap boot-reserved or MMIO storage.
pub unsafe fn online_memory_range(
    start: PhysAddr,
    len: u64,
    node: usize,
) -> Result<(), MemoryHotplugError>;
/// Remove an exact previously-hotplugged range only when every frame is free.
pub fn offline_memory_range(
    start: PhysAddr,
    len: u64,
) -> Result<usize, MemoryHotplugError>;
pub fn kernel_ram_range_mapped(start: PhysAddr, len: u64) -> bool;
pub fn online_node_mask() -> u64;
pub fn online_node_count() -> usize;
pub fn hotplug_node_for_phys(addr: PhysAddr) -> Option<usize>;
/// Boot RAM uses immutable node provenance in the existing PFN descriptor
/// after boot NUMA rebalance. Unknown PFNs, hotplug RAM, and callers before
/// descriptor publication retain the authoritative topology lookup.
pub fn node_for_phys(addr: u64) -> usize;
/// Post-commit observer invoked with no allocator/hotplug lock held.
pub fn install_memory_hotplug_hook(hook: fn());
pub const MEMORY_BLOCK_SIZE: u64;
/// Includes previously discovered offline blocks so memoryN identity persists.
pub fn memory_blocks() -> Vec<MemoryBlock>;
/// Register known boot RAM (including kernel and ACPI reserved RAM) without
/// donating it. Once on the BSP before init_from_map; never include generic
/// Reserved regions because they may be device MMIO.
pub unsafe fn frame::register_boot_ram(regions: &[UsableRegion]);
/// System RAM test: known boot RAM, original usable ranges, or any registered
/// hotplug range, online or not. Takes registry leaf locks separately and is
/// callable under a page-table root lock.
pub fn frame::is_system_ram(phys: PhysAddr) -> bool;
/// Hibernation: the RAM a snapshot covers (known boot RAM, the usable
/// ranges, online hotplug blocks), as sorted, merged `[start_pfn, end_pfn)`.
pub fn frame::saveable_ram_ranges() -> Vec<(u64, u64)>;
/// Hibernation (`saveable_page`): `save(pfn)` for each frame of the range the
/// allocator does not hold free. Free blocks are skipped from their heads and
/// cached frames are free; a frame without a word, or with an empty word no
/// free block covers, is saved. Lock- and allocation-free; exact only while
/// nothing else allocates (interrupts off, one CPU).
pub fn frame::for_each_saveable_frame(start_pfn: u64, end_pfn: u64, save: impl FnMut(u64));

/// Publish local HMAT coordinates and derive Linux-style memory tiers.
pub fn set_node_performance(
    node: usize,
    bandwidth: u64,
    latency: u64,
) -> Result<(), ()>;
pub fn node_tier(node: usize) -> Option<u8>;
pub fn tier_nodes(tier: u8) -> u64;
/// Closest allowed node in the nearest strictly slower tier.
pub fn demotion_target(source: usize, allowed: u64) -> Option<usize>;

/// Temporarily remove an eligible private resident leaf for NUMA sampling.
pub unsafe fn protect_numa_hint_page(vaddr: VirtAddr) -> Result<bool, AddressSpaceError>;
/// Consume the recorded hint before restoring or migrating its backing.
pub fn take_numa_hint(vaddr: VirtAddr) -> bool;

/// Monotonic Linux-compatible allocation-event snapshot for one NUMA node.
pub fn numa_node_stats(node: usize) -> NumaNodeStats;
/// Stable allocator-managed base-page total established at NUMA rebalance.
pub fn node_total(node: usize) -> usize;
/// Number of NUMA nodes in the firmware-described (SRAT) topology,
/// independent of allocator rebalance state; 1 when unknown.
pub fn firmware_node_count() -> u32;
/// Free-block counts by buddy order, including cached base pages and pairs
/// in orders 0 and 1 respectively.
pub fn node_free_blocks(node: usize) -> [usize; BUDDY_ORDER_COUNT];
/// Free-block counts by buddy order for one (node, zone), including that
/// zone's cached base pages and pairs in orders 0 and 1 respectively.
/// The two zones of a node sum to `node_free_blocks(node)`.
pub fn node_free_blocks_zoned(node: usize, zone: Zone) -> [usize; BUDDY_ORDER_COUNT];
/// Free-block counts by buddy order for one (node, zone) in migratetype
/// `mt`'s partition. Free-list blocks only — per-CPU cached frames are
/// excluded (the caches do not record a migratetype).
pub fn node_free_blocks_zoned_mt(node: usize, zone: Zone, mt: MigrateType) -> [usize; BUDDY_ORDER_COUNT];
/// Managed base pages for one (node, zone), the zone dimension of
/// `node_total`. The two zones of a node sum to `node_total(node)`.
pub fn node_total_zoned(node: usize, zone: Zone) -> usize;
/// Masked-allocation failures for `zone` at `order` since boot: requests
/// servable only from that zone that found no block there after the full
/// retry ladder.
pub fn masked_alloc_failures(zone: Zone, order: u8) -> u64;
/// Frees the buddy allocator has refused since boot because the frame's
/// free-state word showed it was already free (a double free). 0 in a
/// correct kernel.
pub fn frame::double_frees_refused() -> u64;

/// Free-memory pressure band and the physical-page deficit to high.
pub fn watermark_min() -> u64;
pub fn watermark_low() -> u64;
pub fn watermark_high() -> u64;
/// A NUMA node's proportional share of the min / low watermark.
pub fn watermark_min_node(node: usize) -> u64;
pub fn watermark_low_node(node: usize) -> u64;
pub fn reclaim_goal_pages() -> usize;

/// Linux-compatible overcommit policy; boot default is Heuristic (0).
pub enum OvercommitMode { Heuristic = 0, Always = 1, Never = 2 }
pub const DEFAULT_OVERCOMMIT_MODE: OvercommitMode;
pub fn set_overcommit_mode(raw: u8);
pub fn overcommit_mode() -> OvercommitMode;

/// Cache reclaim is denominated exclusively in 4 KiB base pages. `count`
/// returns an upper bound; `scan(n)` may free fewer pages but must neither free
/// nor report more than `n`.
pub struct Shrinker {
    pub name: &'static str,
    pub count: fn() -> usize,
    pub scan: fn(usize) -> usize,
}
pub fn register_shrinker(shrinker: Shrinker);
pub fn shrinkable_pages() -> usize;
/// Compatibility alias with the same base-page unit.
pub fn shrinkable_objects() -> usize;
/// Allocation-free; returns a value in `0..=target_pages`.
pub fn shrink_all(target_pages: usize) -> usize;
/// Frame LRU first, then shrinkers for the remaining page deficit. A pass
/// that frees less than its target calls `wake_flushers`: what it could not
/// free of the page cache is dirty (Linux `shrink_inactive_list` →
/// `wakeup_flusher_threads(WB_REASON_VMSCAN)`).
pub fn try_to_free(target_pages: usize) -> usize;
/// Install/run the dirty page-cache writeback wake without a filesystem
/// dependency in this crate (`narf_filesystem::writeback` installs it). The
/// hook runs on the reclaim path: allocation-free, never waits, and takes no
/// lock reclaim's caller may hold.
pub fn set_flusher_wake_hook(hook: fn());
pub fn wake_flushers();
/// Install/wake the per-node background reclaimer without a scheduler
/// dependency in this crate.
pub fn set_kswapd_wake_hook(hook: fn(node: usize));
pub fn wake_kswapd(node: usize);
/// Publish bounded allocation-failure work. Concurrent requests for one node
/// coalesce to their maximum target rather than accumulating without bound.
pub fn request_reclaim(node: usize, target_pages: usize);
/// Order OOM authorization before the matching reclaim request and wake.
pub fn request_reclaim_with_oom(node: usize, target_pages: usize);
pub struct ReclaimRequest {
    pub target_pages: usize,
    pub oom_authorized: bool,
    pub oom_requires_waiter: bool,
    pub ticket: Option<ReclaimTicket>,
}
/// Atomically consume one node's coalesced target, newest ticket, and OOM
/// authorization while retaining the sequence base for later requests.
pub fn take_reclaim_request(node: usize) -> ReclaimRequest;
/// Serialize global victim selection, re-check viability, and stage one victim
/// for the dedicated reaper before another node may select.
pub fn request_oom_relief_and_reap_if(still_needed: fn() -> bool) -> Option<u64>;
/// Install the allocation-free wake seam for a boot-preallocated reaper task.
pub fn oom::set_reaper_wake_hook(hook: fn());
/// Process one bounded snapshot of the O(1)-ended victim deque.
pub fn oom::reap_all() -> usize;
/// True only when a serialized reap collided or a quiescent victim's region
/// lock was transiently busy; the worker yields before retrying.
pub fn oom::take_reap_retry_request() -> bool;

/// Fixed-point proportional-set-size units (one private resident page).
pub const PSS_UNITS_PER_PAGE: u64;
pub struct ReclaimRangeCandidate {
    pub address_space_root: PhysAddr,
    pub base: VirtAddr,
    pub pages: usize,
    pub mapcount: u32,
    /// Conservative rmap-derived physical yield; zero-yield aliases are skipped.
    pub expected_free_pages: usize,
    pub age: u8,
    pub locked: bool,
}
pub struct PlannedReclaimRange { /* root, base, pages, PSS, expected yield */ }
pub struct ReclaimBatchPlan { /* selected ranges + PSS/yield/scan totals */ }
pub fn plan_reclaim_ranges(
    candidates: &[ReclaimRangeCandidate],
    target_free_pages: usize,
    max_selected_pages: usize,
) -> ReclaimBatchPlan;
pub fn plan_watermark_reclaim(
    candidates: &[ReclaimRangeCandidate],
    max_selected_pages: usize,
) -> ReclaimBatchPlan;

/// Swap backends consume vectors as the primary interface. Default methods
/// preserve compatibility for simple backends; block/zram implementations may
/// submit or lock once for the whole vector.
pub trait SwapBackend: Send + Sync {
    fn write_batch(&self, slots: &[SwapSlot], frames: &[PhysAddr])
        -> Result<(), SwapError>;
    fn read_batch_into(&self, slots: &[SwapSlot], frames: &[PhysAddr])
        -> Result<(), SwapError>;
    fn discard_batch(&self, slots: &[SwapSlot]);
}
/// Swap remains disabled until a backend is explicitly installed; pageout
/// never creates an implicit area. This matches Linux's swapless boot state.
pub fn install_swap_backend<B: SwapBackend>(backend: B);
/// Used by frame's explicit `zram` boot option until swapon(2) is available.
pub fn install_default_swap_if_unset();
/// zswap-first: a bounded compressed cache fronts a block swap tier.
/// Writes compress into the pool until the accept threshold, then write
/// through; `writeback_batch` bulk-demotes oldest cached pages to the
/// block tier under unchanged slot identity. Single-page fault-in reads
/// pool-first, then the block tier. Tunables mirror Linux
/// `/sys/module/zswap/parameters/` (`enabled`, `max_pool_percent`,
/// `accept_threshold_percent`, `compressor`, `shrinker_enabled`,
/// `exclusive_loads`).
pub struct ZswapBackend<B: SwapBackend> { /* … */ }
impl<B: SwapBackend> ZswapBackend<B> {
    pub fn new(block: B, ram_pages: usize) -> Self;
    pub fn writeback_batch(&self, max_pages: usize) -> usize;
    pub fn sysfs_parameter(&self, name: &str) -> Option<String>;
    pub fn set_sysfs_parameter(&self, name: &str, value: &str)
        -> Result<(), SwapError>;
}
/// Areas are tier-labelled and capacity-bounded: priority decides the fill
/// order, and a bounded area reports full at its size. `/proc/swaps` reads
/// `swap_area_descs`.
pub enum SwapTier { CompressedRam, FastBlock, Block, SlowBlock, RemoteMemory }
pub fn add_swap_area_tiered<B: SwapBackend>(
    backend: B, priority: i32, tier: SwapTier, capacity_pages: u64,
) -> Option<u8>;
pub fn swap_area_descs() -> Vec<SwapAreaDesc>;
/// Bulk is the default unit: a folio is an order-aligned run of pages (order
/// up to 9, a PMD's worth) swapped out, brought back, or moved to another area
/// whole, in requests of up to the batch knob's pages, through the swap cache
/// as reclaim and the fault are. A fault still brings back the page it is for.
/// The functions find the address space of `pml4_phys` (the root of its page
/// tables) through the reverse map's resolver, `InvalidBatch` without it.
/// x86_64 and aarch64.
pub struct SwapFolio { pub pml4_phys: PhysAddr, pub base: VirtAddr, pub order: u8 }
impl SwapFolio {
    pub const MAX_ORDER: u8 = 9;
    pub fn new(pml4_phys: PhysAddr, base: VirtAddr, order: u8) -> Option<Self>;
    pub const fn pages(self) -> usize;
}
pub fn swap_out_folio(folio: SwapFolio) -> SwapBatchReport;
/// Returns how many pages came back.
pub fn swap_in_folio(folio: SwapFolio, access: PageAccess) -> Result<usize, SwapError>;
/// A tier move takes pages that are in their slots only to a run of slots in
/// area `target_type` without bringing them back: one read for each area, one
/// write, and their leaves name the new slots. A slot whose page is in the swap
/// cache, or that a leaf outside the request names (fork, KSM), stays. Returns
/// the slots moved, which `SwapAreaDesc::pages_moved_in` and
/// `SwapStats::pages_moved` count. NARF's own: Linux keeps a slot's swap entry
/// and moves what is behind it (zswap and zram writeback).
pub struct SwapMoveRequest { pub pml4_phys: PhysAddr, pub virt: VirtAddr }
pub fn move_swap_batch(
    requests: &[SwapMoveRequest], target_type: u8,
) -> Result<usize, SwapError>;
pub fn move_swap_folio(folio: SwapFolio, target_type: u8) -> SwapBatchReport;
/// A slot has one owner for each leaf that names it: one when its page goes
/// out and one more for each copy that fork makes (Linux
/// `swap_dup_entry_direct`). It goes back to its area with the last one. The
/// slot records the memory cgroup charged for it (`swap_cgroup`). Swap works on
/// x86_64 and aarch64; the leaf format of a swap entry is the architecture's
/// (§5).
///
/// The swap cache: a page that has a slot and a frame at once, from the moment
/// its first leaf becomes a swap entry until it is written and nobody maps it,
/// and again from a read until no swap entry is left. The cache holds a frame
/// reference of its own; the frame's swap entry is kept beside the frame
/// (`page_flags`, Linux `folio->swap`). `SwapStats::cached` counts these pages
/// (`SwapCached`).
/// Write and free up to `target` pages of the swap cache that nobody maps
/// (the anonymous LRU in Linux): a page whose write failed, one read ahead and
/// never mapped, one whose last mapping went. Returns the frames freed.
pub fn shrink_swap_cache(target: usize) -> usize;

/// `SwapError::ReclaimPressure(ticket)` distinguishes a reserve-gated
/// swap-in allocation from malformed mappings, missing slots, and backend
/// failures so the user-fault path can wait for that exact reclaim cycle.

/// Hugepage allocation is local-first with SLIT-ordered fallback.
/// Boot-only reservation skips every protected half-open physical range and
/// returns the additional ranges which the buddy must exclude.
pub unsafe fn reserve_from_regions(
    usable: &[UsableRegion],
    protected: &[(u64, u64)],
    want_2m: usize,
    want_1g: usize,
) -> Vec<(u64, u64)>;
pub fn alloc_hugepage_2m() -> Result<HugeFrame, HugeAllocError>;
pub fn alloc_hugepage_1g() -> Result<HugeFrame, HugeAllocError>;
/// Strict node-selection primitives used by NUMA policy consumers.
pub fn alloc_hugepage_2m_on(node: usize) -> Result<HugeFrame, HugeAllocError>;
pub fn alloc_hugepage_1g_on(node: usize) -> Result<HugeFrame, HugeAllocError>;
/// All-or-nothing vector allocation with one pool-lock transaction.
pub fn alloc_hugepages_with(
    size: HugeSize,
    policies: &[Mempolicy],
    local: usize,
) -> Result<Vec<HugeFrame>, HugeAllocError>;
// Exported from the `hugepage` module.
pub fn node_stats(node: usize) -> HugeNodeStats;
/// Takes pages against a reservation made with `hugetlb::reserve_pages`.
pub fn alloc_reserved_hugepages_with(
    size: HugeSize,
    policies: &[Mempolicy],
    local: usize,
) -> Result<Vec<HugeFrame>, HugeAllocError>;
/// Gives back an uncharged, unmapped page taken against a reservation, and
/// the reservation with it (`HPageRestoreReserve`): a hugetlb fault whose
/// cgroup charge was refused.
pub fn free_hugepage_restoring_reserve(frame: HugeFrame);
/// Charges pages to the current task's hugetlb cgroup, both counters: a
/// private mapping's page at its fault (refusal: SIGBUS), a shared mapping's
/// pages at `mmap` (refusal: ENOMEM).
pub fn charge_hugetlb_cgroup(frames: &[HugeFrame]) -> bool;
```

The pool is Linux's hugetlb `hstate` per size: `nr`/`free`/`resv`/`surplus`
counts (global and per node) and `nr_overcommit`. Unreserved allocations
leave `resv` pages free and never overcommit. `hugetlb` resizes it at runtime
(`mm/hugetlb.c` semantics): fresh 2 MiB pages are order-9 buddy blocks, fresh
1 GiB pages are fully free aligned ranges pulled out of the buddy
(`reserve_frame_range`); released pages go back to their source (boot-carved
pages via `frame::release_reserved_range`, Linux `free_reserved_area`).
Pages injected after boot through `reserve_from_regions` never leave the pool.

```rust
// `hugetlb` module.
pub fn hstates() -> Vec<HugeSize>;            // 2 MiB; 1 GiB with GBPAGES/arm64
pub fn hstate_stats(size: HugeSize) -> HstateStats;
pub fn hstate_node_stats(size: HugeSize, node: usize) -> HstateNodeStats;
/// `set_max_huge_pages`: grow with fresh pages, shrink by releasing free
/// pages and turning in-use ones surplus. `nid` = node-specific count.
pub fn set_max_huge_pages(size: HugeSize, count: u64, nid: Option<usize>,
                          nodes_allowed: u64) -> Result<(), HugeTlbError>;
pub fn set_nr_overcommit(size: HugeSize, v: u64) -> Result<(), HugeTlbError>;
/// `hugetlb_acct_memory(±delta)`; reserving gathers surplus pages up to
/// `nr_overcommit`. `mmap(MAP_HUGETLB)` reserves, then takes the pages.
pub fn reserve_pages(size: HugeSize, delta: usize) -> Result<(), HugeAllocError>;
pub fn unreserve_pages(size: HugeSize, delta: usize);
pub fn demote(size: HugeSize, count: u64, nid: Option<usize>) -> Result<u64, HugeTlbError>;
pub fn install_policy_nodes_hook(f: fn() -> Option<u64>); // nr_hugepages_mempolicy

// `ksm` module: kernel samepage merging (`mm/ksm.c`). A merged page is a
// COW-shared frame write-protected in every mapping, plus one reference
// held by the stable tree, so a write always splits it. The frame's
// `page_flags` word says it is a KSM page (`folio_test_ksm`), readable
// with no lock, since ksmd takes region locks with its state held. With
// `use_zero_pages` a page of zeros is merged into the zero page
// (`try_to_merge_with_zero_page`), whose leaf is then marked dirty
// (`is_ksm_zero_pte`) and soft-dirty, and the page leaves the mapping's RSS
// (`replace_page`); ksmd counts such leaves (`ksm_zero_pages`, also the
// ones fork copied, at its next scan of them) and unmerging copies only
// them, never a zero page that a load mapped. A KSM
// page goes to swap like any other: swap_out_private_batch unmaps every
// mapping (they are in the reverse map, as `rmap_walk_ksm` finds them),
// and once none is left the stable tree forgets the page
// (`remove_node_from_stable_tree` for a stale node) and lets it go, so
// it is freed when written; the mappings fault it back in as one
// ordinary page, read-only until a store copies it.
/// `ksm_madvise`: set or clear `RegionPerms::MERGEABLE` (`VM_MERGEABLE`)
/// on the compatible regions of the range; clearing unshares their KSM
/// pages (`break_ksm`). Holes are the caller's `-ENOMEM`.
pub fn madvise(aspace: &Arc<AddressSpace>, base: u64, len: u64, mergeable: bool)
    -> Result<(), KsmError>;
pub fn set_merge_any(aspace: &Arc<AddressSpace>, on: bool) -> Result<(), KsmError>; // PR_SET_MEMORY_MERGE
pub fn merge_any(aspace: &AddressSpace) -> bool;                                    // PR_GET_MEMORY_MERGE
pub fn fork(parent: &AddressSpace, child: &Arc<AddressSpace>);   // ksm_fork
pub fn execve(old: &AddressSpace, new: &Arc<AddressSpace>);      // ksm_execve
/// `run_store` (Ok(true): wake ksmd); 2 unshares everything.
pub fn set_run(flags: u32) -> Result<bool, KsmError>;
/// One ksmd wake: `ksm_do_scan(pages_to_scan)`, with the scan-time advisor.
pub fn ksmd_scan(now_ns: &dyn Fn() -> u64);
pub fn stats() -> KsmStats;            // /sys/kernel/mm/ksm counters
pub fn mm_stat(identity: u64) -> MmStat; // /proc/<pid>/ksm_stat

// `edac` module: the EDAC memory-controller core (`drivers/edac/edac_mc.c`).
/// `edac_mc_alloc` + `edac_mc_add_mc`: one DIMM slot per layer position
/// (labelled `mc#<N><layer>#<pos>...`), `desc.dimms` fill the populated
/// ones. `Err(Busy)` for a taken index. Drivers add a controller only
/// when ECC is on.
pub fn add_mc(mc_idx: u32, desc: McDesc, now_ns: u64) -> Result<(), EdacError>;
pub fn del_mc(mc_idx: u32) -> Option<Mci>;
pub fn mc_indices() -> Vec<u32>;
pub fn with_mc<R>(mc_idx: u32, f: impl FnOnce(&Mci) -> R) -> Option<R>;
/// `edac_mc_handle_error`: counts against the DIMM at `e.pos` (an
/// out-of-range layer becomes unknown) or as no-info; anything not
/// `Corrected` is a UE. Returns `edac_{ce,ue}_error`'s log line.
pub fn handle_error(mc_idx: u32, e: &ErrorDesc<'_>) -> Option<String>;
pub fn reset_counters(mc_idx: u32, now_ns: u64) -> bool;
pub fn set_dimm_label(mc_idx: u32, dimm_idx: u32, data: &[u8]) -> Result<(), LabelError>;
pub fn install_change_hook(f: fn(u32, bool)); // sysfs projection

/// A hugetlb VMA. `frames[i]` is `None` until a fault brings the page in
/// (`hugetlb_no_page`), and again after `MADV_DONTNEED` of a private one;
/// `reserved[i]` is set while the reservation taken at `mmap` still owes
/// that page (`resv_map`). A fault takes its page out of the reservation if
/// one is owed, else from the free pool (SIGBUS if empty); closing the VMA
/// gives back the rest (`hugetlb_vm_op_close`); the reservation moves with
/// the pages and a fork child owns none. A shared anonymous mapping takes
/// all its pages at `mmap`, as one object that fork aliases.
pub struct HugeRegion {
    pub base: VirtAddr,
    pub len: u64,
    pub perms: RegionPerms,
    pub size: HugeSize,
    pub frames: Vec<Option<HugeFrame>>,
    pub reserved: Vec<bool>,
}
impl HugeRegion {
    pub fn resident(base: VirtAddr, perms: RegionPerms, size: HugeSize,
        frames: Vec<HugeFrame>) -> Self;
    /// No page yet; each owed by the caller's reservation if `reserved`.
    pub fn unpopulated(base: VirtAddr, len: u64, perms: RegionPerms,
        size: HugeSize, reserved: bool) -> Self;
    pub fn page_size(&self) -> u64;
    pub fn present(&self) -> impl Iterator<Item = (usize, HugeFrame)> + '_;
    pub fn resident_base_pages(&self) -> u64;
    pub fn frame_at(&self, va: u64) -> Option<HugeFrame>;
    /// Give back the pages present and the reservation still owed.
    pub fn release(self);
}

/// Ordinary base-page VMA metadata. Backing is indexed by virtual page offset
/// in sparse 64-page directory buckets whose slot payload grows only through
/// the highest reserved offset in that bucket; absent slots and explicit zero
/// both mean unbacked.
/// BRK_HEAP, STACK_SEGMENT, FILE_DEMAND, and ANON_MERGEABLE may have a logical
/// backing length shorter than the VMA; other kinds retain an exact logical
/// length. Neither logical length nor the highest touched offset allocates holes.
pub struct Region {
    pub base: VirtAddr,
    pub len: u64,
    pub perms: RegionPerms,
    pub phys: RegionBacking,
}
impl Region {
    pub fn backing_at(&self, index: usize) -> PhysAddr;
    pub fn has_backing(&self, index: usize) -> bool;
    /// Allocated block slots, including zeros, NOT the logical prefix length.
    pub fn materialized_pages(&self) -> usize;
    /// Values in allocated blocks; enumeration does not recover page offsets.
    pub fn backing_iter(&self) -> impl Iterator<Item = PhysAddr> + '_;
}

/// A physical lifetime hold, not an immutable borrow of user bytes.
pub struct UserPagePin { /* private backing owner */ }
impl UserPagePin {
    /// Caller must retain live allocator RAM under its owning object's lock;
    /// the original owner must release it through free_frame. Never device RAM.
    pub unsafe fn retain_ram(phys: PhysAddr) -> Self;
    /// Raw alias, valid only while the pin lives. No Rust reference may be
    /// formed over concurrently mutable user bytes.
    pub fn kernel_pointer(&self) -> *const u8;
    pub fn copy_into(&self, offset: usize, dst: &mut [u8]);
}

/// Pin acquisition is serialized with authoritative mapping changes. External
/// RAM mappings require PINNABLE_RAM in addition to LOCK_EXEMPT; device PFNs
/// cannot be pinned. Base-page pin references are tracked separately. Fork
/// gives the child a private copy of every pinned private anonymous page (a
/// file's page that a private mapping maps is shared as it is), whatever the
/// region's current protection (Linux page_needs_cow_for_dma), and leaves the
/// parent's leaf exclusive (and writable if it was), so a DMA/GPU/pipe pin
/// keeps aliasing the parent's memory and never a frame shared with the child
/// (the CVE-2020-29374 class), even across a later mprotect(PROT_WRITE).
/// Physical migration to another node rejects pinned backing with
/// AddressSpaceError::Pinned (move_pages reports per-page EBUSY), and the
/// zero page with AddressSpaceError::ZeroPage (EFAULT).
/// Reclaim and compaction never move or drop a pinned base page (Linux
/// folio_maybe_dma_pinned; NARF's pin count is exact, `cow::is_pinned`):
///   - swap_out_private_batch skips it and swaps the rest of the batch; the
///     collect_anon_reclaim_candidates scan never offers it, and the reverse
///     map walk of a swap-out leaves a pinned page's other mappings alone. A
///     pin that lands after the page went into the swap cache faults it back
///     from there (Linux do_swap_page through GUP): the same frame, mapped
///     again, which the swap cache then lets go of; the write that follows
///     sees the page mapped and leaves it.
///   - madvise_free does not mark it. A pin for writing marks the page
///     accessed, dirty and soft-dirty (follow_page_pte's FOLL_TOUCH
///     folio_mark_dirty), so one that was given up is an ordinary page again;
///     one that is pinned for reading stays given up.
///     discard_lazyfree_pages passes over a pinned page (try_to_unmap_one's
///     MADV_FREE reference test).
///   - clear_refs(SoftDirty) leaves a pinned dirty page writable and
///     soft-dirty (pte_is_pinned): a device's stores take no fault.
///   - migrate::migrate_frame returns MigrateError::Pinned for a pinned
///     frame, single- or multi-owner, and asks again under the region locks
///     of all owners.
/// Swap, MADV_FREE and its discard work alike on x86_64 and aarch64.

// ── Interval notifiers over user ranges (`mmu_notifier`) ─────────────────
// Linux mm/mmu_notifier.c interval API for device mirrors of user memory.
pub enum MmuNotifierEvent { Unmap, Clear, ProtectionVma, Migrate, Release }
pub struct MmuNotifierRange {
    pub address_space_id: u64, pub start: u64, pub end: u64,
    pub event: MmuNotifierEvent,
}
impl MmuNotifierRange { pub const fn blockable(&self) -> bool; /* always false */ }
pub trait MmuIntervalNotifierOps: Send + Sync {
    /// Runs with the address space's IRQ-masked mapping lock held, after the
    /// registry stored `cur_seq`. Must not block, await, fault on user
    /// memory, allocate infallibly, take an address-space lock, pin, or
    /// insert/remove/drop a notifier; it may take only its own leaf lock.
    fn invalidate(&self, interval: &MmuInterval, range: &MmuNotifierRange, cur_seq: u64);
}
pub enum MmuNotifierError { InvalidRange, OutOfMemory }
pub struct MmuInterval { /* address space, [start, end), seq, released */ }
impl MmuInterval {
    pub fn address_space_id(&self) -> u64;
    pub fn start(&self) -> u64;
    pub fn end(&self) -> u64;
    pub fn read_begin(&self) -> u64;              // mmu_interval_read_begin
    pub fn read_retry(&self, seq: u64) -> bool;   // mmu_interval_read_retry
    pub fn check_retry(&self, seq: u64) -> bool;  // mmu_interval_check_retry
    pub fn set_seq(&self, cur_seq: u64);          // mmu_interval_set_seq
    pub fn is_released(&self) -> bool;            // address space torn down
}
/// Owning registration; Deref<Target = MmuInterval>. Drop removes it, and no
/// callback for it runs after the drop returns.
pub struct MmuIntervalNotifier { /* Arc<MmuInterval> */ }
impl MmuIntervalNotifier {
    /// Empty, overflowing or past USER_HALF_END ranges are InvalidRange.
    pub fn insert(space: &AddressSpace, start: u64, length: u64,
                  ops: Arc<dyn MmuIntervalNotifierOps>)
        -> Result<Self, MmuNotifierError>;
    pub fn interval(&self) -> &MmuInterval;
}
/// Registered intervals across every address space (test census).
pub fn registered_intervals() -> usize;

/// Firing operations, each called while the lock that serializes the change
/// is held and before any frame it retires is released:
///   Unmap         punch_fixed* (munmap, MAP_FIXED, brk shrink, mremap
///                 target), unmap_region, unmap_huge_region, the mremap and
///                 MREMAP_DONTUNMAP source (relocate_*, dontunmap_*), the
///                 OOM reaper;
///   Clear         zap_mapping_range* (truncate), madvise_dontneed,
///                 madvise_guard_install, COW break (cow_split_mode),
///                 swap-out, lazy-free discard;
///   ProtectionVma mprotect_range* / change_perms_range removing READ or WRITE;
///   Migrate       relocate_leaf (compaction, NUMA migration), huge-page
///                 migration, the move of a page shared since fork;
///   Release       reclaim_unshared_on_exit and AddressSpace::drop, once per
///                 interval, which is then removed and marked released.
/// Fork, NUMA-hint protection, growth and new mappings do not fire: none
/// changes the frame a pinned page translates to. Lock order:
/// VMA transaction -> shared-mapping shard -> huge regions -> regions ->
/// notifier registry shard -> consumer leaf lock. Consumers reach user
/// memory only through UserPagePins collected after insert, inside
/// read_begin/read_retry; mirrors without pins are not supported.

// ── Device-frame revocation and refault (`address_space::device_revoke`) ──
// Linux ttm_bo_unmap_virtual -> unmap_mapping_range, and the xe CPU fault
// (__xe_bo_cpu_fault) that resumes the device before re-inserting the PFN.
pub enum DeviceRefaultError { Bus }
pub type DeviceRefaultFuture =
    Pin<Box<dyn Future<Output = Result<(), DeviceRefaultError>> + Send>>;
pub trait DeviceFrameRefault: Send + Sync {
    /// No address-space lock held. Completes once the device is accessible
    /// and the driver has dropped its revocation, or with an error.
    fn refault(&self, phys: PhysAddr) -> DeviceRefaultFuture;
}
/// Parks the faulting task until the future completes; None = cannot wait.
pub type DeviceRefaultWait = fn(DeviceRefaultFuture) -> Option<Result<(), DeviceRefaultError>>;
pub fn install_refault_wait(wait: Option<DeviceRefaultWait>) -> Option<DeviceRefaultWait>;
pub const MAX_DEVICE_REVOCATIONS: usize = 16;
/// Live until dropped; dropping ends the revocation.
pub struct DeviceFrameRevocation { /* registry id, range */ }
impl DeviceFrameRevocation { pub fn range(&self) -> (PhysAddr, u64); }
pub fn is_device_frame_revoked(phys: PhysAddr) -> bool;
/// The provider's census: report (frame, metadata aliases) for every frame
/// of [start, end) with a nonzero count. Runs inside the global shared
/// transaction with every named region table locked; leaf locks only, no
/// allocation.
pub type DeviceAliasCensus = fn(u64, u64, &mut dyn FnMut(u64, usize));
/// Remove every present leaf of [start, start + len) in `spaces` (and its
/// rmap owner), fire Clear per space, complete every TLB invalidation, and
/// keep the range revoked: VMAs, slots and alias references stay. Refused
/// with nothing changed on a census mismatch (a reported frame whose found
/// aliases differ, or a found frame never reported), an unowned present
/// leaf or a pinned frame (Pinned), a private alias, inexact leaf or
/// overlapping revocation (Overlap), a bad range (AlignmentMismatch), or a
/// full registry (AllocationFailed). With an empty `spaces` it succeeds only
/// if the provider reports no alias at all.
pub unsafe fn revoke_device_frames(spaces: &[Arc<AddressSpace>], start: PhysAddr,
    len: u64, census: DeviceAliasCensus,
    refault: Arc<dyn DeviceFrameRefault>) -> Result<DeviceFrameRevocation, AddressSpaceError>;
/// While a revocation lives: materialize (mmap, fork child), mprotect and
/// with_revoked_shared_frames/migrate_shared_frame never map a frame of it in
/// a SHARED region; copy_user_bytes_nofault stops at one; a fault on one
/// calls its refault with no lock held and waits through the installed
/// waiter. Ok retries the access (once the revocation is dropped, the
/// ordinary repair installs the same frame and adds its rmap owner once);
/// no waiter, a refused wait or a refault error is AddressSpaceError::Bus.
/// mremap moves only resident leaves, so a revoked alias stays unmapped.
/// Lock order: shared transaction -> region tables -> revocation registry
/// (a leaf lock).

/// Metadata only: cloning does not retain frames; dropping does not free them.
/// A sorted 64-page-bucket directory provides logarithmic lookup and amortized
/// sequential growth. Each bucket's slot vector is a materialized prefix, so a
/// one-page fault in a tiny VMA does not retain a full 64-slot payload.
/// Insertion before existing blocks shifts directory entries.
/// Existing dense builders can convert Vec<PhysAddr> with Into; fault and
/// transaction paths use fallible reservation/copy before publishing ownership.
pub struct RegionBacking { /* private block directory and logical length */ }
pub struct BackingAllocError;
impl RegionBacking {
    pub const fn new() -> Self;
    pub fn try_from_slice(phys: &[PhysAddr]) -> Result<Self, BackingAllocError>;
    pub fn len(&self) -> usize; // logical prefix, not allocated storage
    pub fn is_empty(&self) -> bool;
    pub fn allocated_slots(&self) -> usize;
    pub fn metadata_bytes(&self) -> usize; // directory payload + spare capacity
    pub fn get(&self, index: usize) -> Option<&PhysAddr>;
    /// Prepare the exact slot prefix fallibly before entering allocators/filesystems.
    pub fn reserve_slot(&mut self, index: usize) -> Result<(), BackingAllocError>;
    /// Allocation-free; None means no explicit slot was reserved.
    pub fn get_mut(&mut self, index: usize) -> Option<&mut PhysAddr>;
    pub fn indexed(&self) -> impl Iterator<Item = (usize, &PhysAddr)> + '_;
    pub fn indexed_range(&self, first: usize, end: usize)
        -> impl Iterator<Item = (usize, &PhysAddr)> + '_;
    /// Slice windows retain absolute region offsets, including across holes.
    pub fn chunks(&self, first: usize, end: usize)
        -> impl Iterator<Item = (usize, &[PhysAddr])> + '_;
    pub fn try_window(&self, first: usize, pages: usize)
        -> Result<Self, BackingAllocError>;
    pub fn try_clone(&self) -> Result<Self, BackingAllocError>;
    /// Put `other`'s slots (reserved zero ones too) and marks at offset `at`
    /// on (not below `len()`) and take its logical length: a VMA merge. Costs
    /// `other`'s allocated slots; all or nothing.
    pub fn try_append_at(&mut self, at: usize, other: &Self)
        -> Result<(), BackingAllocError>;
    pub fn truncate(&mut self, len: usize);
    /// Logical iteration includes holes; ownership/PTE walks use indexed/chunks.
    pub fn iter(&self) -> impl Iterator<Item = &PhysAddr> + '_;
}

/// POSIX protection bits plus internal address-space state. COW preserves the
/// logical WRITE authority while shared resident leaves remain hardware RO;
/// LOCKED excludes a range from ordinary pressure reclaim, including lazy
/// MLOCK_ONFAULT pages. It does not exempt a SIGKILLed OOM victim's private
/// backing from final reaping.
pub struct RegionPerms(u32);
impl RegionPerms {
    pub const READ: RegionPerms;
    pub const WRITE: RegionPerms;
    pub const EXEC: RegionPerms;
    pub const LOCKED: RegionPerms;
    /// Borrowed alias owned by a VMA object or an external frame registry;
    /// memory never returns its backing directly to the frame allocator.
    pub const SHARED: RegionPerms;
    /// SHARED backing whose owner requires one retain/release hook call per
    /// non-zero frame alias. The invariant is EXTERNAL_REFS => SHARED.
    pub const EXTERNAL_REFS: RegionPerms;
    /// Missing pages are supplied by the installed file-fault hook. With
    /// SHARED the returned frame is externally owned; without SHARED it is a
    /// fresh private frame whose ownership transfers to this address space.
    pub const FILE_DEMAND: RegionPerms;
    /// Lazy memory locking; always accompanied by LOCKED.
    pub const LOCK_ONFAULT: RegionPerms;
    /// Linux VM_SPECIAL analogue; never memory-lock eligible.
    pub const LOCK_EXEMPT: RegionPerms;
    /// Provenance for growable user-stack fragments.
    pub const STACK_SEGMENT: RegionPerms;
    /// Provenance for ordinary private anonymous mappings eligible for
    /// exact-adjacent VMA merging (see the merge rules in §4).
    pub const ANON_MERGEABLE: RegionPerms;
    /// Provenance for System V shared-memory VMAs whose teardown requires
    /// external attachment/nattch close accounting.
    pub const SYSV_SHM: RegionPerms;
    pub const COW: RegionPerms;
    /// The opposite of Linux VM_SOFTDIRTY: the mapping was there at the last
    /// clear_refs(SoftDirty). mmap, brk and exec make mappings without it;
    /// splits, mprotect, mremap (growth in place too) and fork keep it; a merge
    /// keeps it only if both sides have it, and it never stands in a merge's
    /// way (VM_STICKY).
    pub const SOFT_CLEAN: RegionPerms;
    /// Linux VM_DONTCOPY (bit 3): fork leaves the VMA out of the child.
    /// madvise(MADV_DONTFORK / MADV_DOFORK), and a driver's mmap flags.
    pub const DONTCOPY: RegionPerms;
    /// Linux VM_WIPEONFORK (bit 4): the fork child gets the VMA without its
    /// pages. madvise(MADV_WIPEONFORK / MADV_KEEPONFORK), private anonymous
    /// memory only; the child keeps the flag.
    pub const WIPEONFORK: RegionPerms;
    /// Linux VM_DONTDUMP (bit 5): a core dump leaves the contents out.
    /// madvise(MADV_DONTDUMP / MADV_DODUMP), and a driver's mmap flags.
    pub const DONTDUMP: RegionPerms;
    /// Linux vm_ops->pfn_mkwrite (bit 6): a page no store has reached is
    /// mapped read-only whatever the mapping allows; the store that faults is
    /// put to the hook of install_pfn_mkwrite_hook first (wp_pfn_shared),
    /// whose refusal is SIGBUS, and the page is dirty, and writable, after.
    pub const PFN_MKWRITE: RegionPerms;
    /// Requested memory type, stored in bits 24..=26 outside PROT_MASK, so
    /// mprotect, VMA splits, mremap and fork preserve it. Zero = WriteBack.
    pub const fn memory_type(self) -> MemoryType;
    pub const fn with_memory_type(self, memory_type: MemoryType) -> RegionPerms;
    /// The protection key of the mapping (`vma_pkey`), 0 by default. On x86_64
    /// it is in the entries of the mapping's pages.
    pub const fn pkey(self) -> u8;
    pub const fn with_pkey(self, key: u8) -> RegionPerms;
}

/// User protection keys (`mm->context.pkey_allocation_map`,
/// `execute_only_pkey`). A key is allocated per address space, and what it
/// allows is in each thread's PKRU (`narf_arch::x86_64::pku`).
pub mod pkeys {
    /// 16 where PKU is enabled, else 1: key 0, which allows everything.
    pub fn max_keys() -> u32;
    pub struct ProtectionKeys;
    impl ProtectionKeys {
        pub fn is_allocated(&self, key: i32) -> bool;
        pub fn alloc(&self) -> Option<u8>;
        pub fn free(&self, key: i32) -> bool;
        /// The key of the mappings that can only be executed. Programs cannot
        /// name it.
        pub fn execute_only(&self) -> Option<u8>;
        pub fn execute_only_or_alloc(&self) -> Option<u8>;
    }
    /// What `mprotect` gives each mapping of its range: permissions, and the
    /// key that `__arch_override_mprotect_pkey` selects.
    pub struct Protection;
    impl From<RegionPerms> for Protection {}
    impl Protection {
        pub fn with_keys(self, key: Option<u8>, execute_only: Option<u8>) -> Self;
    }
}

/// What is known about one user page and has to outlive the leaf that maps it.
/// `Region::phys` (`RegionBacking`) keeps one set beside each page's frame. A
/// page in swap has no frame there but still its set, which is then that of its
/// swap entry.
pub struct PageMarks;
impl PageMarks {
    pub const YOUNG: PageMarks;      // folio_test_young
    pub const DIRTY: PageMarks;      // folio_test_dirty
    pub const SOFT_DIRTY: PageMarks; // pte_soft_dirty, pte_swp_soft_dirty
    pub const LAZY_FREE: PageMarks;  // !folio_test_swapbacked
}

/// Why a page gets a leaf: `Write` and, in a private writable mapping,
/// `Populate` make it dirty; `Around` is for a neighbour of the page that a
/// fault was for (old where the hardware sets the access flag, Linux
/// `arch_wants_old_prefaulted_pte`).
pub enum PageAccess { Read, Write, Populate, Around }
impl PageAccess {
    /// Not `PROT_NONE`, and the running thread's protection keys allow it.
    pub fn permitted(self, perms: RegionPerms) -> bool;
}

/// Memory type of a user mapping (Linux `vm_page_prot` cache bits; module
/// `memtype`, re-exported at the crate root). Encodings:
///
/// | Type           | Linux helper           | x86_64 (4 KiB / large)        | aarch64                    |
/// | -------------- | ---------------------- | ----------------------------- | -------------------------- |
/// | WriteBack      | default                | no bits (PAT slot 0)          | AttrIndx 0, unchanged      |
/// | WriteCombining | `pgprot_writecombine`  | PWT (slot 1)                  | AttrIndx 3 Normal-NC + UXN/PXN |
/// | Uncached       | `pgprot_noncached`     | PCD (slot 2, UC-)             | AttrIndx 4 Device-nGnRnE + UXN/PXN |
/// | WriteThrough   | `pgprot_writethrough`  | PAT\|PCD\|PWT (slot 7); PAT is bit 7 / bit 12 | AttrIndx 4 (Linux generic fallback) |
///
/// x86_64 bits come from `narf_arch::x86_64::pat::cachemode2pte` under the
/// programmed layout; a type the layout lacks degrades to UC-, never to a
/// more cacheable type.
pub enum MemoryType { WriteBack /* default */, WriteCombining, Uncached, WriteThrough }

pub mod memtype {
    /// `SHARED | LOCK_EXEMPT` and neither `COW` nor `PINNABLE_RAM`: the only
    /// regions whose leaves may carry a non-write-back type.
    pub const fn region_may_request(perms: RegionPerms) -> bool;
    /// The type the leaf mapping `phys` gets: the requested type only if the
    /// region may request one and `phys` is a non-zero frame outside System
    /// RAM; otherwise WriteBack. A refusal because `phys` is RAM is counted.
    pub fn effective_memory_type(perms: RegionPerms, phys: PhysAddr) -> MemoryType;
    /// Leaves built write-back although their region asked otherwise,
    /// because the frame was System RAM.
    pub fn ram_alias_refusals() -> u64;
    #[cfg(target_arch = "x86_64")]
    pub fn x86_leaf_bits_4k(memory_type: MemoryType) -> x86_64::paging::PtFlags;
    #[cfg(target_arch = "aarch64")]
    pub fn aarch64_leaf_bits(memory_type: MemoryType) -> aarch64::paging::PtFlags;
}

/// Kernel page attributes of System RAM (module `pageattr`; Linux
/// `set_pages_array_wc` / `set_pages_array_wb` / `lookup_memtype`). x86_64
/// only; every call on aarch64 is `Unsupported`.
pub mod pageattr {
    pub enum PageAttrError { NotRam, Busy, Unsupported, NoFrame }
    /// Recorded type of a retyped RAM page; None = write-back.
    pub fn ram_memory_type(phys: PhysAddr) -> Option<MemoryType>;
    pub fn retyped_pages() -> usize;
    /// Pages a `WcPages` drop could not restore and leaked unfreed.
    pub fn leaked_pages() -> u64;
    /// Direct map live and kernel root recorded (x86_64).
    pub fn supported() -> bool;
    /// Record WC, rewrite every kernel alias UC- then WC (splitting huge
    /// leaves), flushing all TLBs and the pages' cache lines after each.
    /// All or nothing: NotRam, Busy (typed or repeated page), NoFrame.
    pub unsafe fn set_pages_wc(pages: &[PhysFrame]) -> Result<(), PageAttrError>;
    /// Restore write-back on pages `set_pages_wc` retyped (else Busy, no
    /// change). Mandatory before the pages are freed.
    pub unsafe fn set_pages_wb(pages: &[PhysFrame]) -> Result<(), PageAttrError>;
    /// Owned zeroed WC pages (TTM `ttm_write_combined`): allocate → zero →
    /// retype; drop → restore → free, or leak if the restore fails.
    pub struct WcPages;
    impl WcPages {
        pub fn allocate(count: usize) -> Result<WcPages, PageAttrError>;
        pub fn frames(&self) -> &[PhysFrame];
    }
}

// x86_64 paging additions for memory types.
impl x86_64::paging::PtFlags {
    pub const PAT_4K: PtFlags;          // bit 7 of a 4 KiB PTE
    pub const PAT_LARGE: PtFlags;       // bit 12 of a 2 MiB / 1 GiB leaf
    pub const CACHE_MASK_4K: PtFlags;   // PWT | PCD | PAT(7)
    pub const CACHE_MASK_LARGE: PtFlags; // PWT | PCD | PAT(12)
    pub const fn from_bits(bits: u64) -> PtFlags;
    pub const fn without(self, other: PtFlags) -> PtFlags;
    /// Linux `protval_4k_2_large`: PAT bit 7 -> 12, all else unchanged.
    pub const fn protval_4k_2_large(self) -> PtFlags;
}
impl x86_64::paging::PageTableEntry {
    /// Base of a large leaf; excludes bit 12 (its PAT bit).
    pub const fn large_addr(self) -> PhysAddr;
    /// Flags of a large leaf, including PAT bit 12.
    pub const fn large_flags(self) -> PtFlags;
}
// `unmap_2mb` / `unmap_1gb` / `translate` / `leaf_flags_at` decode large
// leaves with `large_addr` / `large_flags`.

// The state of a leaf, on both architectures (`crate::paging::PtFlags`).
impl PtFlags {
    pub const fn young(self) -> bool;    // ACCESSED; AF
    pub const fn dirty(self) -> bool;    // DIRTY; DBM without RDONLY, or SW_DIRTY
    pub const fn writable(self) -> bool; // WRITABLE; DBM
    pub const fn old(self) -> PtFlags;
    pub const fn clean(self) -> PtFlags;
    /// Takes the write access away and nothing else (`ptep_set_wrprotect`): a
    /// page that aarch64 hardware knows to be dirty is SW_DIRTY then.
    pub const fn write_protected(self) -> PtFlags;
    /// `pte_modify`: with the accessed and dirty state of `old`.
    pub const fn with_state_of(self, old: PtFlags) -> PtFlags;
}

// aarch64 paging additions: the MAIR indices of `narf_arch::aarch64::mair`.
impl aarch64::paging::PtFlags {
    pub const ATTR_NORMAL_NC: PtFlags;     // AttrIndx 3
    pub const ATTR_DEVICE_NGNRNE: PtFlags; // AttrIndx 4
    pub const ATTR_MASK: PtFlags;          // bits 4:2
    pub const DBM: PtFlags;                // bit 51: the mapping may write the page
    pub const SW_DIRTY: PtFlags;           // bit 55: written, not writable now
}
/// The end of `handle_pte_fault` for a present leaf: set the access flag, and
/// for a store to a page with DBM clear AP[2]. What FEAT_HAFDBS does itself.
pub enum aarch64::paging::AccessFault { Resolved, WriteProtected, Unmapped }
pub unsafe fn aarch64::paging::set_access_flags_4kb(root: PhysAddr, virt: VirtAddr,
    write: bool) -> AccessFault;

pub enum FutureLockPolicy { None, Eager, OnFault }

pub enum BrkUpdateResult {
    Complete(u64),
    NeedPages(usize),
}

pub struct StackGrowthLimits {
    pub memlock_bytes: u64,
    pub stack_bytes: u64,
    pub address_space_bytes: u64,
    pub bypass_memlock: bool,
}

impl AddressSpace {
    /// Allocate an architecture user root and reserve one lifetime process
    /// PCID/ASID when the architecture pool and boot capability gate permit.
    /// The MAX_CPUS demand-claim fast table is fallibly preallocated before
    /// the root; metadata exhaustion returns `OutOfRange` (Linux `ENOMEM`)
    /// without stranding a page-table frame.
    pub unsafe fn new_for_user() -> Result<Self, AddressSpaceError>;
    /// x86_64: the same, laid out for an IA-32 (compat) task. Its mmap
    /// window is [COMPAT32_MMAP_BASE (0x5555_5000), COMPAT32_MMAP_WINDOW_TOP
    /// (0xFF00_0000)) with a randomized floor, so every kernel-chosen address
    /// (no-hint mmap, mremap move, alias placement) is below
    /// COMPAT32_TASK_SIZE (0xFFFF_E000, Linux IA32_PAGE_OFFSET). The floor
    /// lying under 4 GiB is what marks the layout; fork inherits it.
    pub unsafe fn new_for_user_compat32() -> Result<Self, AddressSpaceError>;
    pub fn is_compat32_layout(&self) -> bool;
    /// Linux `mm->mmap_base` (bottom-up): fixed for the address space's life.
    pub fn mmap_floor(&self) -> u64;
    pub const COMPAT32_TASK_SIZE: u64;       // 0xFFFF_E000
    pub const COMPAT32_MMAP_BASE: u64;       // PAGE_ALIGN(TASK_SIZE_32 / 3)
    pub const COMPAT32_MMAP_WINDOW_TOP: u64; // below the 8 MiB stack reservation
    pub const COMPAT32_MMAP_MIN_ADDR: u64;   // default vm.mmap_min_addr, 64 KiB
    /// Lifetime process PCID/ASID, or zero for the flushing fallback.
    pub fn translation_tag(&self) -> u16;
    /// Stable, never-reused identity of this address-space incarnation.
    /// Const-created empty address spaces allocate it lazily on first use.
    pub fn identity(&self) -> u64;
    /// Scheduler-owned execution-liveness accounting. Attach happens before
    /// task publication; detach happens only after its final poll. Passive Arc
    /// owners do not contribute.
    pub fn scheduler_attach_user_task(&self);
    pub fn scheduler_detach_user_task(&self);
    /// Publish/query the main executable's immutable Linux RLIMIT_DATA charge.
    pub fn set_program_data_bytes(&self, bytes: u64);
    pub fn program_data_bytes(&self) -> u64;
    /// Serialize raw-break validation, Linux resource-limit admission, heap
    /// VMA mutation, and break publication against every CLONE_VM peer.
    /// `NeedPages` requests allocation-free lazy descriptors outside the
    /// IRQ-safe transaction and guarantees no state was changed. A shrink's
    /// unmap of the rounded tail is the caller's `unmap(base, len)`, called
    /// with the VMA transaction held, which makes it with
    /// `punch_fixed_locked_for_syscall` inside its own bookkeeping of the
    /// mappings there (`do_vmi_align_munmap`); its failure keeps the break.
    pub fn update_brk_limited(
        /* ..., */ unmap: impl FnOnce(VirtAddr, u64) -> Result<(), AddressSpaceError>,
    ) -> BrkUpdateResult;
    /// Install this address space's architecture root for the current CPU.
    pub fn activate(&self) -> Result<(), AddressSpaceError>;
    /// Swap out the private anonymous pages of a run (Linux
    /// `shrink_folio_list` for folios mapped here): each page's leaves in this
    /// and, through the reverse map, every other address space become swap
    /// entries, the TLBs are flushed, the mappings' references dropped, and
    /// the pages written and freed. Returns the frames freed. A KSM page goes
    /// from every mapping and then from the stable tree. Pinned and
    /// copy-in-progress pages stay, and so do the zero page and a file's page
    /// that a private file mapping maps; that mapping's copies go like any
    /// anonymous page. A page whose write fails stays in the swap cache, with
    /// its swap entries.
    pub unsafe fn swap_out_private_batch(
        &self,
        base: VirtAddr,
        pages: usize,
    ) -> Result<usize, SwapError>;
    /// Execute selected ranges in bounded batches with partial-progress data.
    pub unsafe fn swap_out_reclaim_plan(
        &self,
        plan: &ReclaimBatchPlan,
    ) -> SwapBatchReport;
    /// Select bounded private-anonymous resident runs with CLOCK ageing.
    /// A region-lock-protected virtual cursor resumes after the last inspected
    /// page and wraps through the address space, so successive bounded passes
    /// do not repeatedly walk an already-swapped low-address prefix.
    pub fn collect_anon_reclaim_candidates(
        &self,
        out: &mut Vec<ReclaimRangeCandidate>,
        max_pages: usize,
    );
    /// Materialize every recorded base-page region; used for exec build and
    /// callers that explicitly require eager population.
    pub unsafe fn materialize(&self) -> Result<(), AddressSpaceError>;
    /// Duplicate region ownership for fork-style COW. Present parent leaves
    /// whose frames become newly shared are write-protected before return.
    /// Ordinary child leaves may remain absent and fault in from retained
    /// Region backing; huge mappings are copied and installed eagerly.
    /// DONTCOPY VMAs (base-page or hugetlb) are left out; a WIPEONFORK VMA
    /// comes with no page, swap entry or guard marker (`dup_mmap`).
    pub unsafe fn clone_for_fork(&self) -> Result<Self, AddressSpaceError>;
    /// Back one anonymous/file-demand page. An already-backed not-present
    /// fault fallibly reserves the rmap hash row and any alias capacity before
    /// attempting one root-locked leaf install. Success consumes that reservation
    /// without allocation and registers the rmap (without an x86 invalidation
    /// for a non-present-to-present transition), while `AlreadyMapped` performs
    /// the architecture-local invalidation and retries without duplicating
    /// ownership. Anonymous reserve refusal returns
    /// `AddressSpaceError::ReclaimPressure(ReclaimTicket)` only after its page
    /// claim and all address-space/allocator locks have been released;
    /// `Unmapped` and `OutOfRange` retain their non-reclaim meanings.
    ///
    /// A FILE_DEMAND page comes from the hook installed with
    /// `install_file_fault_hook(fn(address_space_id: u64, vaddr: u64)
    ///     -> Result<u64, FileFaultError>)`,
    /// whose error keeps Linux's `vm_fault_t` meaning:
    /// `FileFaultError::NoOwner` → `Unmapped` (SIGSEGV);
    /// `FileFaultError::Bus` → `AddressSpaceError::Bus` — the file refused a
    /// mapped page (past EOF, out of space, I/O error; `VM_FAULT_SIGBUS`),
    /// delivered as SIGBUS/BUS_ADRERR; `FileFaultError::NoMemory` →
    /// `ReclaimPressure` (`VM_FAULT_OOM`: wait for reclaim, retry), or
    /// `OutOfRange` when no reclaim can be requested. No failure backs the page.
    /// `address_space_id` is the stable [`AddressSpace::identity`] of the
    /// faulting root, not an implicit "currently active" address space: a
    /// ptrace tracer may materialize a stopped tracee's FILE_DEMAND page while
    /// the tracer's root is active. The file hook must use this identity when
    /// selecting the mapping owner, so page contents and accounting remain
    /// scoped to the tracee.
    ///
    /// A page carrying an `MADV_GUARD_INSTALL` marker returns
    /// `AddressSpaceError::GuardPage` (`VM_FAULT_SIGSEGV`, delivered as
    /// SIGSEGV/SEGV_MAPERR; a kernel user copy over it is EFAULT) and is never
    /// backed, swapped in, or remapped while the marker stands.
    ///
    /// `demand_alloc_page` is the kernel's own backing of a page: always a
    /// page of its own, never the zero page. A fault, populate, GUP and a
    /// remote access go through `demand_alloc_page_for_fault` and the
    /// population paths, which follow Linux's zero-page rule (below).
    pub unsafe fn demand_alloc_page(
        &self,
        vaddr: VirtAddr,
    ) -> Result<(), AddressSpaceError>;
    /// The fault-serving twin of `demand_alloc_page`: identical, except the
    /// faulting task's id rides along as `fault_task` so the resolution can
    /// be counted as a minor or major fault for that task (swap-in, and a
    /// wait for the peer that reads the file page: major; already-backed
    /// repair, device-revoke refault and anonymous zero fill: minor; a file
    /// page: by whether it had to be read, counted inside
    /// `demand_frame_inner`). `fault_task == 0` means that no instruction
    /// faulted (mlock, GUP, remote access): a page that is brought in counts
    /// for the calling task, as on Linux, but not for perf.
    ///
    /// `access` says whether the fault was a load or a store: a store to a
    /// writable page gets a writable, dirty leaf at once and does not fault
    /// again; `demand_alloc_page` is a load.
    ///
    /// **The zero page** (`do_anonymous_page`). A load (`PageAccess::Read`,
    /// `Around`, and `Populate` where population does not store) from
    /// private anonymous write-back memory (not `SHARED`, `FILE_DEMAND`,
    /// `SYSV_SHM`, `LOCK_EXEMPT` or `EXTERNAL_REFS`) maps
    /// `frame::zero_page()` read-only instead of a page of its own; a store,
    /// forced or not, never does. Region.phys names the zero page like any
    /// other frame, so the leaf↔backing invariant and every path keyed on
    /// it (munmap, mprotect, mremap, fork, teardown) handle it unchanged,
    /// while `frame::is_zero_page` (`is_zero_pfn`) makes every consumer of
    /// the frame treat it as `vm_normal_page` NULL: `free_frame` and the
    /// batch frees never free it; `cow::count` reports it shared
    /// (`ZERO_PAGE_REFS`) and its increments, decrements, pins and fork
    /// retains keep no count (`try_grab_folio` does not pin it); `rmap`
    /// keeps no owner for it; it is in no RSS (`resident_count`, the fault,
    /// batch, munmap and DONTNEED paths); no leaf of it is ever writable
    /// (`user_page_writable`, `user_leaf_flags`), so the first store copies
    /// it (`cow_split_mode`, `wp_page_copy`, adding the copy to RSS), and a
    /// forced remote write copies it first (`write_needs_private_copy`).
    /// MADV_FREE, MADV_COLD/PAGEOUT, swap, NUMA hinting, numa_maps,
    /// migration (`AddressSpaceError::ZeroPage`: move_pages `-EFAULT`,
    /// mbind/migrate_pages skip it), compaction (no owner: unmovable) and
    /// KSM's scan pass it by; pagemap reports it present with its frame and
    /// `PageView::SPECIAL` (never exclusive, not in smaps Rss); a coredump
    /// writes it as a hole (`FOLL_DUMP`). mlock and `MAP_POPULATE` of a
    /// private writable mapping break it (`populate_vma_page_range` with
    /// `FOLL_WRITE`); `pin_user_page` pins are long-term
    /// (`FOLL_LONGTERM`, DRM userptr), so a read pin unshares it as
    /// `gup_must_unshare` does in a COW mapping.
    ///
    /// It is one frame of RAM taken from the allocator the first time it is
    /// asked for and never returned, rather than `empty_zero_page` in the
    /// kernel image, so that the user leaf maps ordinary user RAM with no
    /// kernel-image domain tag or attribute; the special leaf Linux makes
    /// with `pte_mkspecial` is the region's backing plus `is_zero_page`.
    /// NARF has no anonymous THP, so there is no huge zero folio.
    ///
    /// pub unsafe fn demand_alloc_page_for_fault(
    ///     &self,
    ///     vaddr: VirtAddr,
    ///     access: PageAccess,
    ///     fault_task: u64,
    /// ) -> Result<(), AddressSpaceError>;
    /// When a peer owns the exact page's demand ticket, release the region
    /// lock and wait through `install_demand_page_wait_hook` before retrying
    /// the instruction. It is not a resolved fault while that ticket is live.
    /// Registration and ticket recheck share the region lock with retirement.
    /// Publish, failure, cancellation and overlapping VMA removal wake every
    /// waiter on that ticket; replacement tickets and other mms cannot alias.
    /// Each DemandPageWait carries its own wait-queue entry, linked into one
    /// of 256 hashed queues (Linux `folio_wait_table`) on first pending poll
    /// and unlinked on drop: no capacity, no allocation. A polled wait is
    /// !Unpin and stays pinned until dropped. Wakes occur by reference
    /// under the region lock and require IRQ-safe wakers. The parking hook
    /// records the pinned wait with the scheduler (stackful::StackWait,
    /// detach = DemandPageWait::detach_raw) so a task dropped mid-park has
    /// its entry unlinked before its stack is retired.
    ///
    /// pub unsafe fn DemandPageWait::detach_raw(wait: *const ());
    /// The installed task-layer hook parks without any AS lock, checks fatal
    /// signals, and fails when it cannot park; it never spins an executor.
    ///
    /// pub type DemandPageWaitHook = for<'a> fn(DemandPageWait<'a>)
    ///     -> Result<(), AddressSpaceError>;
    /// pub fn install_demand_page_wait_hook(hook: DemandPageWaitHook);
    /// Bulk demand paging (#737): claim, fill, and install every
    /// claimable page of `[vaddr, vaddr + pages * 4096)` as one
    /// operation, returning how many pages were installed. The claim
    /// set is taken in a single region-lock acquisition — a ticket for
    /// every page a single fault would own; backed, in-progress,
    /// guarded, `PROT_NONE`, swap-owned, and out-of-region pages are
    /// skipped. `FILE_DEMAND` pages are filled by the batch hook
    /// installed with `install_file_batch_fault_hook(
    ///     fn(address_space_id: u64, first_vaddr: u64, out: &mut [u64]))`
    /// — one call per contiguous claimed run; a slot left zero is a
    /// per-page refusal. Other pages are demand-zero frames. Every
    /// filled page is published through the single fault's own
    /// finish transaction, so a batch-installed page is
    /// indistinguishable from a faulted one.
    ///
    /// The batch is advisory: it reports a count, never an error, and
    /// a skipped page faults later through `demand_alloc_page`, which
    /// keeps its all-or-nothing (fatal) semantics — the batch must
    /// never serve the faulting page itself. The batch hook is
    /// fill-only: it must not install leaves or call back into any
    /// demand entry point, which keeps bulk faulting acyclic by
    /// construction (no recursion guard exists or is needed).
    pub unsafe fn demand_alloc_range(
        &self,
        vaddr: VirtAddr,
        pages: u64,
    ) -> usize;
    /// Resolve a store that a present leaf did not allow (`do_wp_page`): COW,
    /// the write notification of a file's page, soft-dirty tracking, a
    /// driver's `pfn_mkwrite`. `true`: run it again.
    pub unsafe fn resolve_write_fault(&self, vaddr: VirtAddr) -> bool;
    /// The same, saying why not: `Retry`, `Refused` (SIGSEGV) or `Bus` (a
    /// PFN_MKWRITE mapping's driver refused the first store to the page,
    /// `VM_FAULT_SIGBUS`: SIGBUS, EFAULT for a kernel access). The driver is
    /// asked with no lock of the address space held, through
    /// `install_pfn_mkwrite_hook(fn(address_space_id: u64, vaddr: u64) ->
    /// bool)`; uninstalled, it allows every store. Both trap handlers call
    /// this.
    pub unsafe fn write_fault(&self, vaddr: VirtAddr) -> WriteFault;
    /// Rebuild the leaf of one page for `access` from what the region says now
    /// (`wp_page_reuse`, `do_numa_page`). A leaf of the same frame is changed in
    /// place and keeps its state.
    pub unsafe fn remap_page(&self, vaddr: VirtAddr, access: PageAccess)
        -> Result<(), AddressSpaceError>;
    /// aarch64: `set_access_flags_4kb` on this address space. Takes no region
    /// lock.
    pub fn record_access(&self, vaddr: VirtAddr, write: bool) -> AccessFault;
    /// `madvise(MADV_FREE)`: the pages become clean, old and LAZY_FREE, and keep
    /// their write access and their soft-dirty state; swap entries are freed. A
    /// LOCKED or not private anonymous VMA stops the walk with `OutOfRange`
    /// (EINVAL) after the earlier ones were processed.
    ///
    /// All the advices that discard pages follow `madvise_walk_vmas`: a hole is
    /// `Unmapped` (ENOMEM) once the whole range was walked, with the mapped parts
    /// on both sides of it done.
    pub fn madvise_free(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError>;
    /// `madvise(MADV_DONTNEED)`: private pages and swap entries are released at
    /// once. The pages of a SHARED VMA are their object's: their leaves go
    /// (`zap_page_range_single`), a written shmem leaf leaving its page dirty,
    /// and soft-dirty goes with the leaf. A VMA that faults its pages in from
    /// its file (`FILE_DEMAND`) gives up its references and RSS for them, and
    /// the next access finds them in the file again; one whose pages were handed
    /// over whole (a SysV attach) keeps them recorded and maps the same page at
    /// the next access. A LOCKED, device or hugetlb VMA stops the walk with
    /// `OutOfRange` (EINVAL); `madvise_dontneed_locked`
    /// (`MADV_DONTNEED_LOCKED`) takes LOCKED ones.
    pub fn madvise_dontneed(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError>;
    pub fn madvise_dontneed_locked(&self, base: VirtAddr, len: u64)
        -> Result<(), AddressSpaceError>;
    /// Free lazily freed pages that nobody wrote since. One that was read since
    /// the last pass stays for this one (`folio_check_references`).
    pub fn discard_lazyfree_pages(&self, max_pages: usize) -> usize;
    /// `madvise(MADV_COLD)` / `madvise(MADV_PAGEOUT)`
    /// (`madvise_cold_or_pageout_pte_range`): of the pages that only this
    /// mapping maps, COLD clears the young state in leaf and marks and flushes
    /// the translations, so reclaim's next pass takes them first; PAGEOUT
    /// reclaims the anonymous ones now, ignoring references: a clean lazily
    /// freed page is freed, the others go to swap through the swap cache.
    /// Pages that other mappings have too (a KSM page that others map
    /// included) and pinned ones stay, and so do file pages
    /// (`pageout_anon_only_filter`). A LOCKED, device or hugetlb VMA stops the
    /// walk with `OutOfRange` (EINVAL, `can_madv_lru_vma`).
    pub fn madvise_cold(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError>;
    pub fn madvise_pageout(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError>;
    /// `madvise(MADV_GUARD_INSTALL)` / `madvise(MADV_GUARD_REMOVE)`
    /// (`mm/madvise.c`). Markers are per page and keyed by VA, like Linux's
    /// guard PTE markers: fork copies them, mremap moves them (a truncated
    /// tail drops its own), munmap/MAP_FIXED/brk shrink drop them, and
    /// splits, merges, mprotect and MADV_DONTNEED/FREE keep them. Install
    /// zaps the range as MADV_DONTNEED does, and no installer (fault repair,
    /// `materialize`, mprotect, mremap) maps a guarded page until the marker is
    /// removed.
    /// Populate (mlock, MAP_POPULATE) skips guarded pages.
    ///
    /// Errors follow `madvise_walk_vmas`: VMAs are visited in order; a
    /// `VM_SPECIAL` VMA (LOCK_EXEMPT without FILE_DEMAND: a device's or a
    /// driver's memory, the vDSO, a stack guard gap; a mapping of a file's cache
    /// is not one) or a hugetlb VMA — or, for install only, a LOCKED one —
    /// stops the walk with `OutOfRange` (EINVAL) after the
    /// earlier VMAs were processed; a hole is `Unmapped` (ENOMEM) once the
    /// whole range has been walked. A misaligned start is
    /// `AlignmentMismatch` (EINVAL).
    pub fn madvise_guard_install(&self, base: VirtAddr, len: u64)
        -> Result<(), AddressSpaceError>;
    pub fn madvise_guard_remove(&self, base: VirtAddr, len: u64)
        -> Result<(), AddressSpaceError>;
    /// madvise(MADV_DONTFORK, DOFORK, WIPEONFORK, KEEPONFORK, DONTDUMP,
    /// DODUMP): `madvise_walk_vmas` setting or clearing DONTCOPY, WIPEONFORK
    /// or DONTDUMP, splitting the VMAs at the range's ends where the flag
    /// changes (a hugetlb one only on a huge page boundary). The refusals of
    /// `madvise_vma_behavior` (DOFORK on VM_SPECIAL or hugetlb, WIPEONFORK on
    /// a file or shared VMA, DODUMP on VM_SPECIAL but hugetlb) and a split
    /// that `unsplittable` (the driver's `may_split`) or a huge page boundary
    /// refuses end the walk with `OutOfRange` (EINVAL) after the VMAs before;
    /// a hole is `Unmapped` (ENOMEM) once the rest is done; a split without
    /// memory is `AllocationFailed` (EAGAIN). `VmaFlagAdvice` is one of
    /// DontFork, DoFork, WipeOnFork, KeepOnFork, DontDump, DoDump.
    pub fn madvise_vma_flags(&self, base: VirtAddr, len: u64, advice: VmaFlagAdvice,
        unsplittable: &[(u64, u64)]) -> Result<(), AddressSpaceError>;
    /// The first gapless run of VMAs in `[lo, hi)`, clipped to it.
    pub fn next_mapped_span(&self, lo: u64, hi: u64) -> Option<(u64, u64)>;
    /// Whether the page containing `va` carries a guard marker.
    pub fn is_guard_page(&self, va: VirtAddr) -> bool;
    /// Materialize only current regions intersecting a page-aligned user range.
    /// The region lock is held through the page-table walk.
    pub unsafe fn materialize_range(
        &self,
        base: VirtAddr,
        len: u64,
    ) -> Result<(), AddressSpaceError>;
    /// Materialize/rollback only if the receipt's address-space incarnation
    /// and opaque publication generation still name the exact VMA.
    /// Replacement, splitting, relocation, and use against another address
    /// space return `StaleMapping` without touching the successor.
    pub unsafe fn materialize_mapping(
        &self, receipt: MappingReceipt,
    ) -> Result<(), AddressSpaceError>;
    pub fn rollback_mapping(
        &self, receipt: MappingReceipt,
    ) -> Result<(), AddressSpaceError>;
    /// Atomically changes a completely-covered rounded range across ordinary
    /// and hardware-huge VMAs. Base-page index capacity, sparse-backing
    /// boundary windows, and swap state are preflighted before any permission
    /// or huge-leaf change; allocation failure leaves the VMA tree unchanged,
    /// and internal VMA flags survive a successful split. A page in swap or
    /// on its way there has a swap entry and no leaf to change, and needs no
    /// wait (`change_pte_range`). Given permissions alone it leaves every
    /// mapping its protection key (`pkeys::Protection`).
    pub fn mprotect_range(
        &self, base: VirtAddr, len: u64, new_perms: impl Into<pkeys::Protection>,
    ) -> Result<(), AddressSpaceError>;
    /// The protection keys that the program has allocated. `clone_for_fork`
    /// copies them to the child.
    pub fn protection_keys(&self) -> &pkeys::ProtectionKeys;
    /// The key that forbids a thread with `pkru` a load or store at `vaddr`
    /// (`arch_vma_access_permitted`).
    #[cfg(target_arch = "x86_64")]
    pub fn refusing_key(&self, vaddr: VirtAddr, write: bool, pkru: u32) -> Option<u8>;
    /// Install real architecture huge/block leaves and take frame ownership.
    pub unsafe fn map_huge_region(
        &self,
        region: HugeRegion,
    ) -> Result<(), AddressSpaceError>;
    /// Remove an exact huge mapping and return its backing to the pool;
    /// the length it had.
    pub fn unmap_huge_region(&self, base: VirtAddr)
        -> Result<u64, AddressSpaceError>;
    /// Fault in the pages of the hugetlb VMAs in `[lo, hi)` not there yet
    /// (`MAP_POPULATE`, a locked `mmap`, `mlock`); best effort. Demand
    /// faults reach a hugetlb VMA through `demand_alloc_page*` too.
    pub fn populate_hugetlb_range(&self, lo: u64, hi: u64);
    /// `MADV_DONTNEED(_LOCKED)` takes hugetlb VMAs too: the start in one has
    /// to be on a huge page boundary (EINVAL), the end in it rounds down to
    /// one; a private mapping's pages go back to the pool, a shared one's
    /// keep their data and are mapped again at the next fault. `munmap` and a
    /// `MAP_FIXED` replacement split a hugetlb VMA on huge page boundaries
    /// only (EINVAL elsewhere).
    /// `mremap` move of `[old, old + len)`, inside one hugetlb VMA, to the
    /// unmapped `[new, new + len)`, both on huge page boundaries: the VMA
    /// splits at the range's ends, and pages, leaves and the reservation they
    /// still owe go along. Caller holds the VMA transaction.
    pub unsafe fn move_hugetlb_locked(&self, old: VirtAddr, len: u64, new: VirtAddr)
        -> Result<(), AddressSpaceError>;
    /// The `[start, end)` of the hugetlb VMA containing `va`, if any
    pub fn hugetlb_vma_at(&self, va: VirtAddr) -> Option<(u64, u64)>;
    /// The page size of the hugetlb VMA containing `va`, if any
    /// (`huge_page_size(hstate_vma(vma))`; mremap's `align_hugetlb`).
    pub fn hugetlb_page_size_at(&self, va: VirtAddr) -> Option<u64>;
    /// Final-process exit teardown for an address space which was never shared
    /// with CLONE_VM. Retires every user mapping and empty intermediate page
    /// table while retaining the root and PCID/ASID until final Drop. Refuses a
    /// vm-shared address space and is idempotent.
    ///
    /// Safety: no task may execute user code in this address space again, and
    /// all exit-time user-memory accesses must already be complete.
    pub unsafe fn reclaim_unshared_on_exit(&self) -> usize;
    /// Reap resident private base pages after the OOM policy has initiated
    /// SIGKILL. `_owned` proceeds only when the scheduler-maintained live-task
    /// count is zero; passive Arc owners may remain. This prevents an IRQ-
    /// disabled region-lock waiter from blocking the cross-CPU TLB-shootdown
    /// acknowledgement. Private LOCKED pages are included; SHARED borrowed
    /// backing and huge mappings remain for normal exit teardown; the swap
    /// entries of the private mappings are given up with their leaves
    /// (`zap_pte_range` → `swap_put_entries_direct`).
    pub fn reap_anonymous(&self) -> usize;
    pub fn reap_anonymous_owned(&self) -> ReapOutcome;
    /// Test membership across both base-page and hardware huge-page regions.
    pub fn contains_address(&self, vaddr: VirtAddr) -> bool;
    /// Return the registered hardware leaf size (4 KiB, 2 MiB, or 1 GiB).
    pub fn mapped_page_size(&self, vaddr: VirtAddr) -> Option<u64>;
    /// Sum base-page and hardware-huge VMA spans without allocation.
    pub fn mapped_bytes(&self) -> u64;
    /// Allocation-free mapped/resident/writable-nonexec/locked counters,
    /// plus data+stack bytes and resident external RAM (file/shmem) pages.
    /// Private file copies and fork COW pages are anonymous RSS; device PFNs
    /// and special non-pinnable mappings do not count as file/shmem RSS.
    /// Also stack, code and hugetlb bytes, swapped pages, the shmem part of
    /// the resident pages (`RegionPerms::{SHMEM, SYSV_SHM}`), and the most
    /// that `mapped_bytes` and `resident_pages` have been (VmPeak, VmHWM).
    pub fn memory_stats(&self) -> AddressSpaceMemoryStats;
    /// `/proc/<pid>/pagemap` and `smaps`, page by page: present, swapped,
    /// file, special, guard, young, dirty, soft-dirty, lazyfree, hugetlb, with
    /// the frame and how many address spaces map it. Holds the region lock for
    /// at most one leaf table's worth of pages. `pagemap::entry` makes the
    /// file's 64-bit entry of one.
    pub fn page_views(&self, start: VirtAddr, out: &mut [PageView]);
    /// `struct mem_size_stats` of one mapping.
    pub fn mem_size_stats(&self, region: &RegionMetadata) -> MemSizeStats;
    /// `/proc/<pid>/clear_refs`: forget which pages were touched (all,
    /// anonymous, file), which were written (soft-dirty), or the peak RSS.
    /// Soft-dirty does nothing on aarch64, as on arm64 Linux. The pages of a
    /// device mapping (`VM_PFNMAP`: LOCK_EXEMPT without PINNABLE_RAM) are
    /// left alone (`clear_refs_test_walk`); soft-dirty makes it SOFT_CLEAN
    /// like every mapping (`clear_refs_write`).
    pub fn clear_refs(&self, what: ClearRefs);
    /// Non-owning (base, len, perms) records for maps. Copies no backing
    /// vectors and performs no page, refcount, or NUMA walk. Allocation and
    /// sorting happen outside the region locks. Each table's metadata copy
    /// is locked; base and huge tables are observed separately. Like the
    /// diagnostic NUMA snapshot, allocation failure may return a short list.
    pub fn regions_metadata_snapshot(&self) -> Vec<RegionMetadata>;
    /// Length of the base-page or hardware-huge region starting at `base`.
    pub fn region_len_at_base(&self, base: VirtAddr) -> Option<u64>;
    /// Copy resident bytes through owned physical backing without user faults.
    pub fn copy_user_bytes_nofault(&self, vaddr: VirtAddr, dst: &mut [u8])
        -> usize;
    /// Retain readable RAM under its mapping lock (`pin_user_pages`), faulting
    /// it in if it is not there. Returns None for holes, unreadable mappings and
    /// special/device mappings. `access` says what the pin is for; one for
    /// writing counts as a store, and takes a page that a store would reach: it
    /// breaks COW sharing, and is refused where the mapping is read-only
    /// (`can_follow_write_pte`). One for reading of a private page that others
    /// map too (fork) first gives this process its own copy, as an unshare
    /// fault does (`gup_must_unshare`, `FAULT_FLAG_UNSHARE`): pins, references
    /// and the swap cache's reference aside, the page must be this mapping's
    /// alone. The address space is the running thread's, and its protection
    /// keys have to permit the access (`arch_vma_access_permitted`).
    pub fn pin_user_page(&self, vaddr: VirtAddr, access: PageAccess) -> Option<UserPagePin>;
    /// [`pin_user_page`] with `FOLL_GET` (`get_user_pages`,
    /// `iov_iter_get_pages2`): no unshare, a page shared since fork stays so.
    pub fn get_user_page(&self, vaddr: VirtAddr, access: PageAccess) -> Option<UserPagePin>;
    /// The same for an access that is not the running thread's: another address
    /// space, or a device that mirrors this one (`FOLL_REMOTE`,
    /// `FAULT_FLAG_REMOTE`). No protection keys apply.
    pub fn pin_user_page_remote(&self, vaddr: VirtAddr, access: PageAccess)
        -> Option<UserPagePin>;
    /// Linux `access_remote_vm` / GUP-for-another-mm over the region table
    /// (never the target's leaves): copies between `buf` (`RemoteBuf::Read`
    /// or `Write`) and this AS, returning the bytes moved before the first
    /// inaccessible page. `RemoteAccess { write, force, expand_stack }`
    /// mirrors FOLL_WRITE, FOLL_FORCE (`check_vma_flags`: PROT_NONE and
    /// read-only private VMAs admitted; shared non-VM_WRITE and
    /// SHARED|LOCK_EXEMPT non-RAM (VM_IO/VM_PFNMAP) refused) and
    /// `__access_remote_vm`'s `expand_stack` under the caller's limits.
    /// Lazy, file and swapped pages fault in through the demand path (a
    /// forced PROT_NONE page gets a frame but no leaf); a write breaks COW
    /// in this AS only and repoints its leaf with a broadcast flush.
    pub unsafe fn access_remote(&self, addr: u64, buf: RemoteBuf<'_>,
        access: RemoteAccess) -> usize;
    /// The one way a kernel writer that does not store through this address
    /// space's own page tables (exec's stack and TLS staging, the loader's
    /// relocations, an exiting task's `clear_child_tid`) writes user
    /// memory: `get_user_pages(FOLL_WRITE)` (`| FOLL_FORCE` when `force`)
    /// through `access_remote`'s page resolution, so the store reaches a
    /// page that a write fault would have given it: never the zero page, a
    /// frame shared since fork, or a clean shared file page whose owner has
    /// not heard of the store. `store` runs under the region lock on the
    /// rest of the page. Translating a user address and writing the frame
    /// found there is not allowed anywhere; in debug builds
    /// `PhysAddr::kernel_mut_ptr` asserts that it never makes a writable
    /// alias of the zero page, and reads take `kernel_ptr`.
    pub unsafe fn with_user_page_for_write<R>(&self, addr: u64, force: bool,
        store: impl FnOnce(&mut [u8]) -> R) -> Option<R>;
    /// The same for `bytes` across pages; whether all of them landed.
    pub unsafe fn write_user_bytes(&self, addr: u64, bytes: &[u8], force: bool) -> bool;
    /// Non-owning per-region resident-page counts grouped by SRAT node.
    pub fn numa_regions_snapshot(&self) -> Vec<NumaRegionSnapshot>;
    /// One mincore-shaped residency byte per rounded base page; holes fail.
    pub fn residency_range(&self, base: VirtAddr, len: u64)
        -> Result<Vec<u8>, AddressSpaceError>;
    /// Move one complete private base-page region without copying resident
    /// bytes; shrink drops tail ownership, growth appends lazy pages.
    pub unsafe fn relocate_region(
        &self,
        old_base: VirtAddr,
        old_len: u64,
        new_base: VirtAddr,
        new_len: u64,
    ) -> Result<(), AddressSpaceError>;
    /// Publish LOCKED on the mapped prefix, then eagerly populate it. Boundary
    /// split metadata is preflighted and returns `AllocationFailed` without
    /// changing VMA flags or accounting. A later coverage hole, or a mapping
    /// that the caller may not access (`PageAccess::permitted`), returns
    /// `Unmapped` without rolling back the earlier mapped-prefix flags;
    /// malformed arithmetic returns `OutOfRange`; data-page allocation or
    /// installation failure returns `LockFailed` and retains LOCKED.
    pub fn mlock_range(&self, base: VirtAddr, len: u64)
        -> Result<(), AddressSpaceError>;
    /// Limit-enforcing eager lock with a caller-supplied fatal-signal probe.
    /// The O(1) probe runs lock-free before each page population; cancellation
    /// returns `LockFailed` without rolling back already-published LOCKED flags.
    pub fn mlock_range_limited_interruptible(
        &self, base: VirtAddr, len: u64, limit_bytes: u64,
        bypass_limit: bool, should_abort: impl FnMut() -> bool,
    ) -> Result<(), AddressSpaceError>;
    /// Pin exactly the rounded mapped range without populating lazy pages.
    pub fn mlock_range_onfault(&self, base: VirtAddr, len: u64)
        -> Result<(), AddressSpaceError>;
    /// Unpin exactly the rounded mapped range without discarding backing.
    pub fn munlock_range(&self, base: VirtAddr, len: u64)
        -> Result<(), AddressSpaceError>;
    /// Address-space default inherited by newly-created ordinary VMAs.
    pub fn future_lock_policy(&self) -> FutureLockPolicy;
    /// Atomically replace the future policy and optionally the current mode.
    pub fn update_mlockall(
        &self,
        current: Option<FutureLockPolicy>,
        future: FutureLockPolicy,
    ) -> Result<(), AddressSpaceError>;
    /// Same transition with atomic RLIMIT_MEMLOCK admission.
    pub fn update_mlockall_limited(
        &self,
        current: Option<FutureLockPolicy>,
        future: FutureLockPolicy,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError>;
    /// Limit-enforcing MCL transition whose eager CURRENT population observes
    /// the same caller-supplied fatal-signal probe as mlock.
    pub fn update_mlockall_limited_interruptible(
        &self, current: Option<FutureLockPolicy>, future: FutureLockPolicy,
        limit_bytes: u64, bypass_limit: bool,
        should_abort: impl FnMut() -> bool,
    ) -> Result<(), AddressSpaceError>;
    /// Clear current and future memory locking atomically.
    pub fn munlock_all(&self) -> Result<(), AddressSpaceError>;
    /// Publish an ordinary VMA with atomic future-lock/rlimit admission.
    pub fn map_region_limited(
        &self, region: Region, explicit_lock: bool,
        limit_bytes: u64, bypass_limit: bool,
    ) -> Result<(), AddressSpaceError>;
    /// Publish an ordinary private anonymous VMA. Compatible neighbours are
    /// coalesced best-effort while preserving each materialized page's virtual
    /// offset; padding needed before appending a resident prefix is fallible.
    /// COW is retained but ignored for compatibility because its authority is
    /// per backing page.
    pub fn map_private_anonymous_region_limited(
        &self, region: Region, explicit_lock: bool,
        limit_bytes: u64, bypass_limit: bool,
    ) -> Result<(), AddressSpaceError>;
    /// Atomically select a reusable aligned mmap gap and publish an ordinary
    /// private anonymous VMA; a free non-zero hint wins, otherwise the current
    /// mmap high-water candidate is tried before falling back to the first
    /// suitable gap at or above the address space's mmap window base
    /// (MMAP_CURSOR_BASE, or COMPAT32_MMAP_BASE for a compat layout) and
    /// ending at or below the window top.
    pub fn map_private_anonymous_region_anywhere_limited(
        &self, region: Region, hint: VirtAddr, align: u64,
        explicit_lock: bool, limit_bytes: u64, bypass_limit: bool,
    ) -> Result<VirtAddr, AddressSpaceError>;
    /// Select the first aligned free mmap interval while a caller-held VMA
    /// transaction keeps it stable through publication. Selection does not
    /// consume the monotonic compatibility cursor on later failure.
    pub unsafe fn mmap_unmapped_candidate_locked(
        &self, len: u64, align: u64,
    ) -> Result<VirtAddr, AddressSpaceError>;
    /// Transaction-held MAP_FIXED_NOREPLACE private-anonymous counterpart.
    /// Exact-address overlap is decided non-destructively while the caller
    /// holds the VMA transaction; no mapping receipt escapes coalescing.
    pub unsafe fn map_private_anonymous_region_locked_limited(
        &self, region: Region, explicit_lock: bool,
        limit_bytes: u64, bypass_limit: bool,
    ) -> Result<(), AddressSpaceError>;
    /// Transaction-held destructive MAP_FIXED private-anonymous counterpart.
    /// Admission precedes target retirement; no mapping receipt escapes
    /// coalescing.
    pub unsafe fn replace_private_anonymous_region_locked_limited(
        &self, region: Region, explicit_lock: bool,
        limit_bytes: u64, bypass_limit: bool,
    ) -> Result<(), AddressSpaceError>;
    /// Receipt-returning variants bind deferred completion to the exact VMA
    /// publication rather than only its reusable base/length coordinates.
    pub fn map_region_limited_receipt(/* ... */)
        -> Result<MappingReceipt, AddressSpaceError>;
    /// MAP_FIXED counterpart: admission precedes target retirement.
    pub fn replace_region_limited(
        &self, region: Region, explicit_lock: bool,
        limit_bytes: u64, bypass_limit: bool,
    ) -> Result<(), AddressSpaceError>;
    /// Run a VMA/external-owner transaction in VMA -> owner lock order.
    pub fn with_vma_transaction<R>(&self, op: impl FnOnce() -> R) -> R;
    /// Serialize ordinary shared-alias publication and retirement for one
    /// address-space incarnation against cross-address-space migration.
    pub fn with_address_space_shared_mapping_transaction<R>(
        address_space_id: u64, op: impl FnOnce() -> R,
    ) -> R;
    /// Exclude shared-alias mutations in every address space. Reserved for
    /// operations, such as MOVE_ALL page migration, which update all aliases.
    pub fn with_shared_mapping_transaction<R>(op: impl FnOnce() -> R) -> R;
    /// Allocation-free exact-VMA classification while that transaction is
    /// held; returns only Copy permissions, never proportional backing.
    pub unsafe fn exact_region_perms_locked(/* ... */)
        -> Option<RegionPerms>;
    /// Allocation-free classification of a sub-VMA interval (or containing
    /// VMA for len==0) while the same transaction is held.
    pub unsafe fn region_perms_covering_locked(/* ... */)
        -> Option<RegionPerms>;
    /// Allocation-free test for a permission/provenance marker on any VMA
    /// overlapping a range while the same transaction is held.
    pub unsafe fn range_intersects_perms_locked(/* ... */) -> bool;
    /// The bytes from `base` to the end of the VMA containing it, under the
    /// VMA transaction (what a shared duplicate can take from its source).
    pub unsafe fn region_extent_from_locked(&self, base: VirtAddr) -> Option<u64>;
    /// Read, but do not consume, the default mmap candidate while the VMA
    /// transaction is held: the high-water cursor when that interval is free,
    /// otherwise the first free hole above the floor (`MappingLimit` only
    /// when no gap fits). Successful publication advances the cursor.
    pub unsafe fn mmap_cursor_candidate_locked(/* ... */)
        -> Result<VirtAddr, AddressSpaceError>;
    /// Linux `get_unmapped_area` for a no-hint mapping whose backing is
    /// prepared for an exact base before publication (file, shared, device,
    /// huge, SysV attach): the high-water candidate when free, else the first
    /// aligned hole above the floor, skipping VMAs and other held placements.
    /// `None` (ENOMEM) only when no gap of that length lies in the window.
    pub fn place_mmap_va(&self, bytes: u64, align: u64) -> Option<MmapPlacement<'_>>;
    /// Monotonic cursor bump for the exec-time loader in a fresh address
    /// space; never returns VA. Runtime no-hint mappings use place_mmap_va.
    pub fn reserve_mmap_va_aligned(&self, bytes: u64, align: u64) -> u64;
}

/// An interval held by `place_mmap_va` for one mapping attempt. Every gap
/// search treats it as occupied until it drops; publish at `base()` first,
/// and dropping it after a failure returns the interval.
pub struct MmapPlacement<'a> { /* address space, [base, end) */ }
impl MmapPlacement<'_> {
    pub const fn base(&self) -> u64;
}

impl AddressSpace {
    /// Shared insertion/replacement variants require VMA then shared-owner
    /// transactions to remain held across the external backing snapshot.
    pub unsafe fn map_shared_region_locked_limited(/* ... */)
        -> Result<(), AddressSpaceError>;
    pub unsafe fn replace_shared_region_locked_limited(/* ... */)
        -> Result<(), AddressSpaceError>;
    /// Transaction-held receipt variants let an external owner be registered
    /// before the VMA transaction is released. FILE_DEMAND faults may observe
    /// the VMA during this interval, but block on that owner transaction until
    /// registration completes.
    pub unsafe fn map_region_locked_limited_receipt(/* ... */)
        -> Result<MappingReceipt, AddressSpaceError>;
    pub unsafe fn replace_region_locked_limited_receipt(/* ... */)
        -> Result<MappingReceipt, AddressSpaceError>;
    /// Locked VMA resize/move admits growth against an explicit MremapLimits
    /// snapshot (MEMLOCK, AS, DATA soft+hard) before mutation. Proportional
    /// exact-scatter backing-vector metadata and arena-backed VMA index nodes
    /// are fallibly reserved before publication; a demand-zero sparse tail
    /// grows without proportional descriptors. Exhaustion returns
    /// `AllocationFailed` without changing the source.
    /// Eager population occurs only after the IRQ-safe transaction is released.
    /// In-place growth fails with `Overlap` when the extension intersects a
    /// regular region, a hugetlb region, or an interval an `MmapPlacement`
    /// holds (Linux `vma_expandable`); mremap then moves or returns ENOMEM.
    pub fn grow_region_limited(/* ... */) -> Result<(), AddressSpaceError>;
    pub unsafe fn grow_region_locked_limited(/* ... */)
        -> Result<Option<(u64, u64)>, AddressSpaceError>;
    pub unsafe fn relocate_region_limited(/* ... */)
        -> Result<(), AddressSpaceError>;
    pub unsafe fn relocate_region_locked_limited(/* ... */)
        -> Result<Option<(u64, u64)>, AddressSpaceError>;
    /// Private relocation may select one interval contained in one Region;
    /// unselected head/tail fragments retain their original backing offsets.
    /// Linux's cross-VMA move-only extension remains unsupported. Fixed
    /// relocation reports target_punched and source_shrunk independently
    /// after a later failure, so external file/SysV ownership mirrors Linux's
    /// target-retire, source-truncate, move ordering for the supported shape.
    pub unsafe fn relocate_region_fixed_limited(/* ... */)
        -> Result<(), FixedRelocationError>;
    pub unsafe fn relocate_region_fixed_locked_limited(/* ... */)
        -> Result<Option<(u64, u64)>, FixedRelocationError>;
    /// Ordinary nonzero-length SHARED base-page relocation transfers backing
    /// and resident PTE/rmap authority instead of creating a second alias.
    /// One source Region may be split around the selected interval; growth is
    /// admitted on the delta and appends lazy backing, while shrink releases
    /// only the truncated backing after source invalidation. Swap, huge, and
    /// cross-Region sources remain explicit NotImplemented outcomes.
    pub unsafe fn relocate_shared_region_limited(/* ... */)
        -> Result<(), AddressSpaceError>;
    pub unsafe fn relocate_shared_region_locked_limited(/* ... */)
        -> Result<Option<(u64, u64)>, AddressSpaceError>;
    /// Fixed shared relocation performs source/limit preflight before target
    /// retirement. A shrink then truncates the source before attempting its
    /// move, matching Linux; FixedRelocationError separately reports
    /// target_punched and source_shrunk so external ownership can mirror both.
    pub unsafe fn relocate_shared_region_fixed_limited(/* ... */)
        -> Result<(), FixedRelocationError>;
    pub unsafe fn relocate_shared_region_fixed_locked_limited(/* ... */)
        -> Result<Option<(u64, u64)>, FixedRelocationError>;
    /// Create a second base-page VMA over an interval of one SHARED Region.
    /// A DontUnmap interval lies wholly in it; a Duplicate of a FILE_DEMAND
    /// Region may reach past it, the destination's further pages lazy (its
    /// faults ask the object), and overlaps only a destination that starts
    /// below the source and reaches it (`vrm_overlaps` with an old length of
    /// 0). A fixed Duplicate judges the source before it punches the target
    /// and looks the source up again after (`mremap_to`): `Unmapped` with
    /// `target_punched` if the punch took it. Duplicate performs MEMLOCK then AS/DATA admission before
    /// a fixed punch; DontUnmap skips MEMLOCK, admits AS/DATA after a fixed
    /// punch, clears LOCKED|LOCK_ONFAULT on the source Region, and moves each
    /// resident source leaf/rmap owner to the destination so the retained
    /// source refaults its shared backing. Duplicate installs no leaf; its
    /// faults map the shared backing, and a VM_LOCKED source has the new VMA
    /// populated after the transaction (Linux `populate_expand`). Both
    /// preserve source backing and commit one external destination retain per
    /// non-zero backing slot atomically.
    pub enum SharedMremapMode { Duplicate, DontUnmap }
    pub unsafe fn alias_shared_region_limited(/* ... */)
        -> Result<(), AddressSpaceError>;
    pub unsafe fn alias_shared_region_locked_limited(/* ... */)
        -> Result<Option<(u64, u64)>, AddressSpaceError>;
    pub unsafe fn alias_shared_region_hint_locked_limited(/* ... */)
        -> Result<(VirtAddr, Option<(u64, u64)>), AddressSpaceError>;
    pub unsafe fn alias_shared_region_fixed_limited(/* ... */)
        -> Result<(), FixedRelocationError>;
    pub unsafe fn alias_shared_region_fixed_locked_limited(/* ... */)
        -> Result<Option<(u64, u64)>, FixedRelocationError>;
    /// Fault-time stack growth checks all task-specific memory limits, then
    /// publishes Linux-style lazy coverage for the gap and backs only the
    /// faulting page. Eagerly VM_LOCKED growth best-effort populates the gap;
    /// VM_LOCKONFAULT remains lazy. Pre-publication rejection changes nothing,
    /// while post-publication backing failure retains the admitted VMA.
    pub unsafe fn try_grow_stack_limited(
        &self, fault: VirtAddr, limits: StackGrowthLimits,
    ) -> Result<(), AddressSpaceError>;
    /// Reject non-stack faults before resolving task credentials or limits.
    /// The provider runs once outside VMA locks for a nearby real guard.
    /// Candidate discovery grants no admission: preflight and final mutation
    /// still revalidate topology, all returned limits, and PTE ownership.
    pub unsafe fn try_grow_stack_with_limits(
        &self, fault: VirtAddr, limits: impl FnOnce() -> StackGrowthLimits,
    ) -> Result<(), AddressSpaceError>;
}

/// Install the external shared-page owner's per-alias lifetime hooks.
/// Every SHARED|EXTERNAL_REFS map retains each non-zero backing frame; unmap,
/// MAP_FIXED replacement, and address-space teardown release only after the
/// corresponding translations have been invalidated. Plain SHARED mappings
/// instead retain backing through their VMA-level or in-memory owner.
pub fn install_shared_frame_hooks(retain: fn(u64), release: fn(u64));
/// Dirty tracking for SHARED|EXTERNAL_REFS frames (Linux write-notify:
/// `do_wp_page` -> `page_mkwrite`). A PTE for such a frame in a writable
/// region carries the write bit only while `write_enabled(phys)` says so; a
/// store to a read-only one reaches `cow_split_on_write`, which calls
/// `write_notify(phys)` instead of copying, and the fault path re-installs
/// the PTE. A fault for a store to a page without a leaf notifies before it
/// installs one (`do_shared_fault`). `dirty(phys)` is the owner's record of the
/// page (`folio_test_dirty`). The first two hooks run under the region lock and
/// must not re-enter this crate. Uninstalled, such PTEs are writable as before.
pub fn install_shared_page_write_hooks(write_enabled: fn(u64) -> bool,
    write_notify: fn(u64) -> bool, dirty: fn(u64) -> bool);
/// A private mapping of a file (`FILE_DEMAND` without `SHARED`) maps its
/// file's own page until it stores to it (`do_read_fault`): the file fault
/// hook hands the page over with one hold of the owner's, and a load fault
/// maps it read-only, marks its frame a file page (`page_flags` FILE,
/// `!folio_test_anon`) and takes a COW reference on it. A store, a populating
/// store, a kernel write (GUP with `FOLL_WRITE`, forced or not) and ELF
/// `padzero` copy it into an anonymous page first and give the hold back
/// (`do_cow_fault`, `wp_page_copy`). The file fault hook no longer copies, and
/// there is no `FilePageDirtyHook`: smaps asks the file's page itself.
/// The dirty bit of a page that is not anonymous memory (`PG_dirty`), kept
/// with its frame: tmpfs sets it when it writes a page.
pub mod frame {
    pub fn mark_frame_dirty(frame: PhysFrame);   // folio_mark_dirty
    pub fn frame_dirty(frame: PhysFrame) -> bool; // folio_test_dirty
}
impl AddressSpace {
    /// Re-install `vaddr`'s PTE from the region's current state if it still
    /// maps `expected` in a SHARED|EXTERNAL_REFS region (Linux `folio_mkclean`
    /// per mapper); every CPU's TLB entry for it is invalidated before return.
    pub unsafe fn refresh_shared_page(&self, vaddr: VirtAddr, expected: PhysAddr)
        -> Result<bool, AddressSpaceError>;
}
/// Clone upper-layer VMA ownership while the parent fork transaction still
/// excludes mutation, before a child may expose borrowed shared backing.
/// Callers that create SHARED mappings without EXTERNAL_REFS must either
/// install this hook or guarantee that the backing intrinsically outlives all
/// address-space aliases.
/// `dont_copy` is the `[base, end)` of every VMA the child did not get
/// (VM_DONTCOPY), in address order: their owners, and the policies of their
/// ranges, are not the child's either.
pub fn install_address_space_fork_hook(
    fork: fn(parent_id: u64, child_id: u64, dont_copy: &[(u64, u64)]),
);
/// Retire upper-layer VMA ownership after the final address-space reference
/// has invalidated all leaves and released their backing.
pub fn install_address_space_drop_hook(drop: fn(address_space_id: u64));

impl AddressSpace {
    /// Remove an exact base-page region.
    pub fn unmap_region(&self, base: VirtAddr)
        -> Result<Region, AddressSpaceError>;
    /// Remove a base-page range while preserving non-overlapping fragments.
    pub fn punch_fixed(&self, base: VirtAddr, len: u64)
        -> Result<(), AddressSpaceError>;
    /// Transaction-held syscall form for a SHARED range. The caller supplies
    /// the VMA -> shared-owner lock-order proof explicitly.
    pub unsafe fn punch_fixed_locked_for_syscall_with_shared(/* ... */)
        -> Result<(), AddressSpaceError>;
    /// Transaction-held truncate zap for a SHARED range: retire the
    /// window's resident leaves and release their frames (shared-owner
    /// release hook after one cross-CPU invalidation, as in the punch) but
    /// keep every overlapping region — base, len, perms, backing
    /// descriptor, guard markers, page tables — so a file that grows again
    /// faults the range back in place (Linux `unmap_mapping_range`). The
    /// outcome distinguishes retention from the fallback to full range
    /// removal (windows intersecting swap-backed pages or a huge leaf),
    /// so upper file-owner tables mirror exactly what memory did. The
    /// pass also cancels in-flight demand claims in the window (the
    /// removal paths' `retain_outside` discipline, applied to the
    /// retained window under the same lock hold), so a fault that
    /// claimed before the pass cannot finish into the window afterwards:
    /// its finish refuses and the fault path releases the frame its
    /// lock-free fill fetched against the pre-truncate file. Single and
    /// batch claims share the ticket table and the finish transaction,
    /// so the one cancellation covers both.
    pub unsafe fn zap_mapping_range_locked_for_syscall_with_shared(/* ... */)
        -> Result<ZapOutcome, AddressSpaceError>;
}

/// How a truncate zap disposed of its window; upper owner tables mirror
/// the two outcomes differently (row kept, window backing forgotten vs.
/// row retired like a punch).
pub enum ZapOutcome { Retained, RangeRemoved }

/// Largest run of 4 KiB pages a CPU invalidates one INVLPG at a time; a
/// longer run gets one local flush of every non-global entry (Linux
/// `tlb_single_page_flush_ceiling`, arch/x86/mm/tlb.c).
pub const x86_64::paging::TLB_SINGLE_PAGE_FLUSH_CEILING: u64 = 33;

/// Clear a contiguous x86_64 leaf range under one per-root mutation-lock hold.
/// A run of at most `TLB_SINGLE_PAGE_FLUSH_CEILING` pages receives a local
/// INVLPG per present leaf, a longer run one local non-global flush; the
/// caller performs the required later cross-CPU range/full invalidation
/// before backing reuse.
pub unsafe fn x86_64::paging::unmap_4kb_local_range(
    root: PhysAddr,
    base: VirtAddr,
    pages: u64,
) -> Result<u64, MapError>;

/// Install a contiguous virtual run from scatter-list backing under one
/// per-root mutation-lock hold; zero entries remain lazy/unmapped.
pub unsafe fn x86_64::paging::map_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
) -> Result<(), MapError>;

/// Rewrite resident x86_64 scatter backing under one root-lock hold and one
/// local invalidation phase; zero entries remain lazy/unmapped. A leaf that
/// keeps its frame keeps its accessed and dirty state (`pte_modify`), and
/// `kept(index, flags)` gets the flags it had.
pub unsafe fn x86_64::paging::rewrite_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
    kept: impl FnMut(usize, PtFlags),
) -> Result<(), MapError>;

/// Both architectures: change or remove the present 4 KiB leaves of a range
/// under one root-lock hold. `update(page, frame, flags)` decides; each store is
/// a compare-exchange against the hardware's A/D updates, and
/// `done(page, frame, flags)` gets the exact leaf that was replaced. Allocates
/// nothing. `invalidate` retires this CPU's translations (aarch64: every
/// CPU's); the rest is for the caller.
pub enum LeafUpdate { Keep, Flags(PtFlags), Remove }
pub unsafe fn paging::update_4kb_range_existing(
    root: PhysAddr,
    base: VirtAddr,
    pages: u64,
    invalidate: bool,
    update: impl FnMut(u64, PhysAddr, PtFlags) -> LeafUpdate,
    done: impl FnMut(u64, PhysAddr, PtFlags),
) -> Result<u64, MapError>;

/// aarch64 scatter installation takes the same root lock once and publishes
/// all fresh descriptors with one DSB/ISB sequence.
pub unsafe fn aarch64::paging::map_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
) -> Result<(), MapError>;

/// Rewrite a contiguous scatter-backed aarch64 run under one root lock; zero
/// backing entries remain lazy holes. A leaf that keeps its frame and memory
/// type is changed in place and keeps its state, as on x86_64. Where either
/// changes, the old leaf is cleared and invalidated before its replacement is
/// installed.
pub unsafe fn aarch64::paging::rewrite_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
    kept: impl FnMut(usize, PtFlags),
) -> Result<(), MapError>;

/// Clear a contiguous aarch64 leaf run under one root lock, issuing one
/// last-level all-ASID TLBI per VA bracketed by one shared barrier sequence.
pub unsafe fn aarch64::paging::unmap_4kb_range(
    root: PhysAddr,
    base: VirtAddr,
    pages: u64,
) -> Result<u64, MapError>;

/// Tagged invalidation applies locally and targets only conservatively
/// resident busy peers. Remote-only variants are used after batched paging
/// helpers have already completed their local invalidation phase.
pub fn tlb_shootdown::shootdown(req: ShootdownRequest);
/// `shootdown` for the address space rooted at `owner_root`. A tag-0 request
/// targets only CPUs whose live or announced CR3 root is the owner (while the
/// entry assembly cannot restore a tag-0 root outside `activate`).
/// A process-tag request with a known owner interrupts exactly the CPUs whose
/// live or announced root is the owner (Linux `should_flush_tlb`:
/// `loaded_mm == mm`) and charges every other resident CPU a flush debt on
/// the tag's bucket, paid by its next `begin_context_load` of that bucket
/// (Linux `tlb_gen` catch-up). Sender: store debt, then read LOADING then
/// CURRENT root; loader: store LOADING, then read debt (all SeqCst).
pub fn tlb_shootdown::shootdown_owned(owner_root: u64, req: ShootdownRequest);
/// `shootdown_owned` for a flush that retires detached page tables (Linux
/// `mmu_gather.freed_tables`): an idle CPU still holding the owner's root is
/// interrupted instead of deferred, since it may walk the tables speculatively
/// while servicing interrupts.
pub fn tlb_shootdown::shootdown_owned_freeing_tables(owner_root: u64, req: ShootdownRequest);
/// x86_64. Online CPUs whose live or announced root is `root`: those running
/// a task of the address space and those holding it lazily between tasks or
/// while idle (Linux `mm_cpumask`). A snapshot for diagnostics and tests;
/// senders use `shootdown*`.
pub fn tlb_shootdown::root_holder_mask(root: u64) -> u64;
/// Kernel-range unmap (Linux `vunmap_range` + one `flush_tlb_kernel_range`):
/// clear up to 32 leaves per `pt_lock` hold, invalidate once on every online
/// CPU, then release each frame. aarch64 loops `unmap_4kb` (TLBI ...IS).
pub unsafe fn x86_64::paging::unmap_kernel_pages(root: PhysAddr, base: VirtAddr, pages: u64,
                                                 release: &mut dyn FnMut(PhysAddr)) -> u64;
pub unsafe fn aarch64::paging::unmap_kernel_pages(/* same */) -> u64;
/// With CR4.PCIDE set, drop every non-global translation and every PCID's
/// paging-structure caches on this CPU (INVPCID type 3, else a CR4.PGE
/// toggle). Runtime kernel mappings are non-global and cached under every
/// PCID a CPU ran; INVLPG reaches only the current one (Intel SDM Vol. 3A
/// §4.10.4.1), so every kernel-range invalidation (`invlpg_global*`,
/// `unmap_kernel_pages`, `free_empty_pt`, and the untagged remote handler)
/// runs this after its INVLPGs.
pub unsafe fn x86_64::paging::flush_nonglobal_all_pcids_local();
pub fn tlb_shootdown::shootdown_remote(req: ShootdownRequest);
pub fn tlb_shootdown::shootdown_remote_full_for_tag(tag: u16);
/// Residency is published before a context load and cleared only after a
/// local invalidation. Publication and remote mask sampling use a StoreLoad
/// barrier pair. Idle debt is discharged before the next task dispatch.
pub fn tlb_shootdown::set_active_as(cpu: u32, tag: u16);
pub fn tlb_shootdown::clear_active_as(cpu: u32, tag: u16);
/// The context-load protocol `AddressSpace::activate` runs with interrupts
/// disabled: `begin` publishes residency, widens the CPU's current bucket and
/// announced root, and returns `true` when deferred debt requires a full
/// non-global flush before the CR3 write; `finish` narrows both after it.
/// A sender interrupts only resident CPUs running the bucket and leaves the
/// others a flush debt (Linux `mm_cpumask` + `tlb_gen` laziness).
pub fn tlb_shootdown::begin_context_load(cpu: u32, tag: u16, root: u64) -> bool;
pub fn tlb_shootdown::finish_context_load(cpu: u32, tag: u16, root: u64);
pub fn tlb_shootdown::mark_idle(cpu: u32);
pub fn tlb_shootdown::mark_busy(cpu: u32);
/// Per-CPU observability. The invalidation path updates only the executing
/// CPU's cache-line-isolated record; accessors aggregate across CPUs on demand.
pub fn tlb_shootdown::{shootdown_count, local_only_count,
    ipi_fanout_count, broadcast_budget, filtered_targets, lazy_flush_count,
    stale_deferred_count}();

Private-region teardown serializes only on the address space's region tables.
Teardown that overlaps an externally owned `SHARED` alias additionally holds
the shard selected by that address-space incarnation through leaf removal,
cross-CPU TLB invalidation, and the external owner's release hook.
Cross-address-space migration acquires every shard in ascending order before
changing any alias or ownership row. Classification and table mutation are one
region-lock critical section, so a racing remap cannot switch a private region
to `SHARED` between those steps.

impl AddressSpace {
    /// Replace one resident private base page, or the complete hardware leaf
    /// containing a huge-page address, with equivalent backing from a target
    /// NUMA node, preserving bytes and permissions and completing the
    /// required cross-CPU TLB invalidation before releasing old backing.
    pub unsafe fn migrate_page_to_node(
        &self,
        va: VirtAddr,
        target_node: usize,
        move_all: bool,
    ) -> Result<usize, AddressSpaceError>;
    // A page that address spaces share since fork moves for all of them with
    // `move_all` (MPOL_MF_MOVE_ALL, CAP_SYS_NICE; NUMA balancing and demotion
    // always), else for none: CowShared, which move_pages reports as -EACCES
    // and mbind and migrate_pages do not count (migrate_folio_add).

    /// Bulk form used by Linux migrate_pages(2); returns pages not moved.
    pub unsafe fn migrate_pages_between(
        &self,
        old_nodes: u64,
        new_nodes: u64,
        move_all: bool,
    ) -> Result<usize, AddressSpaceError>;

    /// Migrate one private base page or complete huge leaf to the nearest
    /// strictly slower memory tier within the caller's allowed-node mask.
    pub unsafe fn demote_page(
        &self,
        va: VirtAddr,
        allowed_nodes: u64,
    ) -> Result<usize, AddressSpaceError>;

    /// Audit or migrate resident pages in a virtual range to a node mask
    /// (mbind MPOL_MF_STRICT / MPOL_MF_MOVE). Private pages move here; each
    /// misplaced page of a shared mapping goes to `move_shared(va, node)`,
    /// called with no lock of this address space held, which moves it for
    /// every mapping (Linux migrates shmem folios through their mapping).
    /// Pages left because others map them (CowShared) are no failure.
    /// Split the VMA that `at` lies strictly inside, changing nothing else
    /// (`split_vma` for `mbind_range`); a hugetlb VMA refuses off its huge
    /// page boundary (OutOfRange). Caller holds the VMA transaction.
    pub unsafe fn split_vma_locked(&self, at: u64) -> Result<(), AddressSpaceError>;
    /// Merge the base-page VMAs at every boundary in `[lo, hi]` where their
    /// flags and the merge hook allow it (`vma_modify` after a change the
    /// layers above keep, `vma_modify_policy`). Caller holds the VMA
    /// transaction and no lock the hook takes.
    pub unsafe fn merge_vmas_locked(&self, lo: u64, hi: u64);
    /// The start of the VMA, base-page or hugetlb, that `at` lies in.
    pub fn vma_start(&self, at: u64) -> Option<u64>;
    /// A device mapping (`VM_PFNMAP`) covers its part of the range but has no
    /// page to count or move (`vma_migratable`, `vm_normal_folio`).
    pub unsafe fn conform_range_to_nodes(
        &self,
        start: VirtAddr,
        len: u64,
        target_nodes: u64,
        do_move: bool,
        move_all: bool,
        move_shared: &mut dyn FnMut(VirtAddr, usize) -> Result<(), AddressSpaceError>,
    ) -> Result<usize, AddressSpaceError>;
}

/// Move a page of shared memory to another frame for every mapping of it.
/// `aliases` is the count of mappings that the page's owner has, and `replace`
/// puts the new frame in the old one's place in its record. A mapping outside
/// `spaces`, or a pin, refuses the move (Pinned); LOCKED pages move. On success
/// the caller frees `old`, on error `new`.
pub unsafe fn migrate_shared_frame(spaces: &[Arc<AddressSpace>], old: PhysAddr,
    new: PhysAddr, aliases: fn(u64) -> usize, replace: fn(u64, u64) -> bool)
    -> Result<(), AddressSpaceError>;

/// Move a private page to a frame on `node` for every address space that the
/// reverse map has for it; they go on sharing it.
pub fn migrate::migrate_shared_anon_to_node(src: PhysAddr, node: usize)
    -> Result<PhysAddr, MigrateError>;

/// Failure-atomic revocation of every CPU alias of externally owned shared
/// frames across `spaces` (deduplicated, locked in identity order under the
/// global shared-mapping transaction). `aliases(phys)` is the owner's count of
/// retained metadata aliases (called under the region locks; leaf locks
/// only); a shortfall (fork child, retiring root),
/// LOCKED/physical pins, a non-base leaf or a reverse-map owner outside the
/// found aliases refuses `Pinned`/`Overlap` before mutation. Destination
/// reverse-map rows and owner slots are prepared before revocation; `commit`
/// runs with every present leaf removed and invalidated on every CPU under
/// each space's own tag. Success rebinds metadata, owner hooks, rmap owners and
/// the exact original leaf attributes onto `new`; error restores `old`. Absent
/// (lazy, PROT_NONE, guard) aliases stay absent. `commit` must not allocate,
/// await, take a region lock or enter a shared transaction.
pub unsafe fn address_space::with_revoked_shared_frames(
    spaces: &[Arc<AddressSpace>],
    old: &[PhysAddr],
    new: &[PhysAddr],
    aliases: fn(u64) -> usize,
    commit: impl FnOnce() -> Result<(), AddressSpaceError>,
) -> Result<(), AddressSpaceError>;

// --- Kernel heap (slab-style object allocator) ------------------------

/// Slab API. Shape owes most to Bonwick SLAB (object caches with
/// constructor / destructor), with NARF-specific amendments: every
/// cache is tagged to a `DomainId`, the fast-path avoids locks via
/// per-CPU magazines (tcmalloc/jemalloc idiom), and free objects are
/// zeroised on drop by default (disable via `SlabOpts::no_zeroize`
/// only for auditable use-cases).
pub struct SlabCache<T>;
pub struct SlabOpts {
    pub align:       usize,        // default: align_of::<T>()
    pub domain:      DomainId,     // target domain; default = allocator's
    pub magazine:    MagSize,      // None | Small(16) | Medium(64) | Large(256)
    pub zeroize_on_free: bool,     // default true
}

pub fn slab_new<T>(opts: SlabOpts) -> SlabCache<T>;
impl<T> SlabCache<T> {
    pub fn alloc(&self) -> Option<Box<T, SlabAlloc>>;
    pub fn free(&self, obj: Box<T, SlabAlloc>);
    pub fn reclaim(&self, hint: ReclaimHint); // jemalloc-style purge
}

/// General-purpose allocator for variable-size kernel allocations.
/// Size classes follow a geometric schedule (jemalloc-inspired) with
/// dense small classes (8, 16, 32, 48, 64, 80, 96, 112, 128, ...) and
/// power-of-two large classes from 4 KiB up to the largest huge-page
/// size. Per-(CPU, Domain) magazines on the front; central free lists
/// drain to / refill from the buddy allocator.
pub fn kalloc(size: usize, align: usize, domain: DomainId) -> Option<NonNull<u8>>;
pub fn kfree(ptr: NonNull<u8>, size: usize, domain: DomainId);

/// Allocation and per-CPU-magazine telemetry snapshots. Hit/miss totals are
/// aggregated modulo 2^64 at read time. Allocation/free fast paths update only
/// the executing CPU's cache-line-isolated magazine counters and published
/// occupancy; `in_use` is reconstructed from grown minus central/magazine free
/// inventory and can be transiently approximate during a concurrent operation.
pub fn slab::stats() -> SlabStats;
pub fn slab::magazine_stats() -> MagazineStats;

/// Retention breakdown of one size class (frames held, live objects,
/// magazine / central free objects, partial / empty tracked frames, legacy
/// FIFO blocks) and of large allocations (live blocks per buddy order, vmalloc
/// fallback). `class_detail` takes the class lock for a constant number of
/// loads and never allocates. Rendered by `/proc/slabinfo` (Linux 2.1 format,
/// plus `kmalloc-8k..` rows for page-backed sizes) and `/proc/narf/slab`.
pub fn slab::class_detail(c: usize) -> ClassDetail;
pub fn slab::large_detail() -> LargeDetail;
pub const fn slab::magazine_tunables() -> (usize, usize);

/// Slab frames on the size classes' `empty` lists: what `slab::shrink` and the
/// slab shrinker can return to the buddy as they stand. One load: the central
/// lists count frames into and out of `empty` under each class's lock (lists a
/// test builds over private frames are not counted). `/proc/meminfo` reports
/// it as `SReclaimable` and `KReclaimable`, `/proc/vmstat` as
/// `nr_slab_reclaimable` (Linux `NR_SLAB_RECLAIMABLE_B`). Magazine scans (the
/// telemetry above, `in_use`, the shrinker's count) visit the magazines of
/// CPU ids below `narf_lib::smp::cpu_id_bound()`, not all `MAX_CPUS`.
pub fn slab::reclaimable_frames() -> usize;

/// `kmem_cache_shrink` for the whole heap: flush this CPU's magazines, request
/// every other CPU flush its own at its next executor maintenance tick, and
/// return every empty tracked frame to the buddy. Sleepable, lock-free
/// context only; never from inside an allocator call.
pub fn slab::shrink() -> usize;
/// `drop_slab`: run all shrinkers until a pass frees nothing, then
/// `slab::shrink`. Backs `/proc/sys/vm/drop_caches`.
pub fn reclaim::drop_slab() -> usize;

/// Ordinary slab frames use per-frame central chains and intrusive partial /
/// empty frame lists. Frame descriptors keep their 64-byte footprint: slab
/// bookkeeping occupies existing padding independently of COW and pin atomics.
/// Reclaim selects a fully central frame in O(1), verifies that page's complete
/// object set within the bounded node budget, and unregisters it under the
/// class lock before returning it to buddy outside that lock. Pre-descriptor
/// and out-of-range frames retain the legacy bounded FIFO implementation.
/// Central inventory publication is serialized with insertion/removal by the
/// class lock; statistics remain advisory while a magazine operation is live.

// Task-context domain state. Its architecture representation is private so
// scheduler policies cannot manufacture or directly switch rights state.
pub struct DomainSavedState {
    /* private architecture state */
}
impl DomainSavedState {
    pub fn current_domain(&self) -> DomainId;
    pub fn is_active(&self) -> bool;
}
pub fn save_domain_state() -> DomainSavedState;
pub fn restore_domain_state(s: &DomainSavedState);
```

Kernel heap: slab allocator on top of frame allocator; each slab is
itself assigned to a domain (typically the allocating domain's).

**`assign_domain` alignment is arch-asymmetric.** On x86_64 the granule
is a page (4 KiB). On aarch64 the MTE granule is **16 bytes** — an order
of magnitude finer. The allocator slab on aarch64 must align domain
assignments to 16-byte boundaries. Callers passing a `VirtRange` that
is page-aligned satisfy both arches; passing a sub-page range on
x86_64 is rejected at runtime.

**Reporting the KASLR offset.** `kaslr::KernelOffset` is the only sanctioned
way to print the slide:

```rust
pub struct KernelOffset { pub slide: u64, pub phys_delta: u64 }
impl KernelOffset { pub fn current() -> Self; }          // two atomic loads
impl core::fmt::Display for KernelOffset { /* below */ }
// "Kernel Offset: 0x<slide> from 0x<link base>
//  (relocation range: 0x<base>-0x<base+KERNEL_IMAGE_SIZE-1>)   [x86_64 only]
//  , physical delta 0x<delta>"
```

It is Linux's `dump_kernel_offset` line and is printed only by fatal-path
reporters — the panic sink and the x86_64 / aarch64 fatal-exception
printers. The normal boot log carries neither the slide, the slid base, nor
the physical delta (Linux never prints them at boot); runtime readers get
slid addresses only through `/proc/kallsyms` under `kernel.kptr_restrict`
(`filesystem/` §3.14).

## 4. Invariants & safety properties

- **A kernel stack never has a mapped page below it.** Every `KernelStack`
  starts at a 256 KiB slot boundary with at least `KSTACK_MAX_BYTES` (128 KiB)
  of never-mapped VA below its base and the rest of its slot above its top.
  Both target specs use inline stack probes, so even a frame larger than the
  guard touches the first page below the base first: an overflow is a fault
  on the guard, never a write into another object. Inside a stack, bit
  `KSTACK_SHIFT` of the address is 0; in the guard directly below, it is 1
  (the aarch64 entry check relies on this). A stack's extent is published
  only after all its pages are mapped and cleared before they are unmapped,
  so `guard_hit` never attributes to a half-built or freed stack.
- Every non-identity kernel mapping has a domain assignment; untagged
  mappings panic in debug, deny-by-default in release.
- **User memory types never alias System RAM against the kernel's type.**
  Every user leaf is built by `user_leaf_flags(perms, writable, phys, marks)`
  from the frame it maps. In a special mapping (`memtype::region_may_request`),
  a RAM page retyped by `pageattr::set_pages_wc` maps with its recorded type
  whatever was requested; otherwise a non-write-back `MemoryType` reaches
  the leaf only when `phys` is outside System RAM (`frame::is_system_ram`),
  and a RAM refusal is counted. Ordinary regions are always write-back and
  never hold a retyped page. This is Linux's rule for RAM pfns in
  `reserve_pfn_range` / `track_pfn_insert` (the request is replaced by the
  page's memtype, `lookup_memtype`). The type is recomputed whenever a
  leaf is rebuilt (mprotect, fork, relocation), so it follows the frame.
- **A retyped RAM page has one type everywhere.** `set_pages_wc` records the
  type before any alias changes and rewrites every kernel alias
  (`text_poke::alias_vas`: direct map and kernel window) to UC- then WC,
  each step followed by an all-CPU TLB flush and CLFLUSH(OPT) of every
  line, so no cached copy or stale translation survives. Huge alias leaves
  are split into identical translations with an all-CPU flush before any
  attribute changes (`__split_large_page`). Only PWT/PCD/PAT(7) change; the
  PKS key field, NX, WRITABLE and GLOBAL are preserved. A retyped page is
  restored to write-back (`set_pages_wb`) before it reaches the frame
  allocator; `WcPages` enforces this and leaks rather than frees a page it
  cannot restore. All rewrites of the shared kernel windows, here and in
  `text_poke`, serialise on `pageattr::CPA_LOCK`.
  Only kernel drivers set the request (through `MmapBacking::memory_type`);
  no syscall lets userspace choose one.
- **Write-back is bit-identical.** `MemoryType::WriteBack` contributes no
  bits on either architecture, so a region that does not request a type
  encodes exactly as before memory types existed. Memory-type bits are
  disjoint from the PKS key field (59..=62), NX, USER, WRITABLE and the
  aarch64 AP/GP bits; a type never grants write or execute permission
  (aarch64 non-cacheable types force UXN|PXN like Linux arm64). User leaves
  never select `ATTR_TAGGED`; a future `PROT_MTE` must refuse non-write-back
  regions as Linux `arch_validate_flags` refuses non-RAM VMAs.
- Large x86_64 leaves carry their PAT bit at 12 (`protval_4k_2_large`);
  every reader of a large leaf's address masks it (`large_addr`).
- `DomainId` 0 is reserved for the Frame's own data; no driver may claim it.
- `PhysFrame` is `!Copy`; dropping it returns to the allocator (Rust
  ownership = leak safety for physical memory).
- Buddy allocator free lists and their IRQ-safe locks are per-NUMA-node and
  cache-line isolated. Every managed frame has a free-state word (8 bytes per
  frame, in 128 MiB sections taken from the buddy: installed for boot RAM at
  slab promotion, and for a hot-plugged range before it is donated). The word
  records where the frame is while free — head of a free block (node,
  migratetype, order, list position) or resident in a per-CPU cache (next
  frame) — and is 0 otherwise. A word is written only by the holder of the
  frame's free state: the listing zone under its lock, or the holding cache
  under its lock. Zones mirror their free lists into the words from slab
  promotion on, so finding and unlinking a block's buddy is one load and one
  swap-remove: a free costs O(orders) however many blocks are listed, and an
  exact-range removal costs O(blocks in the range × orders). A frame with no
  word (no section covers it) keeps the list-scanning path and is never
  cached. A free of a frame whose word is non-zero is a double free: it is
  refused, counted (`double_frees_refused`), and leaves lists and free-page
  totals untouched.
  Order-0 allocation/free is fronted by a cache-line-aligned
  per-CPU/per-node cache whose frames are linked through those words, so the
  cache has no fixed capacity. Its sizing is derived per node, never constant:
  the exchange unit `batch` from the node's size (Linux `zone_batchsize`; 63
  for 1 GiB or more), and a ceiling `high` that floats between the node's low
  watermark and one eighth of the node, each divided by the CPUs sharing the
  node (Linux `zone_highsize`, `nr_pcp_alloc`, `nr_pcp_high`) — raised by
  consecutive refills and by free streaks that did not fit, lowered while the
  node is below its high watermark, and held to four batches while it is below
  its low watermark. The sizing is re-derived when the node's size, its low
  watermark or the CPU count changes. A refill takes `batch << k` frames
  (k ≤ 5, at most 2016) under one zone-lock acquisition; a trim, spill or
  drain returns at most 64 blocks per zone-lock acquisition and releases the
  zone lock between acquisitions. Kernel/UNMOVABLE order-1 blocks ride the
  same cache on a second list, populated only by complete returned blocks and
  counted in the same page total. User/MOVABLE blocks bypass it.
  Cached pages remain included in free-page totals and in their corresponding
  order's block statistics. Each successful ownership handoff updates
  one per-node atomic free-page total after removing a frame from the free pool
  or after publishing it back; watermark and aggregate-free checks read those
  counters without walking or locking all buddy zones. The per-zone gates
  (zone watermarks, the Dma32 lowmem reserve, the reclaim goal, cache sizing)
  read each zone's free-list and managed page counts from a lock-free copy
  that every zone-lock holder republishes as it releases the lock (Linux
  `zone_page_state` / `zone_managed_pages` under `zone_watermark_fast`), so
  the values are exactly a lock holder's and no allocation takes a zone lock
  to read a counter: a frame served from the per-CPU cache takes none. A zone
  is reachable only through the guard that republishes. Cache refill, spill,
  and drain merely move already-free frames and therefore do not change the
  total. Batched final-owner return uses fixed
  64-frame stack chunks and holds the cache lock through buddy publication of
  any displaced entries, so freeing never allocates after owner count zero and
  cache drains cannot observe a frame in neither location. A base-page refill
  or folio allocation holds only one zone lock at a time; nearest-node fallback
  releases the failed zone before trying the next, so unrelated NUMA nodes do
  not serialize on a global frame lock. Coordinated draining bypasses new cache
  insertion and drains both cache lists before high-order retry or explicit
  compaction, after a best-effort pass that empties the caches in bounded
  slices with every lock released in between. An order-0 allocation that finds
  its node's zone empty performs the same drain before reporting the node
  exhausted, so memory held in other CPUs' caches is never an allocation
  failure. Runtime-hotplug nodes bypass the cache, and it is drained when that
  bypass is published, so exact-range offline admission continues to observe
  every free frame in the buddy. Aggregate snapshots visit only nodes in the
  published online mask;
  node counters are initialized before their bit is set and their bit is
  cleared only after the final range has left the allocator.
- The installed `FrameAlloc` remains an authoritative cap-gated fat pointer,
  but the shipped buddy identity is published through a release/acquire kind
  discriminator and dispatches without taking the global installation lock.
  Installing a custom allocator publishes the custom kind while holding that
  lock and before replacing the pointer, forcing every new reader through the
  locked fallback; reinstalling the buddy publishes its lock-free kind only
  after the pointer is authoritative. Allocator replacement still requires the
  caller's documented ownership quiescence.
- Memory-cgroup charging (feature `cgroup`) covers user memory only. A
  `User`/`UserReserve` allocation, and a page-cache or shmem frame passed to
  `charge_frame_to_current`, is charged to the current task's memory cgroup
  before it is handed out; `Kernel` allocations (`alloc_frame`,
  `alloc_pages_on`, `alloc_pages_below`, the heap) are never charged, so no
  kernel allocation can fail on a cgroup limit. The charged `MemcgId` is
  recorded per frame (a 4-byte word per boot-managed frame beside the flat COW
  table, a sharded map for hot-plugged RAM; Linux `folio->memcg_data`) and the
  frame's final free — `free_pages_ctx`, the final-owner return of
  `free_frame`/batched frees, `free_movable_range` — takes the record and
  uncharges that cgroup. A frame on a buddy free list never carries a record.
  Page migration moves the record to the destination
  (`transfer_frame_memcg`, Linux `mem_cgroup_migrate`); migration destinations
  are not charged themselves. A refused user charge queues a memcg OOM for the
  OOM reaper and returns `ReservePressure`; a copy-on-write break is
  force-charged.
- Runtime memory online is transactional: overlapping/unmapped ranges are
  rejected before donation, and allocator metadata may not grow while the
  frame lock is held. The free-state words for the new range are installed
  first, before the hot-plug registry or any zone is locked; if they cannot be
  allocated the range is refused with `MetadataCapacity`. Sections are never
  removed, so an offlined range keeps its (all-zero) words.
  Offline succeeds only for an exact registered range
  whose complete buddy extent is free; a failed removal leaves every free
  list and node counter unchanged.
- **A `PhysFrame` returned by `alloc_frame()` is always tagged to
  `DomainId::FRAME` (domain 0) at the point of return.** The caller
  must invoke `assign_domain` before mapping into a non-Frame domain.
  This closes the gap where a freshly-allocated frame has no tag.
- **PKRS / MTE-TCF state is per-task, not per-CPU, from the kernel's
  point of view.** The HAL register is physically per-CPU, but every
  task carries its own `DomainSavedState`. The scheduler saves this
  state on preemption and restores it on resume *before any memory
  access in the new task's domain occurs*. Without this, domain
  isolation has a TOCTOU window at every preemption.
- **On direct context transfer (`scheduler::donate_to`)** the callee's
  `DomainSavedState` must be restored before the first instruction of
  the callee executes. A `WRMSR IA32_PKRS` (x86_64) or the equivalent
  TCF write (aarch64) is therefore part of the transfer sequence's
  critical section, with interrupts disabled.
- **`restore_domain_state` is a compiler-fence pair boundary.**
  The implementation is the `arch/` `DomainPrimitive::restore`
  wrapped in `compiler_fence(SeqCst)` before and after the `asm!`
  that issues the write. Under fat LTO, without the explicit
  fences, LLVM is free to hoist a domain-N memory access past the
  rights change to domain M — a silent domain escape. See
  `build/` §4 and `arch/` §4 for the enforcement discipline.
- **Nested `enter_domain` is forbidden.** `frame/` must save the prior
  domain id + PKRS snapshot in `CpuLocal` on entry and restore on
  exit; a re-entrant call from within the same domain context is a
  bug, caught by an assertion.
- **Interval notifiers fire inside the change, before the release.** Every
  operation listed in §3 that changes or removes the frame a user VA
  translates to (or removes READ/WRITE from it) calls the notifier registry
  in the same hold of the region lock (huge-region lock for huge pages) that
  publishes the change, and before any frame it retires reaches
  `free_frame`, the huge pool, or an external release hook. The registry
  stores a fresh odd sequence in each overlapping interval before calling its
  consumer, so a `read_begin`/`read_retry` section that spans the change
  always retries, and a reader that observes the new sequence cannot pin
  until the change is committed (pins take the same lock). Release fires
  once per interval at exit or final drop, before any frame of the space is
  freed. Callbacks are non-blocking and take no address-space lock; nothing
  in the registry takes one either, so the order mapping locks -> registry
  shard -> consumer leaf lock has no cycle. Device access is bounded by
  pins, not by the callback: a consumer reaches memory only through
  `UserPagePin`s collected inside a section, so a frame the device can reach
  is never freed or reused before the consumer drops its pins. When no
  interval is registered every site costs one atomic load.
- **A revoked device range has no user leaf.** From the moment a
  `revoke_device_frames` call publishes its range (under the global shared
  transaction and every named region table, after its alias census) until
  its handle drops, no path installs a leaf for a frame of the range in a
  SHARED region: the call removes every present one and completes the TLB
  invalidation of each space before it returns, the leaf installers mask
  the range, and a fault waits for the driver's refault. Revocation only
  removes translations; it never frees, rebinds or grants access to a frame,
  and the census (provider alias counts, reverse-map owners, pins) refuses
  any alias it cannot see, so no translation of the range survives in an
  address space outside the snapshot.
- **Reclaim never moves or drops a pinned page.** A frame with a
  `UserPagePin` (`cow::is_pinned`) keeps its translation and backing through
  swap-out, lazy-free discard and every migration path, so the frame a
  device writes through its pin is always the frame the mapping shows
  (Linux `folio_maybe_dma_pinned`). Pins are taken under the region lock,
  and each path decides under that lock: swap at selection and again at
  publication, where a pin taken at any point while the batch held the page
  refuses it even if already dropped (the leaf comes back and no frame is
  freed), lazy-free at mark and discard time, and multi-owner migration with
  the region locks of all owners held. The frame itself was already safe (the pin holds a
  reference); this invariant keeps the device's writes visible.
- **A page moves only while nobody can store to it.** Whatever moves a page to
  another frame takes away every mapping that could let a store through, and
  flushes every CPU, before it reads the first byte, and holds the region locks
  of all the address spaces it took the page from until the new leaves are
  there (Linux: migration entries, `try_to_migrate` before
  `move_to_new_folio`). A fault on the page waits for the lock. For a page
  shared since fork this covers the owners that the reverse map has: another
  one, such as a fork child that has not touched the page, has no writable
  leaf and cannot become the only owner before the copy is made, for the
  owners that move keep their references until afterwards. For shared memory it
  covers all of them, or the move is refused.
- Fork leaves a DONTCOPY VMA out of the child and gives a WIPEONFORK one to it
  with empty backing; neither is marked COW, retained, or write-protected in
  the parent, and none of their swap entries or guard markers reach the child.
  The fork hook gets the DONTCOPY spans, taken under the parent's VMA
  transaction with the child's table, so the upper layer leaves out exactly
  the owners and policies of the VMAs memory left out.
- A private fork preserves each VMA's logical POSIX WRITE bit and marks it
  COW. Hardware leaves remain read-only while their backing-frame refcount is
  greater than one. Pinned writable private pages are instead copied for the
  child (urgent allocation, as a COW break) and are not retained; copies are
  installed only after the region succeeds and every failure path clears and
  frees them before the retain rollback, which never sees a copied slot. A write fault is recoverable only when both WRITE and COW
  are present; `mprotect(PROT_READ)` therefore cannot be mistaken for COW.
  Fork retains all resident private backing through one batched operation
  while the parent region transaction is held. One counting-partitioned
  allocation groups frames by refcount shard, each shard slice groups duplicate
  physical addresses, and the batch locks each touched shard once and
  increments once per input occurrence; unbacked zero sentinels and externally
  owned SHARED mappings are excluded. Boot-managed frames instead use the
  lock-free PFN-indexed table once it is published. Each 64-bit count/epoch
  state occupies one compile-time-checked 64-byte slot, so concurrent
  fork/exit traffic for distinct frames cannot false-share a cache line. The
  table costs 1.6% of boot-managed RAM, comparable to Linux's per-page
  descriptor; hotplug frames and pre-initialization callers retain the sharded
  fallback. Slot padding changes neither the implicit-sole-owner encoding nor
  retain, rollback, and final-release atomic transitions. Child VMA publication
  transfers those retains in prefix order. Normal fork reserves
  the fresh child index once, appends the parent's already-ordered VMAs without
  a per-VMA AVL search, then
  balances that index in one linear pass. During construction the published
  prefix remains an ordered, teardown-visible search tree. Any later fallible
  error first finalizes that prefix, so partial-child teardown releases every
  published owner, while an allocation-free rollback removes only the
  unpublished suffix, including restoration of the implicit sole-owner
  representation. The granular per-region reservation path remains available
  to inject failures at each publication boundary.
  The same descriptor stores a boot-RAM NUMA node in existing padding, with
  zero reserved for unknown provenance. Initialization resolves only known RAM
  after boot rebalance and before release-publishing the permanent descriptor
  array; common lookup is one bounds check and an atomic word load. Node words
  survive frame reuse and COW test resets. No runtime writer changes boot node
  membership. PFN holes remain unknown, so hotplug never inherits a cached
  node-zero guess; unknown and early queries keep the authoritative fallback.
  The shared-owner transaction is released after regular child publication and
  before private huge-page allocation or copying. Multi-page materialization
  and parent permission rewriting snapshot COW counts by shard while holding
  the relevant address-space region lock. A
  concurrent last-owner decrement may conservatively leave a leaf read-only;
  a sole-owner frame cannot become newly shared without that same region
  transaction, so the snapshot cannot incorrectly grant WRITE to shared
  backing. Region teardown, MAP_FIXED punching, the truncate zap, and
  MADV_DONTNEED retire leaves and complete the required TLB flush before
  dropping backing owners through the allocator's batch interface.
  The bounded MAX_CPUS demand-fault claim table is separately preallocated so
  faults through the common table remain allocation-free without embedding a
  KiB-scale array in every by-value `AddressSpace` temporary. Construction
  reserves this storage before allocating the architecture root, and failure
  follows the existing `OutOfRange`/`ENOMEM` surface. A compile-time size bound
  keeps `AddressSpace` at or below 1 KiB so the fork call chain cannot silently
  exhaust the 32 KiB kernel-task stack as fixed-capacity metadata grows.
  The buddy implementation pre-reserves its final-owner result before locking
  a COW shard, locks each touched shard once, and sends only final-owner /
  unregistered frames through scalar-equivalent cgroup uncharge and optional
  scrub. Its allocation-free teardown window uses a fixed-size counting sort
  to group frames by COW shard in O(pages + shards), rather than rescanning the
  full window for every shard. It then groups without allocation into bounded
  NUMA-cache/buddy transactions that retain the cache lock until displaced
  cached frames are visible in the zone; alternative allocators use the
  scalar default.
- Ordinary private anonymous mmap regions, including MAP_FIXED replacements,
  carry explicit provenance. All base-page backing uses sparse 64-page buckets
  with variable slot prefixes; holes and untouched tails consume no slots. A
  demand fault reserves its exact slot prefix
  fallibly before leaf/rmap publication or filesystem entry. Allocation failure
  retires the ticket and leaves frame ownership with the fault path. Logical
  prefix length is separate from storage: a distant offset cannot force dense
  metadata allocation. Ownership, split, fork, and relocation walks visit
  allocated blocks with explicit page offsets. Two exact-adjacent ordinary
  anonymous VMAs merge when their flags are equal but for the sticky ones
  (`is_mergeable_vma`, `VMA_STICKY_FLAGS`): COW is ORed, SOFT_CLEAN kept only
  if both have it, and protection, lock state, pkey, memory type and every
  madvise flag must match; the range policy is compared through the merge
  hook. The left VMA absorbs the right one: its backing, reserved zero slots
  and per-page marks move to their offsets after the left one's pages, at the
  cost of the right one's allocated slots; an allocation failure leaves both
  VMAs as they were. mprotect (which leaves a VMA whose flags do not change
  unsplit and its leaves untouched), mlock, mlock2, munlock, mlockall,
  munlockall, madvise flag changes, KSM's MADV_(UN)MERGEABLE, mbind and
  set_mempolicy_home_node merge at every boundary of their range, sparse VMAs
  included. At mmap only VMAs whose logical prefix covers every page coalesce
  (LINUX-GAP: a split copies the allocated slots of its pieces, so merging
  runs of lazy mappings would make each partial munmap cost the run).
  File, shared, heap, stack, guard, and special mappings never carry ordinary
  anonymous provenance and never merge. Virtual addresses, PTEs, backing
  order, per-page COW refcounts, and lock accounting are unchanged by a
  merge.
  Fixed replacement completes external-owner retirement in the same
  transaction and exposes no receipt invalidated by coalescing. If merge
  metadata cannot be reserved, publication remains successful as a separate
  VMA. MAP_FIXED_NOREPLACE publishes at the exact address through a
  non-destructive map operation while that same VMA transaction is held;
  an unlocked fast rejection is advisory only, so a racing CLONE_VM insertion
  returns overlap without punching its mapping or retiring external owners.
  Ordinary non-fixed private-anonymous placement follows Linux's cached
  unmapped-area model: it accepts a suitably aligned free caller hint, tries
  the address-space high-water candidate for a no-hint request, then falls
  back to the first aligned hole in the mmap window if that candidate is no
  longer free or reached the ceiling. Non-fixed movable private mremap uses
  the locked first-hole topology search rather than consuming the monotonic
  compatibility cursor. Selection and VMA publication share the
  per-address-space transaction, so holes released by munmap remain reusable,
  later failure consumes no virtual interval, and no CLONE_VM peer can claim
  the selected interval first. Every other no-hint mapping (file, shared,
  device, huge, no-address shmat) and the default mremap/DONTUNMAP
  destination choose by the same rule — the free high-water candidate, else
  the first aligned hole above the floor — so an mmap is refused (ENOMEM)
  only when no gap of its length is free in the window, as Linux's
  `vm_unmapped_area` decides, however much the process mapped and unmapped
  before. A mapping whose backing is prepared between choice and
  publication holds its interval as an `MmapPlacement`; every gap search
  treats a held interval as occupied, and dropping it after a failure
  returns the VA. Only the exec-time loader still bumps the monotonic
  cursor, in a fresh address space.
- In-place growth annexes only free address space (Linux `vma_expandable`):
  under the VMA transaction it takes huge -> regions -> placements and fails
  with `Overlap` if the extension intersects a regular region, a hugetlb
  region, or a held placement. The grown tail is published with no
  invalidation of its own, so the grow first drains every deferred-flush
  range overlapping it, the publisher gate `map_region` and fixed relocation
  already run: no CPU may reach a parked unmap's frames through the tail.
- Every publisher of a mapping runs that gate: before publication, and under
  the VMA transaction that keeps a new unmap from parking in the range
  meanwhile, it drains the deferred-flush ranges overlapping what it
  publishes. The publishers are `map_region`, hugetlb mapping, in-place
  growth, fixed and movable relocation (`MREMAP_MAYMOVE`, and
  `MREMAP_DONTUNMAP` whatever chose the destination), shared relocation and
  aliasing, brk growth, and stack growth. Linux needs no such rule: munmap
  completes `tlb_finish_mmu` before its range can be handed out again.
- A private anonymous munmap that touches no shared owner parks in the
  per-address-space deferred-flush quarantine instead of broadcasting. Its
  leaves are cleared, the removed mapping keeps its data frames, the page
  tables it emptied are detached and parked with it, and the span still to
  be invalidated is recorded: the mapping's own range, widened to whole
  2 MiB granules when a table was detached. The batch drains (one tag-wide
  cross-CPU invalidation, which interrupts idle holders of the root when
  tables are to be freed, and only then the frame and table frees) once it
  holds 512 pages of unmapped mappings or 64 ranges, when a publisher's range
  overlaps it, on reclaim, and at teardown. The threshold is charged with
  the mappings' pages, never with the invalidation span. No parked frame or
  table returns to the allocator before that invalidation. A parked table is
  empty and unreachable from the root, so a stale paging-structure-cache
  entry leads only to a not-present entry. The unmapping CPU retires its own
  translations before the unmap returns: through the drain when the unmap
  filled the batch, otherwise with one INVLPG per page for a span of at most
  `TLB_SINGLE_PAGE_FLUSH_CEILING` pages and one local full flush past it.
- Non-fixed base-page relocation installs the disjoint destination before
  removing the source, publishes backing ownership exactly once, invalidates
  source translations before freeing a truncated tail, and leaves it intact
  when destination installation fails. Ordinary SHARED relocation applies the
  same ordering while holding the VMA then per-address-space shared-owner shard:
  it moves (never clones) resident leaf/rmap authority, transfers kept external
  backing without a retain/release pair, and releases only truncated backing
  after the source broadcast. FILE_DEMAND alias and relocation copy only the
  selected materialized prefix; untouched source, destination, and preserved
  suffix ranges remain implicit and allocate no per-page metadata. Every
  proportional vector and required VMA-index arena slot is fallibly prepared
  before PTE mutation. Provisional Region nodes are then published
  allocation-free; rollback removes those nodes and
  destination leaves while the original source remains authoritative. Private
  and ordinary SHARED moves may select an interval contained in one Region;
  unselected head/tail fragments retain disjoint backing slices and only the
  selected source leaf/rmap range moves. Cross-Region/cross-VMA moves are
  explicit unsupported outcomes. For any fixed shrinking move, Linux ordering
  is intentionally destructive: target retirement precedes source-tail
  truncation, which precedes the move.
  A later failure reports both committed steps so external ownership can make
  the same transition. Architecture page-table frame exhaustion is distinct
  from malformed ranges and occupied/huge leaves and propagates as
  `AllocationFailed` (`ENOMEM` at the syscall boundary).
- Base-page regions live in an arena-backed AVL tree keyed by virtual base.
  Tree links are stable arena indices, removed slots form a non-allocating
  intrusive free list, and `try_reserve_nodes(n)` makes the following `n`
  distinct-key publications allocation-free. Fallible reserve keeps ordinary
  `Vec` amortized spare capacity, avoiding an arena copy at every new VMA
  high-water mark while preserving the pre-mutation reservation guarantee.
  The key and `Region.base` remain equal after every insertion, removal, split,
  stack growth, and relocation.
  Because regions never overlap, admission, point lookup, random insertion,
  and empty MAP_FIXED punches are O(log VMA) and inspect only the
  predecessor/successor or intersecting tree range; ordered iteration remains
  O(VMA). Mapping publication generations live in the same tree entry, so VMA
  and generation publication cannot diverge through a second allocation.
  A fresh, fully reserved index may instead accept strictly increasing keys as
  a right-linked construction chain and rebalance once after the batch. The
  chain remains an ordered owned tree throughout construction; callers must
  finalize a partial prefix before exposing or dropping it after failure.
  Backing ownership and TLB ordering are unchanged by this metadata index
  invariant.
  The periodic NUMA sampler seeks to the VMA containing or succeeding its
  page-aligned cursor and stops at the first eligible resident slot, rather
  than rescanning all preceding VMAs/pages under the IRQ-safe region lock.
- Down-growing user stacks admit the complete page-aligned interval against
  RLIMIT_STACK, RLIMIT_AS, and inherited RLIMIT_MEMLOCK before moving the
  synthetic guard. As in Linux `expand_downwards`, ordinary and
  VM_LOCKONFAULT expansion publishes lazy VMA coverage and demand-backs only
  touched pages; eagerly VM_LOCKED expansion best-effort populates the new
  interval. The VMA transaction revalidates CLONE_VM topology and limits, VMA
  index capacity is reserved before guard removal, and every hardware leaf in
  the gap and replacement guard must be absent before metadata may claim it.
  The mapped-byte and contiguous-stack totals are cached under the region
  lock: insertion, removal, or structural/permission mutation invalidates the
  relevant value, backing-only publication cannot change it, and successful
  monotonic growth advances both totals by the admitted interval. A cache miss
  recomputes from the authoritative ordered VMA index before any limit decision.
  VMA splits for locking or protection retain logical fragment lengths even
  when their physical-backing prefixes are shorter. The faulting page is
  zero-filled and gains rmap/PTE ownership only through the normal demand-page
  ticket transaction. A backing failure after publication leaves the admitted
  stack VMA in place, matching Linux fault semantics.
- Anonymous and file-backed demand faults reserve a page-scoped ticket before
  leaving the address-space region lock. Demand-grown heap/stack and
  FILE_DEMAND backing maps treat absent blocks and omitted tail entries as zero
  sentinels. The claim fallibly reserves the faulting page's block, including
  a hole inside the logical prefix, before filesystem code can retain external
  backing, making the later publication allocation-free. Frame allocation,
  page zeroing, and filesystem callbacks run without the IRQ-disabling region
  lock, so faults on distinct pages of one shared address space may progress
  concurrently. The winning ticket republishes backing and installs its leaf
  while holding the region lock; structural VMA removal cancels every covered
  ticket before a replacement can appear. A cancelled anonymous allocation
  remains owned by the fault path and returns to the frame allocator; a
  cancelled externally-owned file alias is released through its backing-owner
  hook; a cancelled plain `SHARED` file page remains owned by its VMA backing
  object; a cancelled private file page goes back to its file with the hold
  the hook handed over, and a cancelled copy of one returns to the frame
  allocator.
- An anonymous demand fault refused by the protected user reserve reports
  the typed `FrameAllocError::ReservePressure` directly from the allocator;
  fallback policy walks preserve that result rather than collapsing it into
  ordinary exhaustion. The fault reports `ReclaimPressure` only after
  cancelling its exact page ticket and releasing the region and allocator
  locks. The error carries the exact node/request ticket published by the
  allocator. The frame fault path may then register the current stackful task
  in a fixed allocation-free waiter table, park, and retry only after the
  node's kswapd completes a cycle that consumed that ticket. As in Linux's
  `MAX_RECLAIM_RETRIES`, repeated pressure is bounded to sixteen completed
  cycles before the fault fails; a successful allocation or a non-pressure
  error terminates the loop immediately. Completion of an
  overlapping older or background-only cycle cannot satisfy it. Intermediate
  gross eviction is not a retry signal because swap metadata or compressed
  payload allocation can consume those pages before the buddy reserve becomes
  usable. A sequentially consistent ticket handshake orders waiter publication
  against completion, while absent stackful context and full waiter capacity
  fail without sleeping again. File refusal, missing VMAs, and ordinary
  placement/range exhaustion never enter this wait path. The boot overcommit
  mode is Linux's heuristic value `0`; values `1` and `2` retain their Linux
  sysctl meanings.
- COW write faults use the same page-scoped exclusion principle. The ticket
  owner takes a temporary source-frame reference before releasing the region
  lock, allocates and copies outside that lock, and republishes only if the
  same VMA still owns the same source page with WRITE+COW authority. A
  cancelled copy frees its unpublished destination and drops only the pin; a
  successful copy drops both the old region ownership and the pin after the
  new backing is visible. Faults on unrelated pages therefore do not serialize
  on a 4 KiB allocation/copy, while teardown cannot recycle a source mid-copy.
- Every AS-private x86_64 page-table frame has one live entry in the fixed
  atomic ownership registry. Open-addressed probing never overwrites a live
  entry; deletion leaves a tombstone so colliding ownership remains visible;
  lookup may stop only at a never-used slot. Kernel-shared page tables are not
  registered and therefore are never reclaimed by user-address-space teardown.
- Fresh x86_64 user roots initialize every entry before publication without
  redundant whole-page clearing: PML4[0..256] is zeroed and PML4[256..512] is
  copied entry-by-entry from the current kernel root; the private PML4[1]
  replacement points at a fresh PDPT whose entry 0 is zero and whose entries
  1..512 are copied entry-by-entry from the kernel high-MMIO table. Thus no
  stale allocator contents can become a translation even though bytes that are
  immediately overwritten are not cleared first.
- Reverse maps use a 64-way sharded, open-addressed physical-frame index with
  a mixed page-number hash and a maximum 75% occupied-plus-tombstone load.
  Growth rehashes in amortized chunks; deletion beyond the reuse bound leaves
  a tombstone, and missing-key lookup stops only at a never-occupied slot, so
  colliding live owners cannot become false negatives. Each entry stores its
  first `(root, virtual address)` owner inline; a second owner promotes the
  entry to vector storage. Failure-atomic alias publication promotes and
  fallibly reserves every promised vector slot before changing a PTE; ordinary
  racing additions reserve beyond those slots, and rollback or final-owner
  removal retains an empty entry while reservations remain outstanding. Each
  shard may also retain at most 64 empty physical keys as allocation-free reuse
  shells. Sparse high-water tables shrink geometrically; allocation failure
  merely defers the shrink and cannot fail unmap. Owner lookup, tracked-frame
  iteration, migration, swap, and reuse auditing treat only non-empty owner
  states as mapped authority. A relocation destination with no row, or only a
  reuse shell, is prepared fallibly (table growth and owner capacity) before
  any source leaf is revoked; a prepared empty row is excluded from the shell
  count, survives ordinary removal, and returns to exact shell accounting when
  its reservation is released. Frozen relocation retires source owners
  without the shrink so it never allocates.
- `with_revoked_shared_frames` never exposes a partial rebind: all validation
  and allocation precede the first leaf removal; the owner commit observes no
  CPU translation of any source frame on any CPU; afterwards every alias names
  exactly one generation (old on error, new on success) with its original leaf
  attributes. A PROT_NONE leaf keeps its reverse-map owner (for the later
  re-protect), so the census admits owners at found absent aliases and moves
  them with the alias; any owner not at a found alias refuses the move.
- The x86 user not-present demand-fault installer publishes a fresh leaf
  without `INVLPG`, matching Linux's not-present-to-present rule. No stale
  present translation can exist because every older-leaf retirement still
  invalidates before frame reuse. If a CPU retains a negative walk-cache
  result, its one retry reaches the existing backed-page repair branch, which
  verifies the leaf in memory and executes local `INVLPG`; general kernel,
  remap, permission, teardown, and AArch64 paths retain their prior barriers
  and invalidation behavior.
- A demand fault reserves its reverse-map table row and any required alias
  capacity while the fault ticket still exclusively owns the frame. A fresh
  frame's promised first owner remains in the inline representation; only hash
  growth or an existing alias can require allocation. Leaf installation,
  authoritative backing publication, and `add_reserved` then run as one
  allocation-free region-lock transaction. Cancellation or install failure
  releases the reservation before the unpublished frame/reference is returned,
  so no visible user leaf can outlive or precede its reverse-map authority.
- Final-owner address-space teardown relies on the scheduler active-mm's strong
  `Arc` ownership: reaching `Drop` proves no CPU can still execute or repopulate
  the root. Both architectures retire a nonzero lifetime process tag before
  any backing becomes reusable; tag-0 switches flush locally. Teardown may
  therefore detach the complete private tree without clearing every base-page
  leaf first. The unlocked reclaim walk reports only actually-present 4 KiB
  leaves; teardown resolves each reported VA through authoritative Region
  backing and retires both authoritative and stale-descriptor rmap ownership
  before that backing can be reused. `PROT_NONE` and NUMA-hint pages are the
  stable states that intentionally retain an rmap owner without a present leaf,
  and teardown removes those owners explicitly. Lazy absent fork leaves were
  never registered and incur no rmap lookup. Private regions acquire the
  region-wide `COW` provenance bit before fork retains or publishes a second
  backing owner; after translation and rmap retirement, teardown may therefore
  return a non-`SHARED`, non-`COW` region's backing through the unique-owner
  batch path without consulting the COW registry. `COW` regions retain the
  refcounted final-owner path even when all of their pages have since split.
  The reclaimer preallocates
  top-level detachment storage, clears every private root descriptor under one
  short root-shard transaction, and releases that shard before callbacks,
  intermediate-table traversal, or frame-allocation work. Final-owner teardown
  acquires all shared-mapping shards, covering tree detachment, rmap retirement,
  and external backing release. Intermediate and root frames return in bounded
  64-frame batches; x86_64 still requires a live ownership-registry entry at
  every reclaimed level, so copied kernel tables remain outside the detached
  set and can never enter a batch.
- Reclaim progress is denominated only in physical 4 KiB base pages. Every
  shrinker scan receives a strict page budget and may report no more than that
  budget; object counts never advance watermark or allocation-retry progress.
  The slab converts free blocks to page estimates per size class, visits the
  4 KiB class first while dividing pressure fairly across the remaining
  classes, and reclaims only a frame whose complete block set is present on the
  central pool. Frames with permanent PFN descriptors have a separate central
  object chain and exact central-object count in that descriptor. Nonempty
  partial frames and fully central frames belong to disjoint intrusive frame
  lists; refill consumes partial frames first, and reclaim selects from the
  fully central list without searching unrelated objects. Magazine-cached and
  allocated objects are excluded from the central count. Before detachment,
  a bounded page-local walk verifies canaries, offsets, distinct objects and
  complete coverage; the record is cleared before releasing the class lock.
  This bookkeeping does not touch COW counts, pin counts or NUMA provenance,
  and the permanent descriptor remains exactly 64 bytes. Frames allocated
  before descriptor publication, or outside its range, retain an intrusive
  FIFO with a persistent
  allocation-free frame candidate and finite snapshot cursor. A class-lock
  acquisition examines at most 2,048 nodes; concurrent allocations consume
  from that finite snapshot and new frees append after it, so producers cannot
  extend a pass. Partial candidates remain private across bounded visits and
  return to the queue in O(1) after one snapshot; a complete candidate detaches
  exactly one frame. The old whole-list address sort is forbidden. A size
  class keeps at most SLUB's `min_partial` (`clamp(ilog2(size)/2, 5, 10)`)
  empty tracked frames: a dealloc spill that leaves more only sets a flag
  (the dealloc path never calls the buddy), and the executor maintenance
  point returns the excess, clamping each batch to `empty - min_partial`
  under the class lock so concurrent per-CPU drains cannot overshoot.
  Remote magazines are flushed only by their own
  CPU at that point, on a `slab::shrink` generation request. The slab
  updates class ownership under the class lock, then releases that lock before
  buddy return, cgroup uncharge, or any callback that can re-enter the
  allocator. The negative cgroup uncharge path reached during final-owner
  return is itself allocation-free. Test
  cleanup unregisters only its named/test-marked shrinkers and cannot erase a
  live slab, page-cache, or other production registration.
- Slab fast-path allocation accounting is cache-local: each magazine publishes
  its free occupancy after a local push/pop, while the central-free count moves
  only on batched refill, spill, grow, and reclaim paths. The diagnostic
  `in_use` value is the saturating difference between total grown blocks and
  those two free inventories. A concurrent snapshot may cross a publication
  boundary, but the shrinker treats the result only as a hint; reclaim safety
  continues to require every block of a frame to be present on the locked
  central list before detachment.
- Synchronous direct compaction is permitted only for higher-order allocations
  made with local interrupts enabled. An allocation reached while an IRQ-safe
  metadata lock is held skips compaction and follows its existing scattered or
  failure path, so migration cannot recursively acquire reverse-map or other
  allocator-adjacent metadata locks. Order-0 allocation remains non-compacting.
- Direct compaction is also skipped unless `migrate::compaction_suitable(node,
  order)` holds — Linux `__compaction_suitable`: node free pages exceed
  `min + compact_gap(order)` (`2 << order`), plus `low - min` for orders above
  `PAGE_ALLOC_COSTLY_ORDER` (3). Below that the failure is a shortage, not
  fragmentation, and compacting would hold the target block's free frames out
  of the pool that the caller's fallback depends on.
- The compaction path never enters the heap: it runs on the failure path of an
  allocation, with IRQs masked under the node cache drain, where a nested heap
  allocation can neither compact nor reclaim. `compact_block` tracks held
  frames in a fixed stack bitmap, `compact_scan` collects at most 64 candidate
  blocks on the stack, `rmap::try_for_each_tracked_frame` walks shard keys in
  bounded stack chunks (the callback can stop the walk with
  `ControlFlow::Break`; the walk is a candidate hint that may skip or repeat a
  key across a concurrent resize), and single-owner migration reads its owner
  with the allocation-free `rmap::sole_owner`. Compaction migrates only
  single-owner frames; a COW-shared frame leaves its block uncompacted.
- `GlobalAlloc` invokes its selected backend exactly once. On failure it
  publishes a bounded per-node reclaim request, wakes kswapd, and returns null;
  it never invokes a shrinker, sleeps, or retries while its caller may hold an
  arbitrary kernel lock. Concurrent requests coalesce to the largest target.
  Kernel and user-backing frame allocations proactively wake local kswapd below
  the low watermark, and an explicit allocation-failure request is serviced
  even when aggregate free pages remain above that watermark. OOM policy runs
  only in schedulable kswapd context: a pending kill is considered only after
  an explicit requested pass makes no progress and the same reserve predicate
  still rejects an allocation; progress or a concurrent recovery defers killing
  until a later failed allocation requests another pass. Global victim selection
  is serialized across node workers and the chosen victim is reaped before a
  competing worker may select another. OOM authorization is
  packed into the same per-node atomic word as its matching reclaim target and
  monotonic completion sequence. User-fault OOM authority also carries a
  waiter-required bit: it expires if no live waiter owns a ticket consumed by
  that cycle, so a handled failure or exited stressor cannot make a late pass
  kill an unrelated process. Generic kernel allocation failures request
  reclaim without authorizing OOM because fallible heap callers may handle the
  error. Eager `mlock` population is an explicitly scoped non-fault OOM site:
  when reserve pressure ends the synchronous population with `EAGAIN`, it
  republishes the request without the fault-waiter requirement so the failed
  syscall cannot leave every memory hog resident while later kernel work drains
  the protected reserve. `Never` overcommit mode still suppresses that
  authorization. Other explicitly scoped non-fault OOM policy likewise does
  not require a waiter. Eager `mlock`, `mlock2(flags=0)`, and MCL_CURRENT
  population also call the upper layer's O(1) fatal-signal predicate before
  each page fault, outside every address-space and allocator lock. Cancellation
  stops further allocation while retaining already-published LOCKED metadata,
  matching Linux GUP's `fatal_signal_pending(current)` escape. One
  compare-exchange transaction consumes the target/authorization/
  ticket while preserving the sequence base, so neither an existing ordinary
  request nor a failure arriving during a pass can mismatch completion with
  another cycle. Once a node enters the low band, kswapd keeps
  balancing against the live deficit to high rather than treating gross page
  eviction as net watermark progress; one zero-yield CLOCK ageing pass is
  retried before declaring no progress. A `brk` extension
  reserves virtual address space only; physical user frames are allocated
  lazily by the demand-fault path and inherit the same watermark policy.
- OOM victim execution liveness is independent of allocation lifetime. Each
  scheduler slot increments its address space's atomic live-task count before
  publication, exec attaches the replacement before exposing it and detaches
  the old root afterwards, and final slot drop decrements only after the task
  cannot be polled again. The reaper requires an acquire observation of zero
  before taking the region lock and issuing a forced tag-wide shootdown. This
  admits passive strong owners (active-mm handoff, process metadata, `/proc`
  snapshots) without mistaking them for executable threads. A live victim is
  kept on the bounded queue without consuming retries and its one-to-zero
  transition wakes the boot-preallocated reaper. Only a post-quiescence
  `try_lock` collision consumes the bounded retry budget. The queue is a
  pre-reserved `VecDeque`: front pop and back requeue are O(1), a serialized
  pass holds at most one victim outside it, and the reserved extra slot makes
  requeue allocation-free even if selection fills the logical backlog.
- PSS is a range-selection weight, never evidence that physical memory was
  released. Watermark progress advances only by conservative reverse-map
  `expected_free_pages`; locked, malformed, and zero-yield ranges are skipped.
  Private-anonymous CLOCK selection retains an approximate virtual scan cursor
  under the authoritative region lock. A bounded pass resumes after its last
  inspected page and wraps once; VMA mutation may leave the cursor in a hole,
  which is handled by seeking to the next ordered region. Candidate execution
  still revalidates residency, eligibility, and ownership independently.
- Order-0 watermark reclaim does not trigger compaction. Higher-order allocator
  failure remains the compaction admission signal and invokes the bounded
  node-local direct-compaction path before giving up, matching Linux's
  separation between kswapd and order-aware kcompactd work.
- The zram backend owns one encoder scratch buffer under its existing pool
  lock and reuses it across a batch. Each successful page-out fallibly allocates
  only the exact compressed payload; encoder scratch is never charged as
  persistent swap storage and an allocation failure leaves the batch resident.
  The zpool slot directory and zram slot-to-handle index grow in fallible
  page-sized chunks, so sustained reclaim never depends on geometrically
  doubling a multi-megabyte physically contiguous metadata vector.
- Final address-space teardown retires swapped leaves and backend slots in
  fixed, at-most-512-entry stack batches. It never allocates vectors proportional to a
  pressure victim's swapped-page count; each batch clears validated leaves
  under the root lock, removes the matching authoritative records, and then
  discards their backend slots before page-table reuse.
- Boot huge-page reservation never claims the architecture-reserved low-memory
  window or any caller-protected physical range. The loaded kernel image is a
  mandatory protected range, and every successful claim is returned as a buddy
  exclusion before the same usable map is donated. Free 2 MiB and 1 GiB frames
  are partitioned by physical NUMA node, so strict-node allocate, free, and
  per-node statistics are O(1); boot pre-reserves each node stack for its total
  outstanding reservation so a later free cannot grow a vector while holding
  the huge-pool IRQ-safe lock. Multi-frame allocation precomputes each policy
  order before taking that lock, pops the complete vector in one critical
  section, and rolls every pop back to its original node before returning an
  exhaustion error; callers never observe partial batch ownership. On x86_64,
  `map_huge_region` holds one per-root page-table mutation lock across every
  fresh huge leaf in the region; a failed leaf releases that lock before
  ordinary rollback unmaps, and no backing is published to region metadata
  until the complete leaf batch succeeds.
- aarch64 page-table writers are serialized by the same 64-way root-physical
  lock sharding model as x86_64. Base-page scatter installation holds one shard
  across the run and publishes all fresh descriptors with one `DSB ISHST` /
  `ISB`; contiguous teardown clears all leaves before issuing per-VA
  `VAALE1IS` operations bracketed by one `DSB ISHST` / `DSB ISH` / `ISB`.
  MAP_FIXED punching, MADV_DONTNEED, region teardown, and fresh huge-region
  installation use those root transactions, so unrelated address spaces do
  not serialize and a same-root intermediate-table race cannot orphan leaves.
  Permission and COW write-protect rewrites use one break-before-make
  transaction per region: all old leaves are cleared, one batched all-ASID
  invalidation completes, then all non-zero replacements are installed and
  published once. Parent `rematerialize` is a real rewrite on both supported
  architectures; it may not be a no-op after fork while the parent's live leaf
  is still writable. Contiguous mapping and clearing cache the current L3
  table, so up to 512 adjacent 4 KiB leaves share one L0/L1/L2 walk in each
  phase without weakening the root-lock, publication, or
  invalidate-before-reuse transaction.
- x86_64 scatter installation, permission changes, and COW write-protect
  rewrites hold one root mutation shard per region. Their helpers cache the
  current leaf table, so up to 512 adjacent 4 KiB pages share one
  PML4/PDPT/PD walk; permission changes directly replace present descriptors.
  Each transaction completes one bounded local invalidation phase after the
  final leaf write;
  `AddressSpace` then issues only the remote half of a range shootdown for a
  peer-active small run, or one full non-global local/remote flush for a large
  multi-region rewrite. No backing becomes reusable in this permission-only
  path, and zero lazy sentinels are never installed as physical address zero.
  A successful x86_64 map promotes USER/WRITABLE requirements into every
  intermediate descriptor only after proving the destination leaf absent;
  requirements are derived independently per leaf, failed maps leave existing
  permissions unchanged, and leaf flags remain the final authority.
- **An invalidation reaches every CPU that can cache the address space,
  lazy holders included.** A CPU can cache a user root's translations only
  while that root is its live or announced CR3 (tag 0) or its tag is in the
  CPU's residency history (lifetime PCIDs). The scheduler keeps a user root
  loaded after its task stops running, across round ends and idle, and runs
  the next task of that address space without a CR3 write, so "holds the
  root" is decided from `CURRENT_ROOT`/`LOADING_ROOT`, never from whether a
  task of the address space is running (Linux `mm_cpumask`, which a lazy CPU
  stays in). A holder that is not idle is interrupted. An idle holder is
  charged a full non-global flush that `mark_busy` performs before the next
  dispatch whether or not that dispatch writes CR3; when the invalidation
  frees page-table pages it is interrupted instead, because it may walk them
  speculatively while it services interrupts (Linux `freed_tables`). Every
  path that frees page-table pages passes `freed_tables` to its flush.
- **A page goes to swap in Linux's order, through the swap cache.** A batch
  charges and reserves the slots of the pages not in the swap cache yet
  (`folio_alloc_swap`), then, under the region lock, replaces each leaf by a
  swap entry with an atomic exchange whose old leaf gives the page's dirty
  state, and puts the page into the swap cache, which takes a frame reference
  of its own (`try_to_unmap_one`, `swap_cache_add_folio`). One flush retires
  every CPU's translation of the batch, and only then are the mappings'
  references dropped (`try_to_unmap_flush`). The other mappings of each page,
  found through the reverse map, become swap entries of the same slot the same
  way, each address space under its own lock with its own flush. Last, with no
  lock held, every page that only the swap cache still has is written and
  freed (`pageout`, `__remove_mapping`). A store that raced the unmap through a
  stale translation is therefore in the written copy. A fault that found no
  swap entry and then finds the page gone to swap when it claims the page
  takes it from swap, never fills it (`do_swap_page`). A truncate takes the
  swapped copies of a private file mapping in its window with the mapped ones,
  giving up their slots, and keeps the mapping (`zap_pte_range` with
  `even_cows`).
- **The swap cache is where every leaf of a page meets.** A fault on a swap
  entry whose page is in the cache maps that frame without a read; one whose
  page is being read waits for the read (`folio_lock_or_retry`); one whose
  page is only in its slot reads it, and the pages that follow in the region
  are read with it and stay unmapped in the cache (`swap_vma_readahead`). The
  page is mapped exclusive, and writable if the region allows it, only when
  nothing else has the frame; else it is mapped read-only in a copy-on-write
  region and a store copies it (`do_swap_page`, `wp_can_reuse_anon_folio`).
  While a page is being written no store reaches it (zram's stable writes). A
  write that fails leaves the page in the cache, dirty, with its swap entries;
  `shrink_swap_cache` writes it again. munmap, mprotect, MADV_DONTNEED,
  mremap, mlock, fork and the OOM reaper take swap entries as they find them
  and wait for no batch; a slot that loses its last owner while its page is
  being read or written is freed when that is over.
- **A page that is not anonymous memory is dirty as a page.** Its frame
  carries `PG_dirty` (`page_flags`), set by tmpfs when it writes the page, by a
  store fault in a shmem mapping (`fault_dirty_shared_page`), and from the
  dirty bit of each leaf of a shmem mapping that goes: munmap, `MAP_FIXED`,
  mremap's shrink and exit take the leaf with an exchange that returns it
  (`zap_present_folio_ptes`). Migration copies it (`folio_migrate_flags`); the
  frame's free clears it (`free_pages_prepare`). A page of a file's cache keeps
  its state with the cache. smaps counts a page dirty if its leaf, its marks or
  its page say so, and asks the cache of a file's page that a private file
  mapping maps (`smaps_account`). An anonymous page's state stays in its
  mappings' marks.
- **A private mapping of a file maps the file's page and never writes it.**
  A frame a private `FILE_DEMAND` region maps that carries `page_flags` FILE
  is its file's (`!folio_test_anon`): the region holds it twice, once by the
  owner hold the fault hook handed over (released through the shared-frame
  release hook) and once by a COW reference (`folio_dup_file_rmap_ptes`).
  No leaf of it is ever writable (`copied_on_store`, as for the zero page);
  every store copies it (`cow_split_mode`, `write_needs_private_copy`,
  `populate_vma_page_range` with `FOLL_WRITE`), whatever its COW count.
  Every way a mapping drops it (munmap, `MAP_FIXED`, mremap's shrink or
  truncated tail, `MADV_DONTNEED`, a truncate's zap, a hole punch, the OOM
  reaper, teardown, a cancelled fault) drops the COW reference first and then
  gives the hold back, so the frame is never freed by a mapping and outlives
  the reference. fork shares it with the child, which takes a hold and a
  reference of its own and never copies it for a pin (`copy_present_ptes`
  copies only anonymous pages). It counts in `MM_FILEPAGES` and RSS
  (`add_resident_page`). Short-term GUP pins do not unshare it
  (`gup_must_unshare`); KSM merges only the mapping's copies; migration,
  NUMA hinting and the NUMA-hint scan leave it (`SharedMapping`), as for a
  shared mapping's page. A truncate removes it from every private mapping
  (`even_cows`); a hole punch zeroes the cache page in place and leaves the
  copies (`even_cows = 0`). `LINUX-GAP`: no private fault-around, reclaim
  does not unmap a page that private mappings map (`page_mappings` lists
  shared rows only), migration of a file's page is refused, and a futex on
  an unwritten private page keys on the mm, not the inode.
- **A page that comes back is charged to its slot's memory cgroup.** A slot is
  charged to the nearest online cgroup at or above its page's, against
  `memory.swap.max`, and records it; a page read from it is charged to that
  cgroup, or to the faulting task's if it is gone (`mem_cgroup_swapin_charge_folio`).
  The slot's charge is returned when the slot is freed; an offline cgroup is
  released only once it has no memory and no swap charged.
- **A tier move never lets a fault see a slot that is gone.** It holds each
  source slot as a read into the swap cache, of its contents into a frame that
  nothing maps (`swap_cache_alloc_folio` in `zswap_writeback_entry`), so a
  fault on it waits for the move; it leaves a slot whose page is in the swap
  cache, being read or being written. It writes the contents to a run of slots
  in the target area, then, under the region lock, makes the leaves that still
  name a source name its new slot (`pte_same_as_swp` in `unuse_pte`), only if
  they are all of the source's owners: those, and the memory cgroup's charge,
  go to the new slot. Only then is the source given up and its faults woken;
  they find the new entry. If the write fails, or a source has another owner
  (fork, KSM), the source stays with its contents and its new slot is given
  up.
- Migration moves a page that is in the swap cache together with its place
  there (`__folio_migrate_mapping`); a page that is being written is busy
  (`Pinned`, move_pages -EBUSY). KSM does not merge a page in the swap cache.
- Lock order for swap: vma transaction -> shared-mapping shards -> huge
  regions -> region table -> (swap lock -> per-frame swap-entry spill, demand
  wait buckets) and the page-table lock of the root. The swap lock is never
  held while a region table is taken, nor across a backend call. A TLB flush
  under the region lock is allowed.
- Teardown clears all stable swap leaves and gives their owners up in fixed
  stack batches. Shared, file-backed, locked, device and non-write-back pages
  are not swapped out. A fork child that has not touched a page has no reverse
  map entry for it, so its mapping keeps the frame, which stays in the swap
  cache until the child touches or drops the page.
- **A swap slot lives as long as a leaf names it.** Fork copies the swap
  entries of the parent with an owner each, all or none, before the child can
  run. mremap writes the entries at the new place before it clears the old ones,
  under the region lock, without a change of owners; munmap and MAP_FIXED
  clear the leaves first and give up the owners afterwards. A slot is discarded
  and reused only when its last owner is gone, so no leaf can name another
  page's data. A page table with a swap entry in it counts as used: no path that
  frees empty tables takes it.
- **What a page was used for survives its leaf.** A page is accessed or dirty if
  its leaf or its `PageMarks` say so (Linux: pte or folio). Whoever removes a
  leaf whose page stays adds the state of the leaf, which the removing exchange
  returns, to the marks in the same region-lock hold; whoever clears a property
  clears both; whoever builds a leaf takes the state from the marks. The rules
  per path are Linux's:

  | Path | accessed | dirty | soft-dirty |
  | ---- | -------- | ----- | ---------- |
  | fault for a load | set | clean | kept |
  | fault for a store | set | set | set |
  | fork, parent | kept | kept | kept |
  | fork, child | cleared | kept | kept |
  | COW break by a store | set | set | set |
  | unsharing copy (KSM break) | set | cleared | kept |
  | mprotect, `PROT_NONE` and back | kept | kept | kept |
  | compaction, NUMA migration, shared frame move | kept | kept | kept |
  | mremap, page moved | kept | kept | set |
  | swap-out | dropped | dropped (the page is dirty when it is back) | kept |
  | swap-in | set | set | kept; set by a store |
  | KSM merge | set | set | cleared |
  | MADV_FREE | cleared | cleared | kept |
  | writeback of a shared file page | kept | cleared | kept |
  | MADV_DONTNEED, guard markers, truncation | dropped | dropped | dropped |

  A region without `WRITE` has the dirty state of all its pages in the marks,
  and so has every page that fork or KSM shares, so that a later fork passes
  over them without a look at their leaves.
- **Soft-dirty tracking takes write access and nothing else.**
  `clear_refs(SoftDirty)` (x86_64 only, Linux `CONFIG_MEM_SOFT_DIRTY`) first
  gives every region `SOFT_CLEAN`, then for each batch of pages clears the
  `SOFT_DIRTY` marks, write-protects the leaves, and flushes the translations on
  every CPU before it releases the region lock. From then on a page of such a
  region without the mark gets no writable leaf from anyone
  (`needs_soft_dirty_wp`), so its next store faults. That store is resolved only
  if the region is logically writable; the region's `WRITE`, `COW` and
  write-notify rules come first and decide as they do without tracking. Hugetlb
  pages have the region's flag alone (`vma_wants_writenotify`). A process that
  never asked for tracking pays one flag test per leaf.
- **On aarch64, DBM means "may be written now".** A leaf has it only if its
  mapping may write the page at this moment: not for a page shared by fork or
  KSM, and not for a file's page that has to be reported written first. A clean
  page of such a mapping is AP[2] read-only with DBM, and hardware or
  `set_access_flags_4kb` may make it writable and dirty without the region lock.
  That is sound because whoever takes the right away changes the leaf under the
  root lock with a compare-exchange. `write_protected` clears DBM and moves the
  dirty state into `SW_DIRTY` in the same store (`ptep_set_wrprotect`).

## 5. Architecture notes

### x86_64
- A swap entry has PRESENT clear and bit 1 set as its marker, the type in
  bits 2-6 and the offset in bits 7-57.
- Process roots use lifetime PCIDs 17..=4095; tags 1..=16 remain reserved for
  domain roots and tag 0 is the flushing fallback. Boot enables CR4.PCIDE on
  every CPU independently of the PKS/PCID domain backend and issues nonzero
  process tags only after every online CPU proves PCIDE+INVPCID. Activation
  publishes conservative tag residency before loading `root|pcid|NOFLUSH`.
  Scheduler restore and own-stack resume preserve a current nonzero tag;
  mapping mutation invalidates every CPU in that tag's residency history, and
  final-owner teardown completes a tag-wide shootdown before allocator reuse.
  A tag-0 root reloads CR3 without NOFLUSH whenever a CPU switches to it, so
  only the CPUs whose CR3 holds the root can cache its translations. That set
  is `CURRENT_ROOT`/`LOADING_ROOT` (`tlb_shootdown::root_holder_mask`), and it
  includes a CPU that keeps the root loaded after its task stopped running:
  the scheduler holds a user root across round ends and idle (lazy TLB,
  scheduler §3.1) and skips the CR3 write for the next task of that address
  space. Every mutation therefore runs the remote half against that set,
  whether or not the address space is `CLONE_VM`-shared; an address space
  changing itself with no other holder sends no IPI. An idle holder is charged
  a full flush before its next dispatch (`mark_busy`), which does not depend on
  a CR3 write, except when page-table pages are freed, which interrupts it.
  Foreign mutation and forced reaping retain unconditional cross-CPU
  invalidation.
  A CPU rejoining after the gate closes flushes all local contexts before it is
  marked online, covering shootdowns that occurred while it was offline.
- Paging: 4-level (possibly 5-level where CPUID says so).
- PKS: `MSR_IA32_PKRS` is the per-CPU rights mask; updated on domain
  enter/exit. Page-table PK field (bits 59..62 of PTE) stores the key.
- PAT: every CPU programs Linux's layout WB, WC, UC-, UC, WB, WP, UC-, WT
  (`narf_arch::x86_64::pat`); user memory types select it through
  PWT/PCD/PAT. The direct map's 1 GiB leaves are PAT slot 0 over all of
  phys `0..max_ram` including MMIO holes, so a BAR's direct-map alias has
  the MTRR type (UC on real boards) and is never dereferenced; Linux maps
  only RAM there. The boot RAM classifier covers usable, kernel and ACPI
  reclaimable/NVS ranges, independently of allocator donation; ambiguous
  Reserved entries may be MMIO and are not assumed to be RAM.
  Non-RAM ranges have no user memtype tree: a user WC alias of a
  BAR the kernel `ioremap`s UC is not refused (Linux would downgrade the
  user request in non-strict mode). Both are non-cacheable, so no
  cache-coherency alias arises.
- SMEP/SMAP mandatory; CET shadow stack desired.
- **Page sizes:**

  | Size   | PTE level | Notes                                           |
  | ------ | --------- | ----------------------------------------------- |
  | 4 KiB  | leaf PTE  | base page; required                             |
  | 2 MiB  | PDE PS=1  | "large page"; required                          |
  | 1 GiB  | PDPTE PS=1 | "huge page"; requires `CPUID.80000001H:EDX[26]` |

  A `Folio` of order *k* backs a 4 KiB × 2^k region. For `map_huge`,
  the folio must be order ≥ 9 (2 MiB) or order ≥ 18 (1 GiB) and the
  head frame must be naturally aligned to the target size.

- **Kernel address space (PML4 slots):**

  | Slot(s)  | Base                  | Contents                              |
  | -------- | --------------------- | ------------------------------------- |
  | 0        | `0x0`                 | AP trampoline pages *only* — see below |
  | 1        | `0x0000_0080_0000_0000` | high MMIO window; never maps RAM    |
  | 272      | `0xFFFF_8800_0000_0000` | `vmalloc` / `ioremap`               |
  | 279      | `0xFFFF_8B80_0000_0000` | guarded kernel stacks (`kstack`), same slot on aarch64 |
  | 384..510 | `0xFFFF_C000_0000_0000` (`KERNEL_DIRECT_MAP_BASE`) | direct map of RAM |
  | 511      | `0xFFFF_FFFF_8000_0000` (`KERNEL_VIRT_BASE`) | kernel image        |

  **The kernel does not identity-map RAM.** PML4[0] retains only
  `[AP_TRAMPOLINE_EXEC_BASE, + AP_TRAMPOLINE_EXEC_LEN)` (`0x8000..0xA000`)
  — the pages an AP executes between its SIPI vector and the jump to
  high-half code — and the buddy excludes them. Consequences:

  - Reaching RAM by a physical address requires `PhysAddr::kernel_ptr` /
    `kernel_mut_ptr`; a bare `phys as *mut T` is only correct before
    `direct_map_activate()`, where the offset is still 0.
  - MMIO goes through `ioremap` (uncached), never the direct map, which
    is write-back. A BAR is reached via `MmioRegion::virt`, not
    `.phys`; PCI config space via the segment's ECAM window.
  - Crates below `narf-memory` in the dependency graph (`narf-arch`,
    `narf-firmware`, `narf-initramfs`, `narf-fdt`) cannot call
    `kernel_ptr`; they read the same offset from `narf_lib::directmap`,
    which `narf-memory` publishes once the direct map is live.
  - `text_poke` closes the *writable aliases* of a physical page. The
    identity VA is no longer one of them; see `alias_vas`. `pageattr`
    retypes the same aliases' cache selector (4 KiB leaves only, PAT slot 1
    WC / slot 2 UC-) and shares `text_poke`'s split and `CPA_LOCK`.
    Permission changes invalidate global range entries and every non-global
    PCID context on all CPUs before publishing executable text or releasing
    its backing. A kernel alias may be cached under an inactive userspace
    PCID; invalidating only the current context is insufficient.

### aarch64
- Paging: 4-level, 4 KiB granule (default) or 16 KiB / 64 KiB granules
  on platforms that prefer them, 48-bit VA.
- A swap entry is Linux's arm64 layout (`arch/arm64/include/asm/pgtable.h`):
  valid, table and `PTE_PRESENT_INVALID` (bit 11) clear, the type in bits
  6-10, the offset in bits 12-61. It has no marker bit, so slot 0 of an area
  is never handed out (Linux keeps it for the swap header) and no swap entry
  is the empty leaf. arm64 has no soft-dirty bit; the page's soft-dirty state
  lives in its marks.
- `AddressSpace::activate` installs the address space's TTBR0 low-half root.
  Scheduler dispatch retains that root across an exact same-MM successor,
  switches directly for a different user MM, and restores the incoming TTBR0
  before a kernel task, maintenance, idle, or return. It keeps an
  `Arc<AddressSpace>` alive until after every hardware-root transition. Each
  live process root receives a unique ASID from the hardware-supported
  namespace after tags 1..=16, which remain reserved for domain roots. A switch
  to a nonzero lifetime tag does not flush; final `AddressSpace` teardown
  broadcasts `TLBI ASIDE1IS` before making that tag reusable. Pool exhaustion
  falls back safely to ASID 0 with a local full invalidation on every
  distinct-root switch.
- Final-owner teardown retires a nonzero lifetime ASID before releasing data
  backing or translation tables. It then clears all valid L0 descriptors under
  the root mutation shard, drops the shard, reports present L3 Page descriptors
  for rmap retirement, and returns translation-table frames in bounded
  allocator batches. No CPU can execute the retired root during the unlocked
  reclaim walk, and every reported data frame remains live until its callback
  returns.
- Page-table mutation invalidates by VA for every ASID across the
  inner-shareable domain (`VAAE1IS` / `VAALE1IS`). This is required because
  the mutated root need not be the TTBR0 context active on the issuing CPU.
  Mutators take a 64-way root-physical lock; contiguous base-page teardown
  batches the required barrier sequence around the complete run rather than
  paying it once per leaf, while still issuing one last-level TLBI operand per
  page for CPUs that do not implement range TLBI. A change of permissions or
  of the accessed and dirty state alone is made in place by compare-exchange,
  with one TLBI sequence for the run behind it. A leaf that gets another output
  address or memory type obeys break-before-make: the invalidate barrier
  sequence completes before the replacement descriptor is stored.
- Accessed and dirty state: each CPU sets `TCR_EL1.HA`, and `HD` without a
  broken-DBM erratum, if it has FEAT_HAFDBS (`narf_arch::aarch64::hafdbs`). CPUs
  with and without it run side by side. An access flag fault, and a write
  permission fault on a clean page with DBM, end in `record_access`, which
  invalidates the page's translation for every ASID: such a fault may come from
  a translation that another CPU has outdated.

  | Dirty | Writable | AP[2] (RDONLY) | DBM (51) | SW_DIRTY (55) |
  | ----- | -------- | -------------- | -------- | ------------- |
  | no    | no       | 1              | 0        | 0             |
  | no    | yes      | 1              | 1        | 0             |
  | yes   | no       | 1              | 0        | 1             |
  | yes   | yes      | 0              | 1        | any           |
- MTE: memory tag is 4 bits, stored in the top byte of the address plus
  tag storage. We assign one tag per domain.
- MAIR_EL1 = `0x44F004FF` (`narf_arch::aarch64::mair`): Normal, Device-nGnRE,
  Normal-Tagged, Normal-NC, Device-nGnRnE at indices 0..=4. Encodings are
  Linux's; indices keep every pre-existing descriptor bit-identical.
- TBI1/TBI0 enabled; TCR_EL1 configured for MTE.
- **Page sizes (4 KiB granule configuration):**

  | Size    | Level       | Notes                                                |
  | ------- | ----------- | ---------------------------------------------------- |
  | 4 KiB   | L3 leaf     | base page; required                                  |
  | 2 MiB   | L2 block    | required                                             |
  | 1 GiB   | L1 block    | required when VA region is appropriately aligned     |
  | 512 GiB | L0 block    | supported by architecture; not used by NARF pre-1.0  |

  **Contiguous hint (PTE bit 52):** 16 contiguous aligned PTEs at any
  level can share a TLB entry. NARF's `map_folio` sets the contiguous
  hint automatically when the folio order equals 4 (16×4 KiB = 64 KiB),
  7 (16×2 MiB = 32 MiB), or 10 (16×1 GiB = 16 GiB). This halves or
  better the TLB-pressure cost of huge mappings.

- **64 KiB granule option.** On platforms configured for a 64 KiB
  granule, the base page is 64 KiB, and huge-page sizes become 512 MiB
  and 16 GiB. NARF supports the 64 KiB configuration as a build-time
  option for embedded aarch64 SoCs that prefer it; the default is
  4 KiB to match x86_64 closely.

**MTE is NOT symmetric to PKS.** PKS is a per-CPU rights register; a
single `WRMSR` changes which keys are accessible. MTE is
pointer-provenance: the domain identity is embedded in the *tag value
of each pointer* in use. There is no per-CPU "active domain" register
on aarch64. To enforce that code in domain N cannot read domain M's
data, every pointer crossing the domain boundary must be re-tagged.

Consequences NARF accepts:

- `set_domain_rights` on aarch64 has no `WRMSR`-equivalent. It is
  implemented by reconfiguring `SCTLR_EL1.TCF` (sync fault vs. async
  vs. off) and by the pointer-tagging discipline enforced in `ipc/`
  and `capabilities/`.
- Cross-domain pointer transfer on aarch64 requires an explicit
  retag — see `ipc/` §4. On x86_64 a stale pointer to another
  domain's memory is caught by PKS at the access; on aarch64 a
  legitimately-tagged pointer *is* authority to access, so the
  hardware cannot catch a confused-deputy pointer.
- TCF mode is part of `DomainSavedState`. The scheduler restores it
  alongside PKRS on x86_64.

This asymmetry is intentional. The HAL in `arch/` exposes a single
`DomainPrimitive` trait; implementers must understand the two backends
are not performance-equivalent and that the aarch64 backend relies on
discipline at every cross-domain pointer move, not just a register
flip.

## 6. Dependencies

- **Consumes:** `arch/`, `frame/`, `boot/`, `console/` (calls
  `console::remap_to_virtual` during MMU bring-up per `console/` §3.1;
  skipping this call bricks the console at paging-enable time).
- **Provides to:** everything (heap, VM, domains). **`scheduler/` is a
  first-class consumer** for `save_domain_state` / `restore_domain_state`
  on every context switch and on every direct context transfer — the
  PKRS save/restore coupling is load-bearing for correctness, not an
  optimisation.

## 7. Stage assignment

Stage 1: buddy + page tables + direct map for the Frame.
Stage 2: domain manager, PKS/MTE enable, per-domain slab allocator.

**Status (2026-05-10)** — Stage 1 heap migration largely
done. See `heap-migration.md` for the per-phase / per-acceptance
breakdown. Modules in tree:

- `buddy.rs` — per-NUMA-zone free lists, orders 0..10 (4 KiB
  to 4 MiB), donate / alloc / free / drain_into.
- `slab.rs` — power-of-two size classes 16..4096, per-CPU
  magazines + central per-class lists, `try_alloc_atomic` /
  `try_dealloc_atomic` for IRQ-context callers.
- `heap.rs` — hybrid bootstrap-bump → slab `#[global_allocator]`,
  `BOOTSTRAP_CAPACITY = 8 << 20`.
- `hugepage.rs` — boot-reserved, protected-range-aware, per-NUMA-node 2 MiB /
  1 GiB pools (cmdline `hugepages_2m=N` / `hugepages_1g=N`) with hstate
  accounting; `hugetlb.rs` resizes them at runtime (buddy-backed growth,
  surplus/overcommit, reservations, 1 GiB → 2 MiB demotion).
- `atomic_pool.rs` — driver-side `AtomicPool<T>` fixed-capacity
  pool for IRQ-critical paths that can't tolerate even
  `try_alloc_atomic` failure.
- `context.rs` — `is_sleepable()`, `irqs_enabled()`,
  `AllocContext` enum, debug assert at slab-alloc entry.

Stage 2 / 4 still owe: domain tagging through `SlabOpts` and per-domain
accounting. The allocation-free, page-denominated shrinker subsystem is in
tree, including bounded slab-page return and per-node kswapd wake integration.

## 8. Resolved decisions

### 8.1 Domain multiplexing policy (resolved)

**Decision (was open):** **task-local domain-id remapping**
is the chosen policy. `DomainId::DRIVER(n)` is a logical slot;
the actual PKS key in use depends on which task is currently
polling on this CPU.

Implementation: `CpuLocal` carries a per-task remap table
`[u8; 16]` mapping logical domain → PKS key. The scheduler
restores this table on context switch alongside PKRS. Logical
domain 9 ("first driver") might be PKS key 9 in task A's
context but PKS key 12 in task B's context.

Cost: an extra `[u8; 16]` per task (16 bytes), one
`memcpy_volatile` on context switch (negligible compared to
the existing PKRS save/restore).

Benefit: NARF can support far more concurrent drivers than the
hardware's 16 PKS keys would suggest, because each task's
working set rarely needs more than 4-5 distinct domains active
simultaneously.

This decision is what makes hundreds-of-drivers scaling
possible at the domain level.

### 8.2 MTE tag width policy (resolved)

**Decision (was open):** **NARF assumes ≥16 tags** and gates
booting on the assumption. Currently both PKS (x86_64) and
MTE (aarch64) provide exactly 16; if a future arch had fewer
(e.g. 8), NARF would either:

- Boot with a reduced `DomainId` enum (some drivers refuse
  to load).
- Reject boot and require the platform-specific kernel build
  to opt out of strict isolation.

The choice would be platform-engineering at port time, not a
runtime degradation. For the foreseeable future (x86_64 PKS,
aarch64 MTE) we have 16; lock this assumption.

### 8.3 Kernel ASLR (resolved)

**Decision (was open):** **kernel ASLR is enabled and
randomises 24 bits** of the kernel image base. Page-table
walks and domain-tagging are unaffected — the randomised
offset is applied at boot before any domain assignment.

Per-allocation ASLR (each kalloc result randomly placed) is
**not** done; the cost is too high for the benefit (kernel
heap allocations are typically known to a local attacker via
side channels regardless).

The 24-bit kernel-base entropy interacts with domain tagging
trivially: domain assignment is per-virtual-region, the region
is determined post-randomisation. No coupling.

### 8.4 Folio API (resolved)

**Decision (was open):** **adopt the Folio abstraction**. The
v0.2 spec already includes the Folio types; v1.0 makes them
the canonical multi-page allocation primitive.

Single-page (4 KiB) allocations still go through `alloc_frame`
returning `PhysFrame`. Multi-page allocations go through
`alloc_folio(order)` returning `Folio`. The buddy allocator
internally always works in folios; `PhysFrame` is just `Folio`
of order 0 with a thinner wrapper.

`filesystem/` will use Folios as the page-cache currency
when it adopts a unified page cache. Drivers consuming DMA
buffers see `Cap<DmaBuffer, _>` whose backing is a Folio of
the appropriate order.

### 8.5 Per-CPU slab magazines (resolved)

**Decision (was open):** **per-CPU magazines mandatory** for
hot caches. The slab API in §3 already declares `MagSize`;
v1.0 makes the default non-`None` for any cache used by hot-
path code.

Defaults:

- Allocations < 256 bytes: `MagSize::Small(16)` per-CPU
  magazine.
- Allocations 256 bytes ≤ size < 4 KiB: `MagSize::Medium(64)`.
- Allocations ≥ 4 KiB: `MagSize::Large(256)` for caches with
  > 1 K obj/sec churn, `None` for cold caches.

Cache stats are tracked (`tracing/`) so the magazine size can
be tuned per-cache. The default heuristic above is the v1
contract; the tunable knob is `SlabOpts::magazine`.

## 8a. SPD5 sub-module (`spd5`)

`spd5/` is a clean-room decoder for the JEDEC Serial Presence
Detect EEPROM that DDR5 modules expose over the SMBus / I3C side-
band. References (public-only):

- **JEDEC Standard JESD400-5** — DDR5 SPD Annex L (SPD5 Hub Device
  and SPD5 Memory Module Specifications). Public document.
  §1.2.3 (1024-byte EEPROM map). §1.4 (manufacturer ID = JEP-106
  bank + ID). §1.5 (timing fields stored as 16-bit little-endian
  picosecond values). Annex C (CRC-16/CCITT-XMODEM trailer over
  bytes 0..1021).
- **JEDEC Standard JEP106BJ** — manufacturer's identification code
  registry. Public.
- **JEDEC JESD79-5B** — DDR5 SDRAM core spec. Public. Defines the
  timing parameters whose minimum values the SPD5 region encodes
  (tCKAVGmin / tAAmin / tRCDmin / tRPmin / tRCmin / tRFC1min /
  tRFC2min / tRFCsbmin).

Surfaced:
- `Spd5::parse` — verifies CRC and decodes the SPD revision +
  module type + manufacturer JEP-106 bank/id + module part number
  + 6 picosecond timing minimums + 3 nanosecond refresh minimums.
- `data_rate_mt_per_s` — turns tCKAVGmin into the bus data rate.
- `crc16_ccitt` — the polynomial-0x1021 / init-0 / no-XOR variant.

## 9. ABI versioning

`memory/` exports through SDK at `@v0`:

- `DomainId` enum + driver-slot accessor — frozen (any change
  is `MEMORY_ABI_MAJOR` bump).
- `Folio` / `PhysFrame` types — fields are `pub(crate)`; only
  the trait operations are exported.
- `MapFlags` bitfield — additions are minor bumps,
  reserved-MBZ.

Drivers don't allocate frames or folios directly (the SDK
gate forbids it); they consume `Cap<DmaBuffer, _>` via `io/`.
The exported types are for kernel-internal subsystems only.

`MEMORY_ABI_MAJOR = 1`, `MEMORY_ABI_MINOR = 0`.

## 10. Open questions

(none — all v0.2 questions resolved in §8)
