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

A driver maps a range that firmware or a device named only through a claim of
`ioremap_cap`, which says what the range is: `claim_device_window` refuses all
known System RAM; `claim_firmware_window` takes memory the firmware kept back,
ACPI RAM included, and refuses the kernel image, memory donated to the
allocator and hotplugged memory; `claim_ram_window` is for RAM the caller owns
and maps write-back only. `ioremap_window` maps a claim.

`iomem` says whose a range is (Linux `iomem_resource`). `reserve(phys, len,
holder) -> Result<Reservation, ReserveError>` gives a range to one holder, and
`ReserveError::Busy` names the one that has part of it already. The range is free
when the `Reservation` drops. `note_bar` and `forget_bars` are for the bus, and
`note_fixed` for windows the kernel runs on, such as an interrupt controller:
neither can be reserved by a driver. The rows are in the TCB arena, and the table
grows with its lock released. `snapshot` is what `/proc/iomem` prints.

`ioport` is the same for I/O ports (Linux `ioport_resource`), in a table of its
own that `/proc/ioports` prints. `reserve_muxed(port, len, holder)` is async: it
waits for other muxed reservations of the range, and for no others. The kernel
holds the ports that every PC has (`note_standard`, the list of
`standard_io_resources`), PCI configuration mechanism 1, and the blocks that the
FADT describes, so no driver gets the interrupt controllers, the timer or the
ACPI registers.

The x86_64 ioremap window reserves 32 GiB so large resizable PCI BARs fit;
the following 2 GiB remains the frame-backed valloc heap. Aligned 2 MiB
non-RAM spans use large leaves, while unaligned spans and any span intersecting
known System RAM use 4 KiB leaves. This keeps the WC-to-WB RAM clamp exact.

**Heap requests above the largest buddy block (32 MiB, Linux `kvmalloc`).**
They are served from the valloc heap alone, as physically scattered pages, and
counted in `LargeDetail::vmalloc_live` / `vmalloc_frames`. One request may take
at most a quarter of the valloc heap (512 MiB). It must leave an eighth of the
valloc heap (256 MiB) free for the other users, and leave the zone it draws
from above its `high` watermark plus the lowmem reserve. A request over one of
these bounds fails without taking a page; when another CPU takes the memory
meanwhile, the pages already taken are given back. Such a buffer has no
contiguous physical range: a device needs `alloc_pages_on` or a mapping of each
page. The same is true of any heap buffer above 4 KiB when no contiguous block
was free (`vmalloc::is_valloc_ptr`). A protection domain's slab does not use
the valloc heap and still refuses these sizes.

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
pub struct KernelStack;                   // Send + Sync; Deref<[u8]>; Drop defers unmap
impl KernelStack {
    pub const fn empty() -> Self;         // len 0, drop is a no-op
    pub fn alloc(len: usize) -> Result<Self, KstackError>; // 0 < len ≤ 128 KiB
    pub fn alloc_in_domain(len: usize, domain: DomainId)
        -> Result<Self, KstackError>; // leaf key = domain (x86_64)
    pub fn alloc_tcb(len: usize) -> Result<Self, KstackError>;
        // leaf key = FRAME_TCB (15); caller gates on frame confinement
    pub fn domain(&self) -> Option<DomainId>;
    pub fn base(&self) -> u64; pub fn top(&self) -> u64; pub fn len(&self) -> usize;
}
pub fn stack_domain(addr: u64) -> Option<DomainId>; // fault attribution
// Protection-key tagging of RAM pages on every kernel alias
// (pageattr; splits huge alias leaves, records per page):
pub unsafe fn pageattr::set_pages_protection_key(
    pages: &[PhysFrame], key: u8) -> Result<(), PageAttrError>;
pub unsafe fn pageattr::set_va_range_protection_key(
    va: u64, len: u64, key: u8) -> Result<usize, PageAttrError>;
pub unsafe fn pageattr::clear_pages_protection_key(
    pages: &[PhysFrame]) -> Result<(), PageAttrError>;
// Dynamic TCB arena: dedicated chunks keyed FRAME_TCB before
// publication (confinement on), never returned to the frame
// allocator; backs narf_lib::tcb_arena::{TcbVec,TcbBox,
// TcbArc} (cap-table slots, cross-domain registries) so
// growth inside a domain never re-keys storage to that
// domain. Pre-install allocations use the lib seam's static
// early pool (never the global heap), adopted and tagged at
// install. aarch64: tag-14 Tagged Normal window pages carved
// from 2 MiB superchunks whose direct-map blocks are retyped
// Tagged Normal too (alias-complete); confinement off / no
// MTE is dedicated untagged pages, stated in stats.
pub fn tcb_arena::install(key_pages: bool) -> bool;
pub fn tcb_arena::stats() -> tcb_arena::TcbArenaStats;
pub struct GuardHit { pub stack_base: u64, pub stack_top: u64 }
pub fn guard_hit(addr: u64) -> Option<GuardHit>;      // lock-free, fault path
pub fn stack_containing(addr: u64) -> Option<(u64, u64)>;
pub enum CpuStack { Executor, Irq, Entry, Softirq, Exception }
pub fn set_cpu_stack(which: CpuStack, index: usize, base: u64, top: u64);
pub fn cpu_stacks() -> [(u64, u64); CPU_STACKS];      // the running CPU's, lock-free
pub fn area_contains(addr: u64) -> bool;
pub fn randomize_window();
```

**The stack for received frames (`softirq_stack`, Linux
`do_softirq_own_stack`).** Every CPU has one guarded stack of 128 KiB, installed
with its interrupt stack, on which `narf_net::softnet` receives what `netif_rx`
is given, so that the depth of the caller and that of the receive path do not
add up. `run` stays on the caller's stack where the CPU has none yet or is on it
already. The caller has preemption off or interrupts masked until `run`
returns, and nothing in it sleeps. The stack-frame check of the build knows the
first function on it by name, and holds the longest call path from there against
its size (`frame_budget::OWN_STACKS`).

```rust
pub const softirq_stack::SOFTIRQ_STACK_BYTES: usize;   // 128 KiB
pub fn softirq_stack::install(stack: KernelStack);     // for the running CPU, once
pub fn softirq_stack::bounds() -> Option<(usize, usize)>;   // the running CPU's
pub fn softirq_stack::on_it() -> bool;
pub fn softirq_stack::in_use() -> bool;
pub unsafe fn softirq_stack::run<F: FnOnce()>(f: F);
```

**Deferred VA-range frees (`deferred_free`, Linux lazy `vfree`).**
`vmalloc::vfree`, a `KernelStack` drop and `module_text::free` only
enqueue the retired range on a fixed, allocation-free ring; the
unmap, broadcast invalidation and frame release run in
`deferred_free::drain()`, called by the executor sleep pump with no
lock held and by the matching allocators when the queue backs up or
their VA/slot space runs out. Until drained, the VA stays mapped and
unreused and the frames stay out of the buddy, so a stale
translation never names reused memory. A retired range still ends the
one below it, so neighbours are freed in any order; the free paths themselves
never wait for a shootdown acknowledgement under whatever lock the
caller holds (`GlobalAlloc::dealloc`, RCU reclaim, unload paths).
`drain()` does nothing in an interrupt or with a spinlock held. A
`vfree` or stack drop that finds the ring full there goes on an
overflow list linked through the retired memory itself (Linux
`vfree_atomic`), or, for a stack, which its domain can write to until it
is unmapped, into a bitmap of slots, so it neither waits nor fails; the
next drain that may run empties them all. `deferred_free::stats()` reports
pending/deferred/drained and overflowed counts and the counted inline
fallbacks when the ring stays full through a drain. The allocator failure report follows the same rule: it prints
through a try-lock console path inline when free, and otherwise
defers the formatted text to the same drain.

Each stack occupies the bottom of its 256 KiB-aligned slot; slot 0 is never
allocated. Leaves use `valloc`'s flags (RW, NX, non-global, protection key 0 for an
ordinary stack, the owning domain's key for `alloc_in_domain`, and
`FRAME_TCB` for `alloc_tcb` — the guarded IST/rsp0/hardirq stacks when
frame confinement is on).
`guard_hit` attributes an unmapped address to the stack in the next slot up —
the one whose overflow reaches it — and is what #PF/#DF (x86_64) and the
bad-stack entry (aarch64) consult.

Each CPU records with `set_cpu_stack` the stacks it keeps for good: the
executor's, the hard-interrupt handlers', the baseline entry stack and the
exception stacks. Those and the stack of the current task are all that a walk of
the running context's frames may read (Linux `get_stack_info`).

```rust
pub struct PhysFrame;     // owned 4 KiB physical frame (base page)
pub struct VirtAddr(u64);
pub struct DomainId(u8);  // 0..16

/// Which nodes a refused allocation could have used (Linux `oom_constraint`):
/// all, or a mask of them by the cpuset or by an `MPOL_BIND` policy.
pub enum reclaim::Constraint { None, Cpuset(u64), MemoryPolicy(u64) }
pub struct ReclaimTicket {
    pub node: usize,
    pub sequence: u32,
    /// A memory cgroup's limit refused the page, not the allocator.
    pub memcg: bool,
    pub constraint: Constraint,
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
    pub const HOST:        DomainId = DomainId(4);
    pub const TRACER:      DomainId = DomainId(5);
    pub const KEYS:        DomainId = DomainId(6);
    pub const ACPI:        DomainId = DomainId(7);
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
/// uncharge(MemcgId, bytes), memcg OOM(MemcgId, pid) run by the OOM reaper
/// once reclaim from the cgroup got nowhere.
pub fn install_page_charge_hooks(
    charge: fn(u64, u64, bool) -> Result<MemcgId, MemcgId>,
    uncharge: fn(MemcgId, u64),
    oom: fn(MemcgId, u64) -> bool,
);
/// Kernel memory charged to the current task's memory cgroup by its owner, by
/// bytes from the stock of the CPU; None = refused at memory.max. Drop uncharges that
/// cgroup. memory.stat has it as slab_unreclaimable, or as what `of` names.
pub struct KernelCharge { .. }
impl KernelCharge {
    pub fn current(bytes: u64) -> Option<Self>;
    pub fn of(item: KernelItem, bytes: u64) -> Option<Self>;
    pub fn current_anyway(bytes: u64) -> Self;
}
/// The memory cgroup that the buffers of a socket are charged to, by whole
/// pages and through a stock of each CPU: that of the task that called
/// `current`, for as long as a clone exists, also after the cgroup is removed.
/// `charge` neither sleeps nor allocates; `false` is a refusal at memory.max,
/// which `force` charges past. `make_room` drops clean page cache of the cgroup
/// that is at its limit, without the lock of a socket. Without feature `cgroup`
/// it charges nothing.
pub struct SockMemcg { .. }
impl SockMemcg {
    pub fn current() -> Self;
    pub fn is_some(&self) -> bool;
    pub fn charge(&self, pages: u32, force: bool) -> bool;
    pub fn uncharge(&self, pages: u32);
    pub fn make_room(&self, pages: u32) -> bool;
    pub fn under_pressure(&self) -> bool;
}
/// (feature `cgroup`) Give back what the CPUs keep for the sockets of cgroup
/// `root` and below; how many pages that is.
pub fn sock_memcg::drain(root: u32) -> bool;
/// The rows of memory.stat for memory of the kernel; `Other` has none of its own.
pub enum kmem::KernelItem {
    Stack, PageTables, SecPageTables, Percpu, Vmalloc,
    SlabReclaimable, SlabUnreclaimable, Other,
}
/// More ways to have a `KernelCharge`. At memory.max `waiting` reclaims, waits,
/// and has the OOM killer asked; `None` is a refusal after that. Who may not wait
/// is let through, and so is `anyway`, for what is made with locks held.
impl KernelCharge {
    pub const NONE: Self;
    pub fn of(item: KernelItem, bytes: u64) -> Option<Self>;
    pub fn waiting(item: KernelItem, bytes: u64) -> Option<Self>;
    pub fn waiting_on(item: KernelItem, node: usize, bytes: u64) -> Option<Self>;
    pub fn anyway(item: KernelItem, bytes: u64) -> Self;
    /// For the cgroup that is charged for `self`, whichever task asks.
    pub fn more(&self, bytes: u64) -> Option<Self>;
    pub fn more_anyway(&self, bytes: u64) -> Self;
}
/// Have up to 64 pages ready on this CPU for what is charged `anyway` next, as
/// `waiting` has room made. With no lock held. `false`: fail with ENOMEM.
pub fn kmem::charge_first(size: u64) -> bool;
/// (feature `cgroup`) A process may be in another memory cgroup than before.
pub fn kmem::tasks_moved();
/// The same for a frame just allocated, until that is freed.
pub fn kmem::charge_frame(frame: PhysFrame, item: KernelItem) -> bool;
/// The same for a block that is allocated with locks held, whatever the limit.
/// `charge_first` makes the room before they are taken.
pub fn kmem::charge_block_anyway(frame: PhysFrame, order: u8, item: KernelItem);
/// Reclaim and wait for room if page tables that the current task made took a
/// cgroup past its memory.max; whether there is room. With no lock held.
pub fn kmem::make_up_for_tables() -> bool;
/// (feature `cgroup`) Bytes that the CPUs keep charged for `root` and below, and
/// what they have not told `memory.stat` yet: node, row and bytes.
pub fn kmem::stocked(root: u32, uncounted: impl FnMut(usize, KernelItem, i64)) -> u64;
pub fn sock_memcg::stocked(root: u32) -> u64;
pub fn alloc_folio(order: u8) -> Option<Folio>;     // 2^order base frames
/// Contiguous kernel block with every byte at or below `limit_phys`
/// (inclusive), searched across all online nodes — the frame half of
/// Linux `dma_set_coherent_mask` (32-bit masks: `0xffff_ffff`). No
/// fitting block (incl. a limit below managed RAM) is `Exhausted`, never
/// a frame above the limit. The block is claimed atomically against its
/// floor first (Normal `min` for a wide mask, the atomic headroom for a
/// true 32-bit mask), the slab-reclaim retry scan is capped at 8 passes,
/// a remote node's cache drain is try-locked, and every failure wakes
/// kswapd. Free with `free_pages`.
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
/// fails on such machines. An ordinary request that `Normal` cannot serve above
/// its `min` is served from Dma32 while that has more free than its own `min` and
/// the lowmem reserve (Linux's zonelist). An explicit `Normal` request stays strict
/// and is never remapped to Dma32 by the caller-facing API.
pub enum Zone { Dma32, Normal }
/// Allocate `2^order` contiguous frames from `zone`. The Dma32 zone is
/// reserved for DMA-constrained callers; an explicit `Normal` request must
/// never take Dma32 frames. Retries (slab reclaim, cache drain, compaction)
/// stay within the requested zone. Fails fast when the zone is exhausted
/// (Linux `__alloc_pages` behaviour); no cross-zone fallback.
pub fn alloc_pages_zoned(zone: Zone, order: u8) -> Result<PhysFrame, FrameAllocError>;
/// From the default zone: `Normal` when the machine has RAM above 4 GiB (while
/// the early-phys ceiling is in force, `Dma32` — see `Zone` above), else `Dma32`.
/// Like every ordinary request it may fall back from `Normal` to Dma32.
pub fn alloc_pages(order: u8) -> Result<PhysFrame, FrameAllocError>;
/// `alloc_pages_zoned` on one NUMA node (cross-node fallback only when the
/// node cannot supply the zone at all).
pub fn alloc_pages_on_zoned(node: usize, zone: Zone, order: u8) -> Result<PhysFrame, FrameAllocError>;
/// The cache-drain and direct-compaction retries of the `alloc_pages`
/// family run only from a context holding no IRQ-safe spinlock and not
/// servicing an IRQ/trap (the `GFP_ATOMIC` boundary): both take locks a
/// peer may hold while waiting for a lock the caller holds, so under a
/// metadata lock they fail fast instead. Refusals are counted by
/// `drain_compaction_gated()`.
pub fn drain_compaction_gated() -> u64;
/// Per-zone free-memory watermarks (Linux `struct zone._watermark[]`,
/// `include/linux/mmzone.h:959`): each zone sizes its own min/low/high
/// from its own total RAM with the existing scale machinery
/// (`min = clamp(4·√total, floor, ceil)`, low/high derived by band).
/// `reserve_permits` is zone-aware (the requested zone's band, mapped
/// through the early-phys ceiling); per-zone checks drive kswapd
/// wakeups. User memory, and kernel memory whose amount a program decides
/// (`AllocContext::KernelAboveMin`), is refused at `min` of the zone it comes
/// from (Linux `ALLOC_WMARK_MIN`), a copy-on-write copy like any other;
/// `AllocContext::Kernel` goes below `min` but a non-atomic caller leaves the
/// atomic headroom (64 pages, capped at `min`/4 — Linux `ALLOC_HARDER`) for
/// IRQ/spinlock allocations, which may draw to zero, as may reclaim itself
/// under the memalloc scope. The gate is an atomic claim, not a check: a
/// caller claims its pages of headroom above its floor (per zone; per
/// node+zone for strict-node allocations) for the attempt's duration, so
/// concurrent allocators cannot pass the check together and drain past the
/// floor. A claim refusal wakes/requests reclaim (OOM-authorized only for a
/// sleepable kernel allocation; a ticket for a user allocation).
/// A block of several pages claims in the zone that it comes from alone, and is refused
/// there without a ticket. An ordinary one asks Dma32 next, before its caller reclaims.
/// A single page that may come from any node comes last from the nodes that are
/// down to their share of `min` (`get_page_from_freelist`).
/// A masked allocation that could be
/// served from Normal skips the Dma32 leg once it would breach
/// `min(Dma32) + reserve` (Linux `lowmem_reserve`,
/// `mm/page_alloc.c:3653,3715`), and takes Normal instead; 32-bit allocations
/// may consume that reserve. Reserve = max(64 MiB, Normal_pages/256) — Linux's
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
/// One uninitialised order-0 user page for a system call that prepares it outside a
/// page fault (`execve`'s new program): in `User` context, so refused before
/// the kernel's reserve and charged to the caller's memory cgroup. On
/// `ReservePressure` it waits for the ticket and tries again, as a fault does.
pub fn reclaim::alloc_user_frame_waiting() -> Result<PhysFrame, FrameAllocError>;
/// Return independently owned frames; buddy batches COW shard acquisition and
/// bounded no-allocation cache/zone publication, while alternative allocators
/// retain the scalar default.
pub fn free_frame_batch(frames: &[PhysFrame]);
/// Internal final-owner path: caller proves every frame is uniquely owned and
/// absent from COW/page-table registries, allowing allocator implementations
/// to bypass shared-owner lookups.
pub(crate) unsafe fn free_unique_frame_batch(frames: &[PhysFrame]);
/// Retain every non-zero COW backing while locking each touched refcount
/// shard once; duplicate entries represent distinct owners.
pub fn cow::inc_ref_batch(frames: &[PhysAddr]);
/// Return counts in input order while locking each touched shard once.
pub fn cow::count_batch(frames: &[PhysAddr]) -> Vec<u32>;
/// The count of one frame without the reference of the swap cache.
pub(crate) fn cow::count_beside_cache(phys: PhysAddr) -> u32;
/// The count that decides whether a private page is written in place: one for
/// a pinned page, which is a single mapping's, and `count` otherwise.
pub(crate) fn cow::sharers(phys: PhysAddr) -> u32;
pub(crate) fn cow::sharers_batch(frames: &[PhysAddr]) -> Vec<u32>;
/// Internal physical lifetime holds, separate from fork's COW transition.
pub(crate) fn cow::pin_ref(phys: PhysAddr);
pub(crate) fn cow::unpin_ref(phys: PhysAddr);
/// The same hold without a pin (FOLL_GET): fork shares the page. get_ref
/// fails when the count of such holds is full.
pub(crate) fn cow::get_ref(phys: PhysAddr) -> bool;
pub(crate) fn cow::put_ref(phys: PhysAddr);
/// Held in either way; with a pin; without one.
pub(crate) fn cow::is_pinned(phys: PhysAddr) -> bool;
pub(crate) fn cow::is_dma_pinned(phys: PhysAddr) -> bool;
pub(crate) fn cow::is_got(phys: PhysAddr) -> bool;
/// The page of a tmpfs file or a memfd: user memory above the `min` reserve,
/// charged to the current task's memory cgroup as shmem. Not zeroed.
pub fn frame::alloc_shmem_frame(file: Option<RangePolicy>, position: u64) -> Result<PhysFrame, FrameAllocError>;
/// Kernel memory whose amount a program decides (pipe and device buffers): kept
/// above the `min` reserve, not charged.
pub fn frame::alloc_frame_above_min() -> Result<PhysFrame, FrameAllocError>;
pub fn frame::alloc_pages_above_min(order: u8) -> Result<PhysFrame, FrameAllocError>;
/// `cow::is_pinned`, for the owner of a file's pages.
pub fn frame::frame_is_held(frame: PhysFrame) -> bool;
/// After a refused allocation of user memory, with no lock held: reclaim, or wait
/// for the reclaim cycle it asked for. `false`: do not try again.
pub fn reclaim::wait_to_retry(error: FrameAllocError, waits: u32) -> bool;
/// The waits of a system call for a page that something else takes: `again`
/// waits when `probe` found none, and gives up once others took it 16 times in a
/// row.
pub struct reclaim::PageWaits { .. }
impl reclaim::PageWaits {
    pub fn again(&mut self, probe: Result<(), FrameAllocError>) -> bool;
}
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
/// `installed` gets the index of every page that had no leaf and has one now.
pub unsafe fn x86_64::paging::rewrite_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
    installed: impl FnMut(usize),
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
/// `cleared` gets the index of every leaf removed, `installed` that of every
/// leaf written.
pub unsafe fn aarch64::paging::rewrite_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
    cleared: impl FnMut(usize),
    installed: impl FnMut(usize),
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
    /// Position in an interleave cycle: the page's place in its mapping, or
    /// the task's sequence position for a page without one.
    pub interleave_index: u64,
}
pub fn mempolicy_set(policy: Mempolicy);
pub fn mempolicy_clear();
/// Whose policy an allocation outside a fault's published one follows: a
/// mapping's, a shared-memory file's, or the task's own at its running
/// interleave position. The syscall layer installs the lookup.
pub enum PolicyOf {
    Mapping { space: u64, va: u64 },
    File { file: Option<RangePolicy>, position: u64 },
    Task,
}
/// A policy as `mbind` was given it, and the ones a shared-memory file keeps
/// by page (Linux `struct shared_policy`).
pub struct RangePolicy { pub mode: u32, pub nodemask: u64, pub home_node: u32 }
/// A change makes a new list with interrupts on and swaps it in; equal
/// neighbours are one range, and a file has at most `MAX_RANGES` of them.
impl SharedPolicy {
    pub const MAX_RANGES: usize = 65536;
    pub const fn new() -> Self;
    pub fn at(&self, index: u64) -> Option<RangePolicy>;
    pub fn set(
        &self,
        start: u64,
        end: u64,
        policy: Option<RangePolicy>,
    ) -> Result<(), SharedPolicyFull>;
}
/// Whether any file can have such a policy (`mbind`, or tmpfs `mpol=`).
pub fn shared_policy_possible() -> bool;
pub fn install_policy_hook(f: fn(PolicyOf) -> Mempolicy);
/// Told under the VMA transaction that the stack of address space `space` that
/// began at `bottom` begins at `new_bottom`, so that its range policy grows too.
pub type StackGrowthHook = fn(space: u64, bottom: u64, new_bottom: u64);
pub fn install_stack_growth_hook(hook: StackGrowthHook);
/// Allocations under a policy try one node at a time, nearest first: its
/// default zone, then Dma32 above that zone's reserve; a node whose memory is
/// all below 4 GiB begins with Dma32, also under a policy that only prefers
/// it. Each node keeps its share of `min`. When all nodes are full the error is
/// `ReservePressure` with a ticket for the nearest one's reclaimer, a
/// copy-on-write break included.
/// Page cache: the task's policy, even in a fault (`filemap_alloc_folio`), above
/// the `min` reserve. The first is one page that no memory cgroup is charged for;
/// the second charges the current task's for file pages, and with
/// `AllocContext::Kernel`, for what a kernel thread reads to write dirty pages out,
/// it may use the reserve.
pub fn alloc_cache_frame() -> Result<PhysFrame, FrameAllocError>;
pub fn alloc_cache_pages(order: u8, ctx: AllocContext) -> Result<PhysFrame, FrameAllocError>;
/// A cache page was refused and the filesystem did not say why: ask for room
/// where the task's policy, or its full memory cgroup, needs it.
pub fn request_cache_room() -> Option<ReclaimTicket>;
/// A page fault found the buffer of a device without its pages, and there was no
/// memory for them: ask for a cycle that kills no process (`VM_FAULT_OOM` after
/// `__GFP_RETRY_MAYFAIL`).
pub fn request_device_room() -> Option<ReclaimTicket>;
/// The page a private mapping of a file keeps: the mapping's policy. Charged to
/// the current task, like the next.
pub fn alloc_private_file_frame(space: u64, va: u64) -> Result<PhysFrame, FrameAllocError>;
/// A page that `mmap` fills before the mapping is there: the policy `own` that
/// the file has for it, else the task's.
pub fn alloc_new_mapping_frame(
    own: Option<RangePolicy>,
    position: u64,
) -> Result<PhysFrame, FrameAllocError>;
/// Global Linux MPOL_WEIGHTED_INTERLEAVE ratios (valid weights 1..=255).
pub fn interleave_weight(node: usize) -> Option<u8>;
pub fn set_interleave_weight(node: usize, weight: u8) -> Result<(), ()>;
pub fn interleave_node_at(mask: u64, weighted: bool, index: u64) -> usize;
/// The node of `mask` nearest to `anchor`, itself first.
pub fn nearest_node(mask: u64, anchor: usize) -> Option<usize>;
pub fn interleave_auto() -> bool;
pub fn set_interleave_auto(enabled: bool) -> Result<(), ()>;
pub fn set_interleave_bandwidth(node: usize, bandwidth: u64) -> Result<(), ()>;

/// Runtime memory-hotplug admission. The caller proves the range is real,
/// kernel-mapped RAM that does not overlap boot-reserved or MMIO storage.
/// Admission first prepares each receiving zone's buddy free-list capacity
/// for the post-donation total with no registry or zone lock held (the
/// preparation allocates; a free-list growth under the zone lock would
/// recurse through the slab into the buddy), installs it and donates in
/// one allocation-free lock hold, and drops the retired buffers after
/// unlocking. A range whose capacity cannot be prepared is refused
/// (`MetadataCapacity`) with nothing donated; a zone with no boot RAM
/// accepts hotplug on the same terms as any other.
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
/// Redistribute boot RAM once after parsing SRAT, before SMP and hotplug.
/// While holding buddy zone locks this uses only the firmware topology
/// (`narf_srat_memory_node`). Hotplug takes its registry lock before the zones.
pub fn rebalance_to_topology();
/// Boot RAM uses immutable node provenance in the existing PFN descriptor.
/// After rebalance this is the SRAT node. Without SRAT it is node zero once
/// the frame caches are live. Unknown PFNs, hotplug RAM, and callers before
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

/// Temporarily remove an eligible private resident leaf for NUMA sampling. A page that
/// others have too, that KSM merged, or that is pinned is not eligible
/// (`folio_can_map_prot_numa`).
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
/// Re-derive the band from live zone totals after memory hotplug
/// (online/offline, reserved-range release), preserving a
/// `min_free_kbytes` override (redistributed) and a
/// `lowmem_reserve=` override (kept). A free crossing a node back
/// above its high share wakes that node's allocation waiters via
/// deferred work, without completing their reclaim ticket.
pub fn reclaim::recompute_watermarks_after_hotplug();
pub fn reclaim::node_above_high(node: usize) -> bool;
/// Global allocations entered while a spinlock may have been held
/// (`/proc/vmstat` `alloc_under_lock`), and slab double-free
/// confirmations cut short by the scan cap
/// (`double_free_scan_truncations`).
pub fn context::alloc_under_lock_count() -> u64;
pub fn slab::double_free_scan_truncations() -> u64;
/// Masked block allocation preferring a NUMA node (device node
/// for DMA), nearest-first fallback.
pub fn alloc_pages_below_on(preferred: usize, order: u8, limit_phys: u64)
    -> Result<PhysFrame, FrameAllocError>;

/// Linux-compatible overcommit policy; boot default is Heuristic (0).
pub enum OvercommitMode { Heuristic = 0, Always = 1, Never = 2 }
pub const DEFAULT_OVERCOMMIT_MODE: OvercommitMode;
pub fn set_overcommit_mode(raw: u8);
pub fn overcommit_mode() -> OvercommitMode;
/// `vm_committed_as`, the limit of mode 2 (`vm_commit_limit`), both in pages, and
/// the settings behind it: `vm.overcommit_ratio` (any int), `vm.overcommit_kbytes`,
/// `vm.admin_reserve_kbytes`, `vm.user_reserve_kbytes`.
/// The two reserves follow memory that is added or removed (`reserve_mem_notifier`).
pub fn commit::memory_committed() -> u64;
pub fn commit::commit_limit() -> u64;
/// What the kernel above answers for the current task: whether it has
/// `CAP_SYS_ADMIN`, how large its address space is, and how a line for the kernel
/// log is written. Set once; without it nobody is an administrator and nothing is
/// logged.
pub struct commit::CurrentTask { pub is_admin, pub total_vm, pub log }
pub fn commit::install_current_task(current: CurrentTask);
/// A holder's part of `vm_committed_as`, which goes when the holder does. `charge`
/// is `security_vm_enough_memory_mm`: a refusal is logged, that of `try_charge` is
/// not, its caller having another way.
pub struct commit::Committed { .. }
impl commit::Committed {
    pub fn charge(&mut self, pages: u64, total_vm: Option<u64>) -> Result<(), NotEnough>;
    pub fn try_charge(&mut self, pages: u64, total_vm: Option<u64>) -> Result<(), NotEnough>;
    /// Pages that an object without a reservation (`VM_NORESERVE`: a graphics buffer
    /// of a driver with shmem objects) gets at once for the current task.
    pub fn of_shared_pages(pages: u64) -> Result<Self, NotEnough>;
    pub fn settle(&mut self, pages: u64);
}
/// The same for shared memory: its size, or its pages one by one, for which mode 2
/// looks at the address space of the current task (`shmem_acct_blocks`).
pub struct commit::SharedCommit { .. }
pub struct commit::CommittedPage(..);

/// Cache reclaim is denominated exclusively in 4 KiB base pages. `count`
/// returns an upper bound; `scan(n)` may free fewer pages but must neither free
/// nor report more than `n`. A context with a node is for what lies there: the
/// caches of the heap count their blocks by `slab::node_of`, or take the share that
/// the node has of the heap.
pub struct Shrinker {
    pub name: &'static str,
    pub holds: Holds,
    pub count: fn(&ReclaimCtx) -> usize,
    pub scan: fn(&ReclaimCtx, usize) -> usize,
}
/// Cached pages of files, memory of the kernel heap, or neither.
pub enum Holds { File, Heap, Other }
pub fn shrinkable_pages_of(ctx: &ReclaimCtx, holds: Holds) -> usize;
pub fn slab::node_of(block: *const u8) -> usize;
pub fn slab::is_on_node(ctx: &ReclaimCtx, block: *const u8) -> bool;
pub fn slab::share_of_node(ctx: &ReclaimCtx, pages: usize) -> usize;
/// What the pages of each node are used for (`pgdat->vm_stat`), in pages. A page
/// counts on the node and in the zone it lies in, from when it is taken for the use until it goes
/// back to the frame allocator, whoever frees it. The frame of a program remembers
/// what it holds beside its memory cgroup. Kernel stacks count while a task has them,
/// the heap without its scattered blocks.
pub enum vmstat::NodeItem {
    AnonPages, File, Shmem, Slab, KernelStack, PageTables, SecPageTables, IommuPages,
    /// Pages of `Shmem` that programs have mapped: from the first owner that `rmap`
    /// knows of the frame to the last, without those of graphics buffers.
    ShmemMapped,
    /// Pages of files that are dirty or being written, pages in a balloon, pages of the
    /// vmalloc area, and pages with what swap and zram disks have compressed.
    WritePending, Balloon, Vmalloc, ZsPages,
}
pub fn vmstat::node_pages(node: Option<usize>, item: NodeItem) -> u64;
pub fn vmstat::zone_pages(node: Option<usize>, zone: Option<Zone>, item: NodeItem) -> u64;
pub fn vmstat::count_write_pending(phys: PhysAddr, pages: i64);
pub fn vmstat::count_balloon(phys: PhysAddr, pages: i64);
/// For `/proc/zoneinfo`: the NUMA events of a zone, a CPU's cache of its free frames, and
/// where it lies; and the pages that hold what is known of each frame.
pub fn frame::numa_zone_stats(node: usize, zone: Zone) -> NumaNodeStats;
pub fn frame::page_set(cpu: usize, node: usize, zone: Zone) -> PageSet;
pub fn frame::zone_span(node: usize, zone: Zone) -> ZoneSpan;
pub fn frame::memmap_pages() -> (u64, u64);
pub fn vmalloc::total_bytes() -> u64;
/// What the frame of a program holds; `None` for one of the kernel.
pub fn vmstat::kind_of(phys: PhysAddr) -> Option<PageKind>;
/// The part of `Slab` that the caches in the heap could give back.
pub fn vmstat::slab_reclaimable_pages(node: Option<usize>) -> u64;
/// Tables that a guest or a device goes by, and pages of a graphics buffer that is
/// a file in tmpfs on Linux.
pub fn vmstat::count_secondary_tables(phys: PhysAddr, pages: i64, iommu: bool);
pub fn frame::count_as_shmem(frame: PhysFrame, order: u8);
/// What reclaim did since boot (`enum vm_event_item`): stalls of allocations, pages
/// looked at (`pgscan`) and taken (`pgsteal`) by kswapd, by tasks that need memory
/// and by request, and of files and anonymous ones; what caches of the kernel were
/// told to look at, runs of kswapd, writes to `vm.drop_caches`, and OOM kills; what the
/// allocator gave out and got back, pages that moved, compaction, swap transfers and the
/// balloon; copies of KSM pages, pages given up with `MADV_FREE`, and pages that are
/// locked in memory or not any more. Those of scans count by node.
///
/// The reverse map marks each entry whose mapping is locked (`rmap::set_locked`): the
/// first such entry of a page and the end of the last one count. The mark is made where
/// an entry is recorded for a page of a locked region, also when the page was there
/// before without one or goes to another frame, under the same hold of the region lock,
/// and by mlock and munlock for the pages that are there; it goes with the entry, to
/// another address too.
pub enum vmstat::VmEvent { .. }
pub fn vmstat::count_event(event: VmEvent, n: u64);
pub fn vmstat::count_node_event(node: usize, event: VmEvent, n: u64);
pub fn vmstat::node_events(node: usize, event: VmEvent) -> u64;
pub fn vmstat::events(event: VmEvent) -> u64;
/// Counts the pages of one pass, for `/proc/vmstat` and, through
/// `MemcgOps::count_event`, for `memory.stat` of the cgroups they are charged to. Pages
/// that become active or inactive, that come
/// back after reclaim took them, that go to swap or come from there, and that are given up
/// with `MADV_FREE` count there too, and page faults through `MemcgOps::count_task_event`.
/// Who reclaims goes by the flags of the pass (`KSWAPD`, `DIRECT`, `PROACTIVE`); a
/// pass with none of them, or with `DROP_CACHES`, is not counted. A pass for a cgroup
/// counts in `/proc/vmstat` only as `pgscan_anon`, `pgscan_file` and their like.
pub struct vmstat::ReclaimTally { .. }
pub fn register_shrinker(shrinker: Shrinker);
/// The per-shrinker scan token guards `scan` only, never `count`
/// or another shrinker's scan; a busy shrinker is left out, and what a pass would
/// have asked it for is deferred. A pass asks each for twice the part of its pages that it
/// looks at of a list, in batches of 8 pages; what is less waits for a later pass
/// (`do_shrink_slab`, `reclaim::shrink_objects`). The cached names that are listed for a cgroup
/// and a node are asked for in the same way after the lists of that cgroup
/// (`shrink_slab_memcg`), by number and in batches of 1024 (`memcg::register_slab_reclaimer`),
/// and those of the root with the shrinkers; what goes there does not count as pages
/// freed (`flush_reclaim_state`). Those that hold pages of files run for
/// `vm.drop_caches` alone: reclaim takes such pages from the lists (`vmscan`).
/// What could be freed without swap: pages of files on the lists, and objects.
pub fn shrinkable_pages() -> usize;
/// Compatibility alias with the same base-page unit.
pub fn shrinkable_objects() -> usize;
/// `try_to_free` by its older name.
pub fn shrink_all(target_pages: usize) -> usize;
/// Pages on the lists and objects in the caches of the kernel, under the same pressure; nothing
/// is unmapped or swapped out. It can be some more than the target. `try_to_free_ctx`
/// does the same as far as the flags of its pass allow. A pass
/// that frees less than its target calls `wake_flushers`: what it could not
/// free of the page cache is dirty (Linux `shrink_inactive_list` →
/// `wakeup_flusher_threads(WB_REASON_VMSCAN)`).
pub fn try_to_free(target_pages: usize) -> usize;
/// Install/run the dirty page-cache writeback wake without a filesystem
/// dependency in this crate (`narf_filesystem::writeback` installs one, and the cache of
/// mapped files another). A
/// hook runs on the reclaim path: allocation-free, never waits, and takes no
/// lock reclaim's caller may hold.
pub fn set_flusher_wake_hook(hook: fn());
pub fn wake_flushers();
/// Install/wake the per-node background reclaimer without a scheduler
/// dependency in this crate. `wake_kswapd` is safe under any lock and in
/// IRQ: there it only pends the node's wake bit and raises deferred work —
/// the hook (waker lock + scheduler wake) runs at the scheduler's drain or
/// the next lock-free wake, never under the caller's lock. Inside a
/// memalloc scope it is a no-op, as are reclaim/OOM requests: kswapd and
/// the OOM reaper run their synchronous chunks under
/// `context::MemallocScope::reclaim()` (Linux `PF_MEMALLOC`), and ambient
/// `context::AllocFlags` (`NO_FS`/`NO_IO`/`ATOMIC`/`MEMALLOC`, the
/// `memalloc_nofs/noio_save` axis) gate direct slab reclaim, direct
/// compaction, cache-drain-all, and OOM authorization in the allocator.
pub fn set_kswapd_wake_hook(hook: fn(node: usize));
pub fn wake_kswapd(node: usize);
/// A kswapd that freed nothing 16 times for a node with no zone at its high mark is hopeless
/// (`kswapd_test_hopeless`): an allocation below the low mark does not wake it any more, only
/// a request does, until the node has enough memory again. `/proc/zoneinfo` shows it as
/// `node_unreclaimable`.
pub fn count_kswapd_failure(node: usize, highest: Zone);
pub fn kswapd_is_hopeless(node: usize) -> bool;
/// `hook` starts the kswapd of a node, which gets its first memory while the system runs.
pub fn set_kswapd_run_hook(hook: fn(node: usize));
/// The highest zone that memory of `node` was asked for in since the last call, `before` if
/// nobody asked; and the highest zone up to `zone` that is below its high mark.
pub fn take_wanted_zone(node: usize, before: Zone) -> Zone;
pub fn highest_short_zone(node: usize, zone: Zone) -> Zone;
/// The pages that a pass over `zone` and those below it is still to free.
pub fn reclaim_goal_up_to(node: usize, zone: Zone) -> usize;
pub fn drain_pending_kswapd_wakes();
/// `vm.zone_reclaim_mode` (`get_page_from_freelist`, `node_reclaim`). An allocation of
/// frames or blocks goes through the nodes that it may use, by its policy and cpuset,
/// the nearest first, and takes the first above its low mark. With the mode set it makes
/// room on each one that is not before it goes on, 32 pages or the block, if the node is
/// that of the CPU or has none, is at most `node_reclaim_distance` (30, 32 on Zen) from
/// the first one, and has more pages of files than `vm.min_unmapped_ratio` (1), clean
/// and, without the value 4, neither mapped nor shared memory, or more reclaimable slab
/// than `vm.min_slab_ratio` (5) leaves it. The value 1 takes clean pages that nobody has
/// mapped and the kernel's caches; 4 unmaps mapped ones too, and 4 with 2 swaps out.
/// Dirty pages of files are left to the flusher, which is woken. Not for callers that
/// hold a spinlock or may not reclaim. The heap grows with its own locks held and makes
/// room as soon as it has let go of them; the kswapd of the node swaps out for it.
pub fn zone_reclaim_mode() -> u32;
pub fn set_node_reclaim_distance(distance: u32);
/// All of it, by the task itself, before it allocates: the allocation itself holds locks.
/// A page fault has it done, also when a system call finds a page of its buffer missing,
/// each allocation of pages for the cache of a file, `mlock` and whatever else brings a
/// program's pages in, `MAP_POPULATE`, `execve`, pipes and the buffers of devices. The
/// caller may hold locks that sleep, but none that the device under a swap area needs for a
/// request, since a page it touches can have to come back from there too. The hook looks
/// whether the task may sleep and has the stack for it, and calls `make_room_outside` with
/// interrupts on. `may_swap` is false for a thread of the kernel, which the swap device may
/// wait for: that has pages unmapped only.
pub fn node_reclaim_unmaps() -> bool;
pub enum RoomFor { Page { space: u64, va: u64 }, Task, Cache { order: u8 } }
pub fn make_room_first(what: RoomFor);
pub fn set_make_room_hook(hook: fn(RoomFor)) -> Option<fn(RoomFor)>;
pub fn make_room_outside(what: RoomFor, may_swap: bool);
/// Users of an address space that reclaim takes (`mmput_async`). One that turns out to be
/// the last is left to a worker, which the hook has call `put_last_users`: closing the
/// files that were mapped may need locks that the task which reclaims holds. So is the
/// last reference to an address space without a user that reclaim finds in a fork family.
impl LateUser { pub fn of(space: &Arc<AddressSpace>) -> Option<LateUser>; }
pub fn set_last_user_hook(hook: fn());
pub fn put_last_users();
/// What it asks of the caches: the mapped and the dirty pages of a node in those of the
/// filesystems.
pub fn set_node_files_hook(hook: fn(usize) -> NodeFiles);
/// The pages of programs and of files by age (`mm/folio.c`, `include/linux/mm_inline.h`).
/// Each node has five lists for each memory cgroup: `InactiveAnon`, `ActiveAnon`,
/// `InactiveFile`, `ActiveFile` and `Unevictable`, the newest page first; the last one is
/// only counted. A page is on one of them from its allocation until it is freed, whoever has
/// it: a mapping, several, a file, shared memory or the swap cache. What a program gave up
/// with `MADV_FREE` is among those of files. The neighbours of a page and the name that its
/// file gave it lie in the unused part of the descriptor of its frame (40 bytes); memory
/// that is added while the system runs has a table for them, 10 MiB for each GiB. New pages
/// and those that move wait in batches of 31 for each CPU (`folio_batch`), which kswapd makes
/// (`make_batches`) and `drain_all` empties.
pub enum lru::Lru { InactiveAnon, ActiveAnon, InactiveFile, ActiveFile, Unevictable }
pub fn lru::pages_within(root: u32, node: usize, lru: Lru) -> u64;
pub fn lru::make_batches();
pub fn lru::drain();
pub fn lru::drain_all();
/// The lists of a cgroup, made with it and never freed: the next cgroup with that number has
/// them. When it is removed its pages become the oldest ones of the cgroup above it
/// (`lru_reparent_memcg`). `parent` has to have lists.
pub fn lru::memcg_online(id: u32, parent: u32) -> bool;
pub fn lru::memcg_offline(id: u32);
/// Whether reclaim, which goes through the cgroups as a tree (`css_next_descendant_pre`),
/// still stands where the cgroup `id` was: the number is not for another one yet.
pub fn lru::is_walked(id: u32) -> bool;
/// The nearest cgroup from `id` up that is not removed, and the one above `id`: where a list
/// of objects by cgroup has what is charged to `id` (`list_lru_add`).
pub fn lru::nearest_online(id: u32) -> u32;
pub fn lru::parent_of(id: u32) -> u32;
/// The cgroup and the node that are charged.
pub fn KernelCharge::place(&self) -> (u32, usize);
/// `shrink_slab_memcg` of the cache of names: `fn(id, node, priority, may_go)`.
pub fn memcg::register_slab_reclaimer(reclaimer: SlabReclaimer);
/// One pass for a write of `memory.max` or `memory.high`, for all that is over it.
pub fn memcg::reclaim_over_limit(id: u32, pages: usize) -> Option<usize>;
/// One pass for `memory.reclaim`.
pub fn memcg::reclaim_proactively(id: u32, pages: usize, swappiness: Option<u64>)
    -> Option<usize>;
/// The name by which the cache of a file finds a page again. It is given before anybody
/// else can find the page there, and goes with the page when that is migrated.
pub type lru::FileKey = [u64; 3];
pub fn lru::set_file_key(phys: PhysAddr, key: FileKey);
/// A private page has in the same place in which fork family it is, where it belongs in all of
/// that (`home`, Linux `folio->index`), and the number of the first address space that left it
/// to a child (`oldest`, 0 if that is not certain): whoever has it without an owner in the
/// reverse map has none that is smaller. Fork writes that where it counts its reference. `word`
/// is that of the frame, and `own` the number of the parent.
pub(crate) struct lru::ForkNote { pub(crate) family: u64, pub(crate) home: u64, pub(crate) oldest: u64 }
pub(crate) fn lru::note_fork(phys: PhysAddr, word: u32, family: u64, home: u64, alone: bool, own: u64);
pub(crate) fn lru::fork_note(phys: PhysAddr) -> Option<ForkNote>;
/// Use of a page through a file (`folio_mark_accessed`): the first one marks it, the second
/// one makes it active. A mapping of shared pages that ends, gets guard markers there, or lets
/// go of them (`MADV_DONTNEED`), counts as one use of each that was used through it
/// (`zap_present_folio_ptes`), and mremap
/// takes along which were (`move_ptes`), with `MREMAP_DONTUNMAP` too.
pub fn active::mark_accessed(phys: PhysAddr, pages: usize);
pub fn active::is_active(phys: PhysAddr) -> bool;
/// Reclaim from the lists (`mm/vmscan.c`). A pass goes through the cgroups that it is for,
/// and looks at 1/4096 of each list at first and at all of it in the end. How much of that
/// is anonymous and how much of files says `get_scan_count`: `vm.swappiness`, and what
/// either kind cost lately in pages that were used again, read again or written. Pages leave
/// their list in clusters of 32. An active one becomes inactive when the inactive ones are
/// few (`inactive_is_low`) or came back too often; one of a file that a program runs and used
/// stays once more. An inactive one that was used stays, and is active if that happened
/// twice. Use through a mapping with SEQ_READ or RAND_READ does not count, and in a pass for a
/// cgroup only that of its processes does (`invalid_folio_referenced_vma`). Who has a page
/// since a fork and has not touched it has not used it. `memory.min` and
/// `memory.low` spare their part of a cgroup's pages.
/// A pass that got ahead of what it waits for sleeps a moment if its caller holds no lock
/// (`reclaim_throttle`): 20 ms if others have too many pages off the lists, 100 ms if kswapd
/// meets pages a second time that are still being written, and a millisecond if all dirty
/// pages are being written or nothing went at the last priority but one. The wait ends early
/// when that changes; `nr_throttled_written` counts the pages written meanwhile.
/// The caches of files register what a pass needs of them: how a page is, to unmap pages, and
/// to free one that is clean and that nobody else has. Each finds the page by its name with
/// its own lock held, and does nothing if another page has the frame by then.
pub struct vmscan::FileOwner {
    pub look: fn(FileKey, PhysAddr) -> Option<FilePageState>,
    pub unmap: fn(&[(FileKey, PhysAddr)]),
    pub free: fn(FileKey, PhysAddr, bool) -> bool,
}
pub enum vmscan::FileCache { Filesystems, Mapped }
pub fn vmscan::register_file_owner(cache: FileCache, owner: &'static FileOwner);
/// A page that reclaim met while it was dirty or being written goes next once it is written.
pub fn vmscan::end_writeback(phys: PhysAddr);
/// `zone_reclaimable_pages` for the scope of a pass.
pub fn vmscan::reclaimable_pages(ctx: &ReclaimCtx) -> usize;
/// `MADV_COLD`, and with `page_out` `MADV_PAGEOUT`, for pages that nobody else has mapped. A
/// private one that a fork child shares and has not touched counts as mapped by it, and is
/// the child's alone once the others have ended. The
/// pages that a mapping has of its file go only if `page_out` allows it for an address there;
/// it is called with no lock held. Errors are those of the walk of `madvise_dontneed`.
impl AddressSpace {
    pub fn madvise_cold(
        &self,
        base: VirtAddr,
        len: u64,
        page_out: Option<&dyn Fn(VirtAddr) -> bool>,
    ) -> Result<(), AddressSpaceError>;
}

/// What each page block of 2 MiB is used for (`/proc/pagetypeinfo`): it goes to another
/// migratetype when the allocator takes at least half of it from the lists of one for the
/// other. The allocator goes by its lists alone.
pub const page_blocks::PAGE_BLOCK_ORDER: u8;
pub fn frame::page_block_counts(node: usize, zone: Zone) -> [u64; NUM_MIGRATE_TYPES];
/// KiB of memory in the direct map by 4 KiB, 2 MiB and 1 GiB pages. x86_64 only.
pub fn paging::direct_map_kib() -> [u64; 3];

/// Pages that come back soon after reclaim took them (`mm/workingset.c`). A page that is
/// taken leaves the cgroup behind that reclaim ran for (the root if the machine was short of
/// memory) and the time of its clock, an anonymous one beside its swap slot, one of a file in
/// a table with a place for each page of memory. The clock goes on by one for each page taken
/// for the cgroup or one below it, or activated there. If no more went by than there are pages
/// in use, the page is active from the start. The table is made at the first cache that
/// registers for reclaim and never grows; a page is found by a hash of cache, filesystem,
/// inode and index, or of the device and the anchor of a mapped file, so a wrong match
/// (1 in 2^21) costs an activation, never data.
pub fn workingset::init();
pub struct workingset::File(..);
pub fn workingset::File::new(cache: u64, fs_id: u32, inode: u64) -> File;
pub fn workingset::File::named(name: [u64; 3]) -> File;
pub fn workingset::File::evicted(self, first: u64, phys: PhysAddr, pages: usize);
pub fn workingset::File::refault(self, first: u64, phys: PhysAddr, pages: usize);
pub fn workingset::File::forget(self, first: u64, end: u64);
/// `nr_mapped`, `nr_dirty` and `nr_writeback` of pages that only mappings of a file
/// brought in, and the same rows of `memory.stat`.
pub fn vmstat::count_file_page_use(phys: PhysAddr, from: FilePageUse, to: FilePageUse);
/// `file_mapped`, `file_dirty` and `file_writeback` of `memory.stat` for the cgroup that the
/// folio at `phys` is charged to, before it is freed (`MemcgOps::count_file_use`). The
/// filesystems' caches call it, and the reverse map for shared memory.
pub enum memcg::FileUse { Mapped, Dirty, Writeback, SwapCached, SwapCacheOnly }
pub fn memcg::count_file_use(phys: PhysAddr, file_use: FileUse, pages: i64);
/// Reclaim by a task whose allocation of user memory was refused with `ticket`
/// (`try_to_free_pages`, `try_charge_memcg`): 32 pages from the nodes that the
/// allocation can use, or from the memory cgroup that is full. Returns the pages
/// freed; 0: wait for kswapd to complete the ticket. Does nothing under a spinlock, in
/// IRQ or in a scope whose `AllocFlags` forbid it, reclaim itself among them. A task,
/// but not a thread of the kernel, is held up (0) once half of the node's `min` reserve
/// is used (`throttle_direct_reclaim`). `may_swap: false` writes nothing and takes
/// caches alone.
pub struct direct_reclaim::Caller { pub may_swap: bool, pub kernel_thread: bool }
pub fn direct_reclaim::direct_reclaim(ticket: ReclaimTicket, caller: Caller) -> usize;
/// Memory of the kernel whose amount a program decides (`AllocContext::KernelAboveMin`)
/// never comes out of the reserve. A single page is waited for in a task that may sleep
/// (`slowpath`). Otherwise it,
/// once refused, takes 32 clean pages of files that nobody has mapped back in place and
/// asks again, where the caller may sleep and has stack enough left, by this hook, and
/// holds no spinlock. So does an allocation of the kernel heap before it fails, up to four
/// times, but only on a task's own stack, and not for memory from the slab of a driver's
/// domain, whose limit is not that of the machine. Shared memory (`alloc_shared`, or any
/// allocation in a `with_shared_alloc` window) is the kernel's in every domain, and is
/// reclaimed for. Not from within a shrinker, and only from the caches of files, which
/// wait for no lock of theirs. The hook runs reclaim with the rights and the allocation
/// routing of the kernel, whatever domain's code needs the memory.
/// Pages that may use the reserve are not reclaimed for in place. Returns the hook before.
pub enum direct_reclaim::InPlaceFor { Pages, Heap }
pub fn direct_reclaim::set_in_place_hook(hook: fn(InPlaceFor, &mut dyn FnMut()))
    -> Option<fn(InPlaceFor, &mut dyn FnMut())>;
/// What an allocation of the kernel does when memory is short (`__alloc_pages_slowpath`).
/// `GlobalAlloc` has no place for flags, so the context stands for them: the scopes
/// (`context`), the spinlocks held, and what the hook says of the stack. A task that may
/// sleep stops at the `min` mark, takes pages back itself, waits up to 1 ms, or 100 ms
/// while pages of files are written, for others to get on, and after 16 rounds that freed
/// nothing asks the OOM killer. A block of up to `1 << COSTLY_ORDER` pages does not fail
/// as long as any of that helps; a larger one, or one for the heap that `vmalloc` can do,
/// has one round. With nobody left to kill the kernel panics (`out_of_memory`). Where
/// somebody who was killed has not ended in `oom::VICTIM_NS`, or there is no OOM killer, it
/// is a page below the `min` mark, or none. A task
/// that is killed or exits has those pages after one round.
/// Who may not sleep does not come here and has the pages below the mark at once: an
/// interrupt, the holder of a spinlock or of the CPU, a poll on the executor's stack, work
/// on top of a waiting task (`AllocFlags::NO_WAIT`), and reclaim itself, down to the last.
/// In a scope with `NO_FS` or `NO_IO` nobody is killed: such a task goes on until others
/// have made room. A process that was killed may be waiting for what it holds, and gives
/// its memory back only when its tasks have ended; so after `oom::VICTIM_NS` the task has a
/// page below the mark.
/// A task with a real-time or a deadline policy that may sleep has a page above half of the
/// `min` mark before it waits or is refused, for the kernel and for programs
/// (`ALLOC_MIN_RESERVE`, `alloc_flags_slowpath`).
/// Where not even half of the `min` reserve is left, the task waits for kswapd in one round
/// and reclaims in the next all the same.
/// After 10 seconds in one allocation the log says so, and it hears of one that fails, at
/// most once in 10 seconds each (`check_alloc_stall_warn`, `warn_alloc`): size, restrictions,
/// stack and the state of memory. `report` also ends the kernel where nobody is left.
pub const slowpath::COSTLY_ORDER: u8 = 3;
pub struct slowpath::Waiter { /* fn pointers: may_wait, is_dying, is_realtime, reclaim, pause,
                                 resched, writes, kill, now, report */ }
pub struct slowpath::Request { pub order: u8, pub flags: AllocFlags, pub low: bool,
                               /* 0: the task that runs */ pub task: u64 }
pub enum slowpath::Trouble { Stall(u64), Failure, Deadlock }
pub fn slowpath::install_waiter(waiter: Option<&'static Waiter>) -> Option<&'static Waiter>;
/// The lock class of reclaim (`fs_reclaim_acquire`, `might_alloc`), in a kernel that checks
/// the order of locks. A pass that may enter a filesystem holds it, and an allocation of
/// the heap or of pages that could begin one takes it for a moment.
pub struct slowpath::ReclaimClass { pub hold: fn(&mut dyn FnMut()), pub touch: fn() }
pub fn slowpath::install_reclaim_class(class: &'static ReclaimClass);
pub fn slowpath::might_reclaim();
pub fn slowpath::as_reclaim<R>(enters_fs: bool, pass: impl FnOnce() -> R) -> R;
/// A victim for such an allocation, chosen with no lock held (`__alloc_pages_may_oom`).
/// `Underway`: there is memory, or some is about to come back. `Overdue`: nobody is left,
/// but one who was killed still has memory, or an `exit_mmap` is under way. `Disabled`: no
/// OOM killer is installed. `NoVictim`, with which the kernel ends, is the answer only when
/// neither was so at any time of the choice, and memory is short after it too.
pub enum oom::Relief { Killed(u64), Underway, Overdue, NoVictim, Disabled }
pub const oom::VICTIM_NS: u64 = 2_000_000_000;
pub fn oom::kill_for_kernel(request: Request) -> Relief;
/// What the choice that is made now is for, for the report of an [`OomKiller`].
pub fn oom::request() -> Request;
/// A scope around a future: its flags are on the CPU while it is polled, and only then.
/// `nofs` (`memalloc_nofs_save`): reclaim takes clean pages and may swap, but enters no
/// filesystem: `ReclaimFlags::NO_FS` tells a shrinker, and there is no OOM kill. `noio`
/// (`memalloc_noio_save`): it writes nothing either.
pub fn context::scoped<F: Future>(flags: AllocFlags, future: F) -> Scoped<F>;
pub fn context::nofs<F: Future>(future: F) -> Scoped<F>;
pub fn context::noio<F: Future>(future: F) -> Scoped<F>;
/// One pass over a node because a program asked for it (`user_proactive_reclaim`), by
/// its own swappiness if it gave one. `None`: another task reclaims there.
pub fn direct_reclaim::reclaim_proactively(
    node: usize, pages: usize, swappiness: Option<u64>) -> Option<usize>;
/// `vm.drop_caches`: 1 the clean pages of files, 2 what the kernel's caches can give
/// back, 3 both; 4 ends the lines about it in the kernel log.
pub fn reclaim::drop_caches(what: u64) -> usize;
/// The memory that lies on `node`, for a walk over its frames.
pub fn node_ranges(node: usize) -> Vec<(u64, u64)>;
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
/// Whether user memory that is limited to `constraint` is refused right now.
pub fn reclaim::user_memory_is_short(constraint: Constraint) -> bool;
/// Whether free and reclaimable pages, `unwritten` file pages included, reach
/// `min`, so that more reclaim is worth it before a kill (`should_reclaim_retry`).
pub fn reclaim::could_reclaim_enough(constraint: Constraint, unwritten: usize) -> bool;
/// The last look before a kill, with `ReclaimFlags::LAST_TRY`: every node, or
/// each of `constraint`, every cache as a whole, pages in active use too. Returns
/// the number freed; with a `constraint` only what its nodes have got.
/// kswapd only.
pub fn reclaim::reclaim_last_try(constraint: Constraint, target: usize) -> usize;
/// Rounds of reclaim that freed nothing, counted before a kill: sixteen in a row
/// (`MAX_RECLAIM_RETRIES`), begun again while pages are being written.
pub struct oom::ReclaimRetries { .. }
impl oom::ReclaimRetries {
    pub const fn new() -> Self;
    pub fn restart(&mut self);
    pub fn again(&mut self, worth_it: bool, written: u64) -> bool;
}
/// Serialize global victim selection, re-check viability, and stage one victim
/// for the dedicated reaper before another node may select. With a `constraint` it
/// is a task that can have memory on those nodes (`OomKiller::select_victim_on`).
pub fn out_of_memory(constraint: Constraint, request: Request, short: impl Fn() -> bool)
    -> Relief;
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
    /// The storage of these free slots may be discarded.
    fn discard_range(&self, base: SwapSlot, slots: u64);
    /// Its pages come from memory (`SWP_SYNCHRONOUS_IO`): nothing is read ahead, and a
    /// slot is freed with its last entry. `swap_block::SwapBlockIo` says it of a device.
    fn synchronous(&self) -> bool;
    /// It has a compressed copy of the page, which goes when that is mapped.
    fn gives_up_on_load(&self, slot: SwapSlot) -> bool;
    /// It may lie on a disk that turns: readahead goes by the slots.
    fn rotational(&self) -> bool;
    /// For an area whose pages are compressed in memory: how many pages moving them
    /// together could free, and to do that. 0 for others.
    fn compactable_pages(&self) -> usize;
    fn compact(&self, max_pages: usize) -> usize;
}
/// The swap cache (`mm/swap_state.c`): the pages in memory that have a slot, by slot, for
/// everybody whose swap entry names it. If an entry names its slot, a page is as it is
/// there. The cache has a reference to it, so that every mapping of it is read-only and a
/// write takes it out or copies it; hence the region of a page that came back from swap is
/// marked `COW`. A page that one mapping alone needs is writable there: it goes back to its
/// slot only if the leaf shows that nobody wrote to it, and leaves the cache before `fork`
/// shares it. On aarch64, whose leaves do not tell, it comes back read-only
/// (`paging::NOTES_WRITES`).
/// Slot, count of entries and page are changed under one lock. A page is read with no
/// lock held, and whoever meets it meanwhile waits. A page that cannot be read is
/// `SwapError::Io`, and `AddressSpaceError::Bus` for each access.
/// `frame::free_frame` tells the cache when it may be the last to have a page. A page that
/// moves to another frame takes its place in the cache along (`migrate_frame`), also one
/// that nobody has mapped.
/// `release_area` frees the slots that only the cache has, for swapoff after
/// `AddressSpace::unuse_swap_area`, which goes on past a page that cannot be read: its
/// owner gets `Bus` for it from then on. `AddressSpace::read_swapped_pages` reads into it for
/// `MADV_WILLNEED`.
pub fn swap_cache::release_area(swap_type: u8) -> usize;
/// `vm.page-cluster`, 0 to `PAGE_CLUSTER_MAX`, and
/// `/sys/kernel/mm/swap/vma_ra_enabled`.
pub fn swap_cache::page_cluster() -> u32;
pub fn swap_cache::set_page_cluster(order: u32);
pub fn swap_cache::vma_readahead() -> bool;
pub fn swap_cache::set_vma_readahead(on: bool);
/// Pages of shared memory, in memory or in swap (`mm/shmem.c`; `memory/src/shmem.rs`). A file
/// has a `ShmemPage` at each index: nothing, a page, or the entry of its slot, in one word.
/// It says where they are through `ShmemFile`, and has an `ShmemInfo`, which lists it for
/// reclaim and swapoff from its first page on.
pub struct shmem::ShmemPage(u64);
impl shmem::ShmemPage {
    /// Zeroed, charged to the current task's cgroup. `stays`: it never goes to swap.
    pub fn alloc(file: Option<RangePolicy>, position: u64, stays: bool)
        -> Result<Self, FrameAllocError>;
    /// To be read from, or also written to, under the lock of the file.
    pub fn readable(&self) -> Result<PhysAddr, Away>;
    pub fn get(&mut self) -> Result<PhysAddr, Away>;
    /// With a reference for one mapping, which `release_mapping` takes back.
    pub fn map(&mut self) -> Result<PhysAddr, Away>;
}
pub enum shmem::Away { Hole, Leaving, Swapped(SwapPte), Lost }
pub trait shmem::ShmemFile: Send + Sync {
    fn info(&self) -> &ShmemInfo;
    fn with_page(&self, index: u64, f: &mut dyn FnMut(&mut ShmemPage));
    fn walk(&self, from: u64, visit: &mut dyn FnMut(u64, &ShmemPage) -> bool);
    fn refuses(&self, index: u64) -> bool;
}
/// Have a page that was `away` in memory again. May sleep; no lock is held.
pub fn shmem::bring_back(file: &dyn ShmemFile, index: u64, away: Away, tries: &mut u32)
    -> Result<bool, ShmemError>;
/// `SHM_LOCK`; `shmem_writeout`; what a file has, with its lock free between two parts;
/// `shmem_unuse`, a page a call.
pub fn shmem::set_stays(file: &dyn ShmemFile, stays: bool);
pub fn shmem::write_out(file: &dyn ShmemFile, wanted: usize) -> usize;
pub fn shmem::look_through(file: &dyn ShmemFile, first: u64, end: u64,
    look: &mut dyn FnMut(u64, &ShmemPage));
pub fn shmem::unuse(swap_type: u8, at: &mut UnuseAt) -> Result<bool, SwapError>;
/// The hooks of `install_shared_frame_hooks` ask these first.
pub fn shmem::retain_mapping(phys: u64) -> bool;
pub fn shmem::release_mapping(phys: u64) -> bool;
/// Shared memory that is no file of a filesystem (`shmem_kernel_file_setup`). A driver
/// keeps the contents of a buffer in one: a page that it holds stays in memory at its
/// address, and one that it has let go of can go to swap.
pub struct shmem_object::ShmemObject { /* private */ }
impl shmem_object::ShmemObject {
    pub fn new(len: u64, commit: SharedCommit) -> Self;
    pub fn hold(&self, index: u64) -> Result<HeldPage, ShmemError>;
    pub fn map(&self, index: u64) -> Result<PhysAddr, ShmemError>;
    pub fn write_out(&self, pages: usize) -> usize;
    pub fn keep_in_memory(&self, keep: bool);
    pub fn usage(&self, first: u64, end: u64) -> (u64, u64);
    /// For who moves a page to another frame with all its mappings: nobody new gets it in
    /// between. With `new` the references of the mappings go there.
    pub fn begin_move(&self, index: u64, phys: PhysAddr) -> bool;
    pub fn end_move(&self, index: u64, old: PhysAddr, new: Option<PhysAddr>);
}
impl shmem_object::HeldPage {
    pub fn phys(&self) -> PhysAddr;
    /// `dirty`: it was written to. One that never was needs no slot. Bytes that a program
    /// may run from it are known to the instruction caches when it is mapped next.
    pub fn let_go(self, dirty: bool);
}
/// Installed by the cgroupfs memory controller; see `memory/src/memcg.rs`.
pub fn memcg::install_memcg_ops(ops: &'static MemcgOps);
/// Swap remains disabled until a backend is explicitly installed; pageout
/// never creates an implicit area. This matches Linux's swapless boot state.
pub fn install_swap_backend<B: SwapBackend>(backend: B);
/// Used by frame's explicit `zram` boot option.
pub fn install_default_swap_if_unset();
/// zram's table and pool (`memory/src/zram.rs`), without the disk around it:
/// pages by number, compressed with LZ4 under no lock, looked up and
/// decompressed under a lock per group of pages. `read` allocates nothing. A
/// page that repeats a word takes no pool memory; one that compresses to 3625
/// bytes or more (`zs_huge_class_size`) is kept as it is. `limit_pages` (0:
/// none) bounds the pool's memory at each write. The pool has pages of its own
/// (`memory/src/zspages.rs`, `NR_ZSPAGES`) in the size classes of zsmalloc:
/// zspages of one to eight pages, in which an object can go over the end of a
/// page. A zspage goes back to the allocator with its last object. `compact`
/// (`zs_compact`) moves objects out of nearly empty zspages, never one that is
/// being read, and the shrinker "zsmalloc" does it for all stores and swap
/// areas in memory when memory is short.
pub struct ZramStore { /* … */ }
impl ZramStore {
    pub fn new(pages: u64, streams: usize) -> Result<Self, ZramError>;
    pub fn read(&self, page: u64, out: &mut [u8; 4096]) -> Result<(), ZramError>;
    pub fn write(&self, page: u64, data: &[u8; 4096], limit_pages: u64)
        -> Result<(), ZramError>;
    pub fn free(&self, page: u64, count: u64);   // discard, or a freed swap slot
    pub fn stats(&self) -> ZramStats;
    pub fn reset_max_used(&self);
    pub fn pages(&self) -> u64;
    pub fn compact(&self);
}
pub enum ZramError { OutOfRange, NoMemory, Corrupt }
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
#[cfg(target_arch = "x86_64")]
pub struct SwapVictim { pub pml4_phys: PhysAddr, pub virt: VirtAddr }
#[cfg(target_arch = "x86_64")]
pub struct SwapInRequest {
    pub pml4_phys: PhysAddr,
    pub virt: VirtAddr,
    pub flags: PtFlags,
}
/// Low-level ownership-sensitive primitive; live VMA reclaim must use the
/// AddressSpace-integrated transaction.
#[cfg(target_arch = "x86_64")]
pub unsafe fn swap_out_batch(victims: &[SwapVictim]) -> Result<usize, SwapError>;
#[cfg(target_arch = "x86_64")]
pub unsafe fn swap_out_plan(plan: &ReclaimBatchPlan) -> SwapBatchReport;
#[cfg(target_arch = "x86_64")]
pub fn swap_in_batch(requests: &[SwapInRequest]) -> Result<Vec<PhysAddr>, SwapError>;
/// A slot counts the swap entries that name it: fork gives the child its
/// own entries for the parent's swapped-out pages, and the slot and its
/// backend copy are released with the last one, unless the swap cache has the
/// page and keeps the slot for it. A batch may swap out fewer
/// pages than asked when an area has no contiguous run for all of them.
/// Bulk is the default unit: a folio is an order-aligned run swapped,
/// faulted in, or tier-moved whole (chunked only by the batch knob).
/// Single-page fault-in (`swap_in_pte`) is preserved.
#[cfg(target_arch = "x86_64")]
pub struct SwapFolio { pub pml4_phys: PhysAddr, pub base: VirtAddr, pub order: u8 }
#[cfg(target_arch = "x86_64")]
pub unsafe fn swap_out_folio(folio: SwapFolio) -> SwapBatchReport;
#[cfg(target_arch = "x86_64")]
pub fn swap_in_folio(folio: SwapFolio, flags: PtFlags) -> Result<Vec<PhysAddr>, SwapError>;
/// Areas are tier-labelled and capacity-bounded; bulk tier moves
/// migrate swapped folios between hierarchy tiers without fault-in.
pub enum SwapTier { CompressedRam, FastBlock, Block, SlowBlock, RemoteMemory }
pub fn add_swap_area_tiered<B: SwapBackend>(
    backend: B, priority: i32, tier: SwapTier, capacity_pages: u64,
) -> Option<u8>;
pub fn swap_area_descs() -> Vec<SwapAreaDesc>;
/// swapon(2) below the filesystem: install an area with its bad slots and
/// its discard policy. Page-out fills the area of the highest priority, and
/// takes areas of equal priority in turn.
pub struct SwapAreaSpec<'a> { /* backend, priority, tier, capacity_pages,
                                 bad_slots, discard_clusters */ }
pub enum ActivateSwapError { TableFull, NoMemory, Empty }
pub fn activate_swap_area(spec: SwapAreaSpec<'_>) -> Result<u8, ActivateSwapError>;
/// swapoff(2): stop new pages (`false` if already in that state), read every
/// page back with `AddressSpace::unuse_swap_area`, then remove the area,
/// which is refused while a slot is in use or being discarded.
pub fn set_swap_area_writable(swap_type: u8, writable: bool) -> bool;
pub fn swap_area_used(swap_type: u8) -> Option<u64>;
pub fn remove_swap_area(swap_type: u8) -> Result<(), RemoveSwapError>;
#[cfg(target_arch = "x86_64")]
pub unsafe fn move_swap_batch(
    requests: &[SwapMoveRequest], target_type: u8,
) -> Result<usize, SwapError>;
#[cfg(target_arch = "x86_64")]
pub unsafe fn move_swap_folio(folio: SwapFolio, target_type: u8) -> SwapBatchReport;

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
// COW-shared frame, write-protected in every mapping, and marked as merged in
// the word of its frame until it is freed. `cow::sharers` takes such a page for
// nobody's own, so a write always splits it. The stable tree has no reference to
// it: it goes with its last mapping, and ksmd drops the node later.
// `ksm_pages` (crate-private) knows the frame of each node (`ksm_get_folio`),
// moves the node with a page that migrates (`folio_migrate_ksm`), and lets
// reclaim and migration lock a page against ksmd (`folio_trylock`).
// There is a tree for each memory node with `merge_across_nodes` 0. Nodes with
// the same contents form a chain where `max_page_sharing` leaves no room.
/// `folio_test_ksm`.
pub fn is_merged(phys: PhysAddr) -> bool;
/// `is_ksm_zero_pte`: the page of `use_zero_pages`, which is KSM's own.
pub fn is_zero_page(phys: PhysAddr) -> bool;
/// For `mremap`, which does not move merged pages (`prep_move_vma`): whether the
/// range has any, or the zero page of `use_zero_pages`, and to give it pages of
/// its own. The second waits for memory; no lock may be held.
pub fn has_merged_pages(aspace: &AddressSpace, base: u64, len: u64) -> bool;
pub fn unshare_range(aspace: &AddressSpace, base: u64, len: u64) -> Result<(), KsmError>;
/// `ksm_madvise`: set or clear `RegionPerms::MERGEABLE` (`VM_MERGEABLE`)
/// on the compatible regions of the range; clearing unshares their KSM
/// pages (`break_ksm`). Holes are the caller's `-ENOMEM`.
pub fn madvise(aspace: &Arc<AddressSpace>, base: u64, len: u64, mergeable: bool)
    -> Result<(), KsmError>;
pub fn set_merge_any(aspace: &Arc<AddressSpace>, on: bool) -> Result<(), KsmError>; // PR_SET_MEMORY_MERGE
pub fn merge_any(aspace: &AddressSpace) -> bool;                                    // PR_GET_MEMORY_MERGE
pub fn fork(parent: &AddressSpace, child: &Arc<AddressSpace>);   // ksm_fork, after join_fork_family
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

pub struct HugeRegion {
    pub base: VirtAddr,
    pub index: u64, // which huge page of the mapped file `base` shows
    pub len: u64,
    pub perms: RegionPerms,
    pub size: HugeSize,
    pub frames: Vec<HugeFrame>,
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
/// gives the child a private copy of every pinned private page, whatever the
/// region's current protection (Linux page_needs_cow_for_dma), and leaves the
/// parent's leaf exclusive (and writable if it was), so a DMA/GPU pin
/// keeps aliasing the parent's memory and never a frame shared with the child,
/// even across a later mprotect(PROT_WRITE).
/// A pinned private page belongs to one mapping (Linux PageAnonExclusive). A
/// pin of a page that fork or KSM still shares copies it first, also for a
/// device that only reads (gup_must_unshare), and nothing starts sharing a
/// pinned page. So its write faults, remote writes and further pins use the
/// page itself, whatever its reference count is (cow::sharers): a copy would
/// part the process from what the device reads and writes.
/// A page held with get_user_page (FOLL_GET, a vmsplice'd pipe buffer) is not
/// copied: fork shares it and write-protects the parent's leaf, whatever the
/// frame's owner count was. The holder is one more owner, so a write on either
/// side goes to a copy and the holder keeps the page as it was
/// (wp_can_reuse_anon_folio). On a page that is pinned as well, the pin
/// decides. Everything below holds for it as for a pin.
/// LINUX-GAP: this is for base pages. A held private huge page is still copied
/// for the child, and the parent's leaf stays writable; Linux copies on the
/// parent's write while the child has the page mapped (hugetlb_wp).
/// Physical migration to another node rejects pinned backing with
/// AddressSpaceError::Pinned (move_pages reports per-page EBUSY).
/// Reclaim and compaction never move or drop a pinned base page (Linux
/// folio_maybe_dma_pinned; NARF's pin count is exact, `cow::is_pinned`):
///   - swap_out_private_batch skips it and swaps the rest of the batch; the
///     collect_anon_reclaim_candidates scan never offers it. A pin landing
///     while the batch holds the page (`Evicting`, from selection to
///     publication) marks its record under the region lock and refuses that
///     victim at publication, even if the pin was dropped again in between
///     (the backend snapshot may predate the device's writes): its exact
///     leaf is restored, its slot discarded and uncharged, its frame kept,
///     no Clear fires for it, and the count excludes it (try_to_unmap_one's
///     anon-exclusive back-off). An access_remote write does the same.
///   - madvise_free does not mark it; pin_user_page drops an existing
///     LAZYFREE mark (follow_page_pte's FOLL_TOUCH folio_mark_dirty); and
///     reclaim keeps a pinned page and clears its mark
///     (try_to_unmap_one's MADV_FREE reference test). Device writes never
///     set DIRTY and pins carry no dirty mark, so a marked page is never
///     pinned under the region lock.
///   - migrate::migrate_frame returns MigrateError::Pinned for a pinned
///     frame, whoever has it. One that several mappings have moves for all of them
///     or stays for all (`move_shared`, below), and the pin is looked for again once
///     every holder is marked, when none can take one.
///     migrate::shared_private_page tells the frame of a private page that other
///     mappings have too, after a fork or because KSM merged it, whoever else
///     holds it, and migrate::migrate_shared_private_page moves that to another
///     node for all of them. A frame with more references than holders, but for
///     that of the swap cache, stays (MigrateError::Raced; Pinned for one that
///     the kernel keeps, as of the vDSO, or the zero page of KSM), and so does one
///     with a holder whose address space is not known (NoAddressSpace), after ten
///     tries (`NR_MAX_MIGRATE_PAGES_RETRY`). However many address spaces may have
///     the page, all are asked. migrate_misplaced_shared_page, for the page fault of
///     NUMA balancing, tries three times and does not wait in between.
///     migrate_page_to_node moves only a page that one
///     mapping has: SharedMapping for one that others have too.
/// All of this holds on x86_64 and aarch64 alike.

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
///                 target), unmap_region, unmap_huge_region,
///                 move_huge_mapping_locked, the mremap and MREMAP_DONTUNMAP
///                 source (relocate_*, dontunmap_*, alias_shared_*), the
///                 OOM reaper;
///   Clear         zap_mapping_range* (truncate), madvise_dontneed,
///                 madvise_guard_install, COW break (cow_split_mode),
///                 swap-out, lazy-free discard;
///   ProtectionVma mprotect_range* / change_perms_range removing READ or WRITE;
///   Migrate       relocate_leaf (compaction, NUMA migration), huge-page
///                 migration, move_shared for each who has the page;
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
/// with_revoked_shared_frames/migrate_shared_frame_locked never map a frame of it in
/// a SHARED region; a NofaultReader stops at one; a fault on one
/// calls its refault with no lock held and waits through the installed
/// waiter. Ok retries the access (once the revocation is dropped, the
/// ordinary repair installs the same frame and adds its rmap owner once);
/// no waiter, a refused wait or a refault error is AddressSpaceError::Bus.
/// mremap moves only resident leaves, so a revoked alias stays unmapped.
/// A FILE_DEMAND fault whose hook names a revoked frame publishes the slot
/// without a leaf and without an rmap owner: the access made again waits as
/// above, and the repair adds both.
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
    /// Linux VM_DONTCOPY, VM_WIPEONFORK and VM_DONTDUMP as madvise sets them
    /// (`advise_vmas_locked`). A fork child does not get a DONT_FORK mapping
    /// and gets a WIPE_ON_FORK one without its pages and guard markers.
    pub const DONT_FORK: RegionPerms;
    pub const WIPE_ON_FORK: RegionPerms;
    pub const DONT_DUMP: RegionPerms;
    /// Linux VM_SEQ_READ and VM_RAND_READ (MADV_SEQUENTIAL, MADV_RANDOM), of which a
    /// mapping has one at most. Its use of a page does not keep the page from reclaim
    /// (`vma_has_recency`).
    pub const SEQ_READ: RegionPerms;
    pub const RAND_READ: RegionPerms;
    /// Linux VM_HUGEPAGE and VM_NOHUGEPAGE (MADV_HUGEPAGE, MADV_NOHUGEPAGE), of which a
    /// mapping has one at most. Kept for smaps, and as what tells two mappings apart.
    pub const HUGEPAGE: RegionPerms;
    pub const NO_HUGEPAGE: RegionPerms;
    /// The opposites of Linux VM_MAYWRITE and VM_MAYEXEC: mprotect never
    /// gives the mapping that access (AddressSpaceError::AccessDenied). Set
    /// when the mapping is published; asked by mprotect_range under the region
    /// locks it publishes the change under, when it comes to the mapping.
    pub const NO_MAY_WRITE: RegionPerms;
    pub const NO_MAY_EXEC: RegionPerms;
    /// `vma_has_anon_rmap` where the pages do not show it: an ACCOUNT mapping that
    /// gave pages back, or was cut from one with pages. It keeps ACCOUNT when
    /// mprotect makes it read-only.
    pub const HAD_PAGES: RegionPerms;
    /// A private mapping of `/dev/zero`: anonymous memory (`vma_set_anonymous`) that
    /// has a file for `MADV_WIPEONFORK` and `clear_refs` (`vma->vm_file`).
    pub const ZERO_FILE: RegionPerms;
    pub const fn may(self, prot: RegionPerms) -> bool;
    /// `vma_is_anonymous`: neither SHARED nor FILE_DEMAND nor LOCK_EXEMPT.
    pub const fn is_anonymous(self) -> bool;
    /// Linux VM_SPECIAL analogue; never memory-lock eligible.
    pub const LOCK_EXEMPT: RegionPerms;
    /// `VM_GROWSDOWN`: a stack, which grows down to an access below it.
    pub const STACK_SEGMENT: RegionPerms;
    /// Provenance for ordinary private anonymous mappings eligible for
    /// exact-adjacent metadata coalescing.
    pub const ANON_MERGEABLE: RegionPerms;
    /// Provenance for System V shared-memory VMAs whose teardown requires
    /// external attachment/nattch close accounting.
    pub const SYSV_SHM: RegionPerms;
    pub const COW: RegionPerms;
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
        /// `RLIMIT_DATA` for what the call turns into private writable memory;
        /// a mapping past it ends the call with MappingLimit.
        pub fn with_data_limit(self, soft: u64, hard: u64) -> Self;
        /// `READ_IMPLIES_EXEC`: each mapping that may be executed becomes so.
        pub fn with_implied_exec(self, implied: bool) -> Self;
        /// The access that a mapping with `old` gets.
        pub fn prot_for(&self, old: RegionPerms) -> RegionPerms;
        /// `RLIMIT_AS`: past it `RLIMIT_DATA` is not asked (`mprotect_fixup`).
        pub fn with_address_space_limit(self, bytes: u64) -> Self;
    }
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

pub mod icache {
    // What a program runs is what was written to its pages. Nothing on x86_64.
    /// The kernel wrote to a page that may be mapped (Linux `flush_dcache_page`).
    pub fn flush_dcache_page(phys: PhysAddr);
    pub fn flush_dcache_range(phys: PhysAddr, len: u64);
    /// It wrote to a page that a program has mapped, for a debugger
    /// (`flush_ptrace_access`): nothing to do unless it can be run there.
    pub unsafe fn flush_written(ptr: *const u8, len: usize, runs: bool);
    /// The same by address in the address space of `root`, at execve.
    pub unsafe fn flush_written_user(root: PhysAddr, start: u64, len: u64);
}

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
    pub const SOFT_CLEAN: PtFlags;      // bit 10: not written since clear_refs 4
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

// aarch64 paging additions: the MAIR indices of `narf_arch::aarch64::mair`.
impl aarch64::paging::PtFlags {
    pub const ATTR_NORMAL_NC: PtFlags;     // AttrIndx 3
    pub const ATTR_DEVICE_NGNRNE: PtFlags; // AttrIndx 4
    pub const ATTR_MASK: PtFlags;          // bits 4:2
    pub const NOT_GLOBAL: PtFlags;         // nG, bit 11: in every user leaf
    pub const OLD: PtFlags;                // to map_4kb_scatter_range: no access flag
}

// What both architectures' `PtFlags` have for the leaves of user pages; `memory/src/leaf.rs`
// holds the steps on them, which are the same for both.
impl PtFlags {
    pub const ACCESSED: PtFlags;   // A (bit 5) / AF (bit 10)
    pub const LAZYFREE: PtFlags;   // software: given up with MADV_FREE
    pub const UNWRITTEN: PtFlags;  // software marks that say "not written since"
    pub const USER_RW: PtFlags;
    pub const fn read_only(self) -> PtFlags;
    pub const fn may_write(self) -> bool;
}
impl AddressSpace {
    /// aarch64: the fault of an access that found the leaf there, with its access flag
    /// clear or without the right to be written. Returns whether a store may go on.
    pub fn serve_present_leaf(&self, vaddr: VirtAddr, write: bool) -> bool;
}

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
    /// Allocate an architecture user root and, on x86_64, reserve one lifetime
    /// process PCID when the pool and boot capability gate permit. On aarch64 it
    /// gets an ASID when it is first activated.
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
    /// End of what a user address space can map: TASK_SIZE_MAX on x86_64,
    /// (1 << 47) - 4096, so that no return address is non-canonical; 1 << 47
    /// on aarch64.
    pub const USER_HALF_END: u64;
    pub const COMPAT32_TASK_SIZE: u64;       // 0xFFFF_E000
    pub const COMPAT32_MMAP_BASE: u64;       // PAGE_ALIGN(TASK_SIZE_32 / 3)
    pub const COMPAT32_MMAP_WINDOW_TOP: u64; // below 8 MiB of stack, wherever it is
    pub const COMPAT32_MMAP_MIN_ADDR: u64;   // default vm.mmap_min_addr, 64 KiB
    /// Lifetime process PCID, or zero for the flushing fallback. On aarch64 the
    /// ASID of now, which a later activation can change, or zero before the first.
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
    /// IRQ-safe transaction and guarantees no state was changed.
    pub fn update_brk_limited(/* ... */) -> BrkUpdateResult;
    /// Install this address space's architecture root for the current CPU.
    pub fn activate(&self) -> Result<(), AddressSpaceError>;
    /// One ownership-integrated same-root page-out submission.
    /// A page without a leaf stays for this; reclaim takes it as one that several have.
    pub unsafe fn swap_out_private_batch(
        &self,
        base: VirtAddr,
        pages: usize,
    ) -> Result<usize, SwapError>;
    /// Execute selected ranges in bounded batches with partial-progress data.
    pub unsafe fn swap_out_reclaim_plan(
        &self,
        plan: &ReclaimBatchPlan,
        ctx: &ReclaimCtx, // for whom the pages count
    ) -> SwapBatchReport;
    /// Read one batch of this address space's pages back from an area, for
    /// swapoff; `Ok(false)` at the end of the walk. Pages in transit are
    /// passed over, so the caller walks again until the area is empty. A page
    /// of a PROT_NONE mapping comes back without a leaf. One that cannot be read
    /// stays without contents: each access to it is `Bus`.
    pub fn unuse_swap_area(&self, swap_type: u8, cursor: &mut u64)
        -> Result<bool, SwapError>;
    /// Runs of private resident pages among those at `pages`, in ascending order, that `scan`
    /// takes, for `plan_reclaim_ranges`. Reclaim has the addresses from the reverse map.
    pub fn collect_anon_reclaim_candidates_at(
        &self,
        out: &mut Vec<ReclaimRangeCandidate>,
        pages: &[(u64, PhysAddr)],
        scan: AnonScan,
    );
    /// Materialize every recorded base-page region; used for exec build and
    /// callers that explicitly require eager population. No memory for a page
    /// table is `AllocationFailed`.
    pub unsafe fn materialize(&self) -> Result<(), AddressSpaceError>;
    /// Duplicate region ownership for fork-style COW. Present parent leaves
    /// whose frames become newly shared are write-protected before return.
    /// Ordinary child leaves may remain absent and fault in from retained
    /// Region backing; huge mappings are copied and installed eagerly. A mapping
    /// of shared memory (SHMEM or SYSV_SHM, with FILE_DEMAND) has no backing in
    /// the child: each page comes from the file with its first fault there. A page
    /// that the parent gave up with `MADV_FREE` and has not written to since is there
    /// for the child as it was, and the child has given it up too (`copy_present_ptes`).
    pub unsafe fn clone_for_fork(&self) -> Result<Self, AddressSpaceError>;
    /// Enter such a child in the family of its parent, by which reclaim and migration
    /// find who has a page without a leaf (`fork_family`). O(log n) of the address
    /// spaces that share a lock. The end of the last user takes it out.
    pub fn join_fork_family(parent: &Arc<Self>, child: &Arc<Self>);
    /// What a memory cgroup is charged at least for that copy; `fork` has as much
    /// ready before (`kmem::charge_first`).
    pub fn fork_bytes(&self) -> u64;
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
    /// delivered as SIGBUS/BUS_ADRERR; `FileFaultError::NoMemory(ticket)` →
    /// `ReclaimPressure` (`VM_FAULT_OOM`: wait for reclaim, retry) with the
    /// refused allocation's ticket, or without one for a cycle where the
    /// mapping's policy puts the page, or `OutOfRange` when no reclaim can be
    /// requested. No failure backs the page.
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
    /// pub unsafe fn demand_alloc_page_for_fault(
    ///     &self,
    ///     vaddr: VirtAddr,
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
    /// The range is worked off 512 pages at a time, whatever its length.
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
    /// `madvise(MADV_DONTNEED)`, `MADV_DONTNEED_LOCKED` and `MADV_FREE`. Like
    /// `madvise_cold` they go through the mappings of the range in order
    /// (`madvise_walk_vmas`). The first
    /// one that the advice is not for ends the walk with `OutOfRange` (EINVAL), those
    /// before it done: a LOCKED one, but for `MADV_DONTNEED_LOCKED`; for `MADV_FREE` one
    /// that is not anonymous too; a hugetlb one, for `MADV_DONTNEED` only if the
    /// range begins inside one of its pages. A hole is `Unmapped` (ENOMEM) once
    /// all the rest is done; what lies above user memory is one. A misaligned
    /// start is `AlignmentMismatch` (EINVAL). `VM_PFNMAP` and seals are the
    /// caller's to look for.
    ///
    /// `MADV_DONTNEED` releases private pages, the swapped ones too, and the next
    /// access finds an empty page or the file's. A SHARED mapping whose file hands
    /// out its pages one by one (EXTERNAL_REFS, FILE_DEMAND, ordinary memory) lets go
    /// of them, and finds them in the file again: that knows since the first store
    /// that a page is dirty. Other SHARED mappings and private LOCK_EXEMPT ones (the
    /// vDSO) keep theirs. The huge pages of a private hugetlb mapping that lie in the
    /// range as a whole read as zero: one that only the mapping has is cleared in place,
    /// one that a pin or a fork in progress holds stays as it is for them, and the
    /// mapping gets an empty page of the pool. Without one there it keeps its page, and
    /// the answer is `AllocationFailed` (ENOMEM) once the rest is done. `MADV_FREE`
    /// gives resident pages up lazily, those that a fork shares too, and drops swapped
    /// ones.
    pub fn madvise_dontneed(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError>;
    pub fn madvise_dontneed_locked(&self, base: VirtAddr, len: u64)
        -> Result<(), AddressSpaceError>;
    pub fn madvise_free(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError>;
    /// `madvise(MADV_GUARD_INSTALL)` / `madvise(MADV_GUARD_REMOVE)`
    /// (`mm/madvise.c`). Markers are per page and keyed by VA, like Linux's
    /// guard PTE markers: fork copies them, mremap moves them (a truncated
    /// tail drops its own), munmap/MAP_FIXED/brk shrink drop them, and
    /// splits, merges, mprotect and MADV_DONTNEED/FREE keep them. Install
    /// releases private pages as MADV_DONTNEED does; a SHARED page keeps its
    /// borrowed frame but loses its leaf and its rmap owner, and no installer
    /// (fault repair, `materialize`, mprotect, mremap) maps it until the marker
    /// is removed. Where the next fault finds the page in its file, the region lets
    /// go of the frame too, as for MADV_DONTNEED. No page is
    /// mapped under a marker once install returned: with
    /// the markers it cancels the demand claims of their pages, and it holds the
    /// VMA transaction, with swap batches kept out, until the last page is gone.
    /// Its caller holds no spinlock.
    /// Populate (mlock, MAP_POPULATE) skips guarded pages.
    /// Markers are kept as runs of pages, whatever their length; one run more
    /// than `vm.max_map_count` is `AllocationFailed` (ENOMEM), for both calls.
    ///
    /// Errors follow `madvise_walk_vmas`: VMAs are visited in order; a
    /// LOCK_EXEMPT (`VM_SPECIAL`) or hugetlb VMA — or, for install only, a
    /// LOCKED one — stops the walk with `OutOfRange` (EINVAL) after the
    /// earlier VMAs were processed; a hole is `Unmapped` (ENOMEM) once the
    /// whole range has been walked. A misaligned start is
    /// `AlignmentMismatch` (EINVAL).
    pub fn madvise_guard_install(&self, base: VirtAddr, len: u64)
        -> Result<(), AddressSpaceError>;
    pub fn madvise_guard_remove(&self, base: VirtAddr, len: u64)
        -> Result<(), AddressSpaceError>;
    /// `madvise_vma_behavior` for the advice a mapping keeps: set or clear
    /// DONT_FORK, WIPE_ON_FORK, DONT_DUMP, SEQ_READ and RAND_READ on `[lo, hi)`, cutting the first
    /// and last mapping. The first mapping the advice is not for ends it with
    /// `AlignmentMismatch` (EINVAL), the ones before it changed;
    /// `MappingLimit` and `AllocationFailed` are EAGAIN; holes are not
    /// reported. The VMA transaction is held.
    pub unsafe fn advise_vmas_locked(&self, lo: u64, hi: u64, advice: VmaAdvice)
        -> Result<(), AddressSpaceError>;
    /// `[base, end)` of the first mapping, hugetlb ones included, that ends
    /// after `from` and has every flag of `flags`; `base` is not before `from`.
    pub fn next_mapping_with(&self, from: u64, flags: RegionPerms) -> Option<(u64, u64)>;
    /// Place and permissions of the base-page mapping at `vaddr`. Allocates
    /// nothing; `lookup` copies the list of all the region's pages.
    pub fn mapping_at(&self, vaddr: VirtAddr) -> Option<RegionMetadata>;
    /// Whether the page containing `va` carries a guard marker.
    pub fn is_guard_page(&self, va: VirtAddr) -> bool;
    /// The first page in `[lo, hi)` of an ordinary mapping that has a frame.
    pub fn next_resident(&self, lo: u64, hi: u64) -> Option<u64>;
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
    /// Changes the mappings of a rounded range, ordinary and hardware-huge ones,
    /// in address order under one hold of the table locks (`do_mprotect_pkey`).
    /// The first error ends the call: a hole (Unmapped), an access that the
    /// mapping may not have, a limit, `vm.overcommit_memory`, no memory for a split.
    /// The mappings before it have changed, and it and those after it have not:
    /// every fallible step for a mapping comes before its change. The leaves of
    /// all that changed are rewritten before the locks are dropped,
    /// and internal VMA flags survive a split. A page in the range
    /// that a swap-in or swap-out batch holds (`Loading`/`Evicting`) refuses
    /// the call with `NotImplemented` before anything changes: the
    /// batch has captured leaf flags it may republish. Given permissions
    /// alone it leaves every mapping its protection key (`pkeys::Protection`).
    /// A mapping that has the permissions and the key already is not split.
    pub fn mprotect_range(
        &self, base: VirtAddr, len: u64, new_perms: impl Into<pkeys::Protection>,
    ) -> Result<(), AddressSpaceError>;
    /// Whether the mappings count in `vm_committed_as`. Without that only a program
    /// that ends may run in the space.
    pub fn count_committed(&self, counts: bool);
    /// Whether what is mapped stays within `RLIMIT_AS` and `RLIMIT_DATA`.
    pub fn is_within(&self, limits: MremapLimits) -> bool;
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
    /// The page size of the hugetlb mapping at an address.
    pub fn huge_page_size_at(&self, at: VirtAddr) -> Option<u64>;
    /// Move a part of a hugetlb mapping, or all of it, to where nothing is mapped, with
    /// its pages (`move_hugetlb_page_tables`). An error leaves everything mapped where it
    /// was: AlignmentMismatch inside a huge page, Unmapped past the mapping's end. The
    /// new leaves are there before the old ones go, so nothing can fail half-way.
    pub unsafe fn move_huge_mapping_locked(&self, old: VirtAddr, len: u64, new: VirtAddr)
        -> Result<(), AddressSpaceError>;
    pub unsafe fn huge_mapping_covers_locked(&self, base: VirtAddr, len: u64) -> bool;
    /// Remove an exact huge mapping and return its backing to the pool.
    pub fn unmap_huge_region(&self, base: VirtAddr)
        -> Result<(), AddressSpaceError>;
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
    /// backing, huge mappings, and swap slots remain for normal exit teardown.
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
    /// file, special, guard, young, dirty, soft-dirty, lazyfree, hugetlb, moving, with
    /// the frame and how many address spaces map it. Holds the region lock for
    /// at most one leaf table's worth of pages. A private page without a leaf, as after a
    /// fork, is present (`copy_present_ptes`). `pagemap::entry` makes the
    /// file's 64-bit entry of one.
    pub fn page_views(&self, start: VirtAddr, out: &mut [PageView]);
    /// `struct mem_size_stats` of one mapping.
    pub fn mem_size_stats(&self, region: &RegionMetadata) -> MemSizeStats;
    /// The pages that mlock(2) keeps in memory, from `at` on, into the room of `out`.
    /// Where to go on, or `None` at the end. Holds the region lock for a bounded number
    /// of slots.
    pub fn locked_pages(&self, at: u64, out: &mut Vec<LockedPage>) -> Option<u64>;
    /// `/proc/<pid>/clear_refs`: forget which pages were touched (all,
    /// anonymous, file), which were written (soft-dirty), or the peak RSS.
    pub fn clear_refs(&self, what: ClearRefs);
    /// Non-owning (base, len, perms) records for maps. Copies no backing
    /// vectors and performs no page, refcount, or NUMA walk. Allocation and
    /// sorting happen outside the region locks. Each table's metadata copy
    /// is locked; base and huge tables are observed separately. Like the
    /// diagnostic NUMA snapshot, allocation failure may return a short list.
    pub fn regions_metadata_snapshot(&self) -> Vec<RegionMetadata>;
    /// The base-page mappings that `[base, base+len)` touches, in order.
    pub fn regions_metadata_intersecting(&self, base: VirtAddr, len: u64)
        -> Vec<RegionMetadata>;
    /// The first mapping there, of base pages or huge ones, without an allocation.
    pub fn first_mapping_in(&self, base: VirtAddr, len: u64) -> Option<RegionMetadata>;
    /// Length of the base-page or hardware-huge region starting at `base`.
    pub fn region_len_at_base(&self, base: VirtAddr) -> Option<u64>;
    /// Read resident, readable user RAM through the direct map from interrupt
    /// or NMI context: no fault and no wait. None when the region tables are
    /// locked. A read ends at a hole, a lazy, guard, PROT_NONE or revoked page,
    /// a page whose protection key refuses it, a device or PFN mapping
    /// (SHARED | LOCK_EXEMPT without PINNABLE_RAM) and a frame past
    /// direct_map_phys_end(). It holds the tables' locks until dropped.
    /// `NofaultReader::page_size` and `phys_addr` say what maps an address.
    pub fn nofault_reader(&self) -> Option<NofaultReader<'_>>;
    /// The same read from process context: it waits for the region tables.
    pub fn copy_user_bytes_nofault(&self, vaddr: VirtAddr, dst: &mut [u8])
        -> usize;
    /// Retain resident readable RAM under its mapping lock. Returns None for
    /// holes, lazy pages, unreadable mappings and special/device mappings.
    /// The caller faults lazy pages through guarded user access first. A
    /// private page that fork or KSM shares is copied first, which fires a
    /// `Clear` to MMU notifiers.
    pub fn pin_user_page(&self, vaddr: VirtAddr) -> Option<UserPagePin>;
    /// pin_user_page without the pin (FOLL_GET), for a holder of the bytes
    /// and not of the address: vmsplice. Fork shares the page.
    pub fn get_user_page(&self, vaddr: VirtAddr) -> Option<UserPagePin>;
    /// pin_user_page for a device or guest that writes to the page
    /// (FOLL_WRITE). Resolves COW and a clean shared file page's write notify
    /// first; the mapping permission, the COW owner count and the pin are then
    /// taken in one region-lock hold, repeated if the page became shared in
    /// between. None also for a read-only mapping. Every writable device view
    /// of user memory pins through this.
    pub unsafe fn pin_user_page_for_write(&self, vaddr: VirtAddr)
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
    /// in this AS only and repoints its leaf with a broadcast flush. A write to
    /// a clean page of a shared file takes the write notify first, as the
    /// owner's own does.
    pub unsafe fn access_remote(&self, addr: u64, buf: RemoteBuf<'_>,
        access: RemoteAccess) -> usize;
    /// Linux `get_dump_page`: read within one page of RAM, whatever its
    /// protection, for a core dump. Copies under the region lock. A swapped-out
    /// page is read back (`access_remote`, forced, no stack expansion), which
    /// may sleep; nothing else is faulted in. `false` for a hole, an absent
    /// page, a guard marker, a hugetlb mapping, device memory and a page that
    /// swap could not give back.
    pub fn read_dump_page(&self, addr: u64, buf: &mut [u8]) -> bool;
    /// Non-owning per-region resident-page counts grouped by SRAT node.
    pub fn numa_regions_snapshot(&self) -> Vec<NumaRegionSnapshot>;
    /// One mincore-shaped residency byte per rounded base page; holes fail. A private page
    /// counts without a leaf too, as after a fork.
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
    /// changing VMA flags or accounting. A later coverage hole returns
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
    /// Parts of `[lo, hi)` that are locked, private and not writable.
    pub fn locked_read_only_parts(&self, lo: u64, hi: u64) -> Vec<(u64, u64)>;
    /// `populate_vma_page_range` once they are writable: each page is there, and no other
    /// address space has it too.
    pub fn populate_to_write(&self, lo: u64, hi: u64, should_abort: impl FnMut() -> bool);
    /// Publish an ordinary VMA with atomic future-lock/rlimit admission.
    pub fn map_region_limited(
        &self, region: Region, explicit_lock: bool,
        limit_bytes: u64, bypass_limit: bool,
    ) -> Result<(), AddressSpaceError>;
    /// Publish an ordinary private anonymous VMA. Compatible neighbours are
    /// coalesced best-effort while preserving each materialized page's virtual
    /// offset; padding needed before appending a resident prefix is fallible.
    /// One that `mremap` moved with its pages is compatible with those whose
    /// pages belong beside its own (`can_vma_merge_after`).
    /// COW is retained but ignored for compatibility because its authority is
    /// per backing page.
    /// Held to `vm.max_map_count` and to every limit in `limits`.
    pub fn map_private_anonymous_region_limited(
        &self, region: Region, explicit_lock: bool, limits: MremapLimits,
    ) -> Result<(), AddressSpaceError>;
    /// Atomically select a reusable aligned mmap gap and publish an ordinary
    /// private anonymous VMA; a free non-zero hint wins, otherwise the current
    /// mmap high-water candidate is tried before falling back to the first
    /// suitable gap at or above the address space's mmap window base
    /// (MMAP_CURSOR_BASE, or COMPAT32_MMAP_BASE for a compat layout) and
    /// ending at or below the window top.
    pub fn map_private_anonymous_region_anywhere_limited(
        &self, region: Region, hint: VirtAddr, align: u64,
        explicit_lock: bool, limits: MremapLimits,
    ) -> Result<VirtAddr, AddressSpaceError>;
    /// `do_mmap`'s "Too many mappings?" ahead of any preparation.
    pub fn has_too_many_mappings(&self) -> bool;
    /// Under the VMA transaction: whether `additional` more mappings stay
    /// within `vm.max_map_count` (MappingLimit if not). May join anonymous
    /// neighbours, so the caller looks up what it changes afterwards.
    pub fn admit_more_mappings(&self, additional: usize)
        -> Result<(), AddressSpaceError>;
    /// The same for one new mapping, with RLIMIT_AS and RLIMIT_DATA
    /// (`may_expand_vm`); `replaces`: what is mapped there goes, and is taken
    /// off. RLIMIT_MEMLOCK stays with the publishing call.
    pub fn admit_new_mapping(
        &self, base: VirtAddr, len: u64, perms: RegionPerms, replaces: bool,
        limits: MremapLimits,
    ) -> Result<(), AddressSpaceError>;
    /// `map_region` for a call that maps memory of its own accord (`io_setup`,
    /// `Bootstrap`), held to the same limits.
    pub fn map_region_within(&self, region: Region, limits: MremapLimits)
        -> Result<(), AddressSpaceError>;
    /// The byte limits of `admit_new_mapping` alone, as an early answer outside
    /// the transaction.
    pub fn new_mapping_fits(
        &self, base: VirtAddr, len: u64, perms: RegionPerms, replaces: bool,
        limits: MremapLimits,
    ) -> bool;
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
        limit_bytes: u64, bypass_limit: bool, shared_transaction_held: bool,
    ) -> Result<(), AddressSpaceError>;
    /// Receipt-returning variants bind deferred completion to the exact VMA
    /// publication rather than only its reusable base/length coordinates.
    pub fn map_region_limited_receipt(/* ... */)
        -> Result<MappingReceipt, AddressSpaceError>;
    /// MAP_FIXED counterpart: admission precedes target retirement. What the new
    /// mapping counts for in `vm_committed_as` beyond what it replaces is held from
    /// before the target goes until it is there (`__mmap_setup`); a refusal leaves
    /// the target. So does every `replace_*` method.
    pub fn replace_region_limited(
        &self, region: Region, explicit_lock: bool,
        limit_bytes: u64, bypass_limit: bool,
    ) -> Result<(), AddressSpaceError>;
    /// Run a VMA/external-owner transaction in VMA -> owner lock order.
    /// It neither waits for swap batches nor keeps them out: without
    /// `quiesce_swap`, `op` may find a page in transit and refuse the range.
    pub fn with_vma_transaction<R>(&self, op: impl FnOnce() -> R) -> R;
    /// Waits for the swap batches in flight, sleeping through the hook
    /// installed with `install_vma_wait_hook`, and keeps new ones out until
    /// the guard is dropped. System calls take it before the first spinlock
    /// of munmap, mprotect, mremap and a destructive MAP_FIXED; fork, mlock*,
    /// MADV_DONTNEED and MADV_GUARD_INSTALL take it themselves. The holder must
    /// not page in.
    pub fn quiesce_swap(&self) -> SwapQuiesced<'_>;
    /// `va` is swapped out, or on its way to or from swap.
    pub fn is_page_swapping(&self, va: VirtAddr) -> bool;
    /// Bytes of `[base, base + len)` up to the end of its last page that is in swap, or on
    /// its way there or back; 0 without one. For a core dump.
    pub fn swapped_extent(&self, base: VirtAddr, len: u64) -> u64;
    /// Serialize ordinary shared-alias publication and retirement for one
    /// address-space incarnation against cross-address-space migration.
    pub fn with_address_space_shared_mapping_transaction<R>(
        address_space_id: u64, op: impl FnOnce() -> R,
    ) -> R;
    /// With the VMA transaction held: run `f` inside the one above if a shared
    /// mapping overlaps the range, and tell `f` so. Whoever retires a range and
    /// holds the file owners' rows meanwhile takes them in `f`: the order is VMA
    /// transaction, shared-mapping transaction, owner rows. The `_locked` calls
    /// that retire a target take what `f` was told.
    pub unsafe fn with_shared_transaction_over<R>(
        &self, base: VirtAddr, len: u64, f: impl FnOnce(bool) -> R,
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

/// The size of the page that maps a kernel address, 0 if none does or if the
/// lock of the kernel's page tables is taken (but for the direct map and the
/// image, whose tables stay); the frame address of one in the direct map or the
/// image. Both for any context.
pub fn kernel_page_size(address: u64) -> u64;
pub fn kernel_phys_addr(address: u64) -> Option<PhysAddr>;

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
    /// A move over several mappings (`remap_move`) is one call for each. Fixed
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
    /// Create a second base-page VMA over an interval wholly contained in one
    /// SHARED Region. Duplicate performs MEMLOCK then AS/DATA admission before
    /// a fixed punch; DontUnmap skips MEMLOCK, admits AS/DATA after a fixed
    /// punch, clears LOCKED|LOCK_ONFAULT on the source Region, and moves each
    /// resident source leaf/rmap owner to the destination so the retained
    /// source refaults its shared backing. Duplicate instead clones resident
    /// leaves/rmap owners. Both preserve source backing and commit one external
    /// destination retain per non-zero backing slot atomically.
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
    /// The stack above `fault`, which is in no mapping, begins at `fault` from now
    /// on if `limits` allow it, and has a page there. A refusal changes nothing;
    /// without memory for the page (`ReclaimPressure`) the stack has grown.
    pub unsafe fn try_grow_stack_limited(
        &self, fault: VirtAddr, limits: StackGrowthLimits,
    ) -> Result<(), AddressSpaceError>;
    /// The same with limits that are asked for only if there is a stack above
    /// `fault`, once and with no lock held.
    pub unsafe fn try_grow_stack_with_limits(
        &self, fault: VirtAddr, limits: impl FnOnce() -> StackGrowthLimits,
    ) -> Result<(), AddressSpaceError>;
}
/// `stack_guard_gap`, in bytes; set in pages.
pub fn stack_guard_gap() -> u64;
pub fn set_stack_guard_gap(pages: u64);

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
/// the PTE, or raises SIGBUS where the hook answers false. A page that left the
/// mapping before its fault was handled is no refusal: the access is made again.
/// Both hooks run under the region lock and must not re-enter this
/// crate. Uninstalled, such PTEs are writable as before.
pub fn install_shared_page_write_hooks(write_enabled: fn(u64) -> bool, write_notify: fn(u64) -> bool);
impl AddressSpace {
    /// Re-install `vaddr`'s PTE from the region's current state if it still
    /// maps `expected` in a SHARED|EXTERNAL_REFS region (Linux `folio_mkclean`
    /// per mapper); every CPU's TLB entry for it is invalidated before return.
    /// A page without a PTE stays without one, and the answer is `false`.
    pub unsafe fn refresh_shared_page(&self, vaddr: VirtAddr, expected: PhysAddr)
        -> Result<bool, AddressSpaceError>;
}
/// Clone upper-layer VMA ownership while the parent fork transaction still
/// excludes mutation, before a child may expose borrowed shared backing.
/// Callers that create SHARED mappings without EXTERNAL_REFS must either
/// install this hook or guarantee that the backing intrinsically outlives all
/// address-space aliases.
/// An error ends the fork.
pub fn install_address_space_fork_hook(
    fork: fn(parent: &AddressSpace, child: &AddressSpace) -> Result<(), AddressSpaceError>,
);
/// Retire upper-layer VMA ownership once all leaves are invalidated and their
/// backing is released: at the end of exit_mmap, when the last user has gone and
/// every region with it, and again with the last reference.
pub fn install_address_space_drop_hook(drop: fn(address_space_id: u64));
/// Whether the memory of a program that has ended comes back right now (exit_mmap).
pub fn address_space::exits_underway() -> bool;
// Runs when the last user (`mm_users`) of an address space goes, or an exec leaves
// it: AddressSpace::release_unused.
// `true`: the last user must run exit_mmap itself, before it goes on.
pub fn install_address_space_unused_hook(unused: fn(address_space_id: u64) -> bool);
/// `vm.max_map_count`, 65530 at boot.
pub const DEFAULT_MAX_MAP_COUNT: u64;
pub fn max_map_count() -> u64;
pub fn set_max_map_count(most: u64);

impl AddressSpace {
    /// Remove an exact base-page region.
    pub fn unmap_region(&self, base: VirtAddr)
        -> Result<Region, AddressSpaceError>;
    /// Remove a base-page range while preserving non-overlapping fragments.
    /// A hole inside one mapping is MappingLimit at `vm.max_map_count`, and
    /// nothing is removed. A hugetlb mapping is cut between two of its pages; an end of
    /// the range inside one is AlignmentMismatch, and nothing is removed.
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
    /// removal (windows intersecting a huge leaf),
    /// so upper file-owner tables mirror exactly what memory did. The private
    /// pages of the window go too, those in swap as well; one on its way to swap
    /// or back refuses the window with InSwap, for the caller to wait. The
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

/// Largest run of 4 KiB pages a CPU invalidates one page at a time; a longer
/// run gets one wider flush (Linux `tlb_single_page_flush_ceiling`,
/// arch/x86/mm/tlb.c, and `MAX_DVM_OPS` on arm64). `tlb_shootdown` requests
/// become tag-wide, x86_64 kernel ranges drop everything, the x86_64
/// user-range helpers flush this CPU's non-global entries, and the aarch64
/// range helpers use one `TLBI VMALLE1IS`.
pub const x86_64::paging::TLB_SINGLE_PAGE_FLUSH_CEILING: u64 = 33;
pub const aarch64::paging::TLB_SINGLE_PAGE_FLUSH_CEILING: u64 = 511;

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
/// local invalidation phase; zero entries remain lazy/unmapped. `installed` gets
/// the index of every page that had no leaf and has one now. With no memory for
/// a page table its pages stay unmapped, every leaf that was present is
/// rewritten all the same, and the error comes at the end.
pub unsafe fn x86_64::paging::rewrite_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
    installed: impl FnMut(usize),
) -> Result<(), MapError>;

/// aarch64 scatter installation takes the same root lock once and publishes
/// all fresh descriptors with one DSB/ISB sequence.
pub unsafe fn aarch64::paging::map_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
) -> Result<(), MapError>;

/// Rewrite a contiguous scatter-backed aarch64 run under one root lock. All
/// old leaves are cleared and invalidated before any replacement is installed;
/// zero backing entries remain lazy holes. A leaf that keeps its frame keeps its
/// access flag, set or clear (`pte_modify`). `cleared` gets the index of every leaf
/// removed, `installed` that of every leaf written: a page in the second alone had
/// no leaf before, one in the first alone has none any more.
pub unsafe fn aarch64::paging::rewrite_4kb_scatter_range(
    root: PhysAddr,
    base: VirtAddr,
    backing: &[PhysAddr],
    flags_for: impl FnMut(usize, PhysAddr) -> PtFlags,
    cleared: impl FnMut(usize),
    installed: impl FnMut(usize),
) -> Result<(), MapError>;

/// Clear a contiguous aarch64 leaf run under one root lock, issuing one
/// last-level all-ASID TLBI per VA bracketed by one shared barrier sequence
/// (one TLBI of everything past the ceiling).
pub unsafe fn aarch64::paging::unmap_4kb_range(
    root: PhysAddr,
    base: VirtAddr,
    pages: u64,
) -> Result<u64, MapError>;

/// Tagged invalidation applies locally and targets only conservatively
/// resident busy peers. The local flush, the choice of targets and the wait
/// are one section with interrupts masked, so the CPU left out of the targets
/// is the one that was flushed (`asid-pcid-isolation.md` §4.1). So are
/// `x86_64::paging::{invlpg_global, invlpg_global_range,
/// flush_user_tlb_all_cpus}`.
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
/// make every leaf not present, invalidate the whole range once on every
/// online CPU, the calling one included, then release each frame. Until then
/// the frame stays parked in its not-present entry, with the address inverted
/// as in Linux `pgtable-invert.h`. `free_empty_pt` keeps a table that has a
/// parked entry. `pt_lock` is held for up to 32 leaves at a time. aarch64
/// loops `unmap_4kb` (TLBI ...IS).
pub unsafe fn x86_64::paging::unmap_kernel_pages(root: PhysAddr, base: VirtAddr, pages: u64,
                                                 release: &mut dyn FnMut(PhysAddr)) -> u64;
pub unsafe fn aarch64::paging::unmap_kernel_pages(/* same */) -> u64;
/// The same for an owner that keeps its own list of the frames: the whole range
/// is cleared, then invalidated once, and the caller frees the frames after. A
/// BPF arena goes this way.
pub unsafe fn x86_64::paging::unmap_kernel_range(root: PhysAddr, base: VirtAddr, pages: u64) -> u64;
pub unsafe fn aarch64::paging::unmap_kernel_range(/* same */) -> u64;
/// With CR4.PCIDE set, drop every non-global translation and every PCID's
/// paging-structure caches on this CPU (INVPCID type 3, else a CR4.PGE
/// toggle). Runtime kernel mappings are non-global and cached under every
/// PCID a CPU ran; INVLPG reaches only the current one (Intel SDM Vol. 3A
/// §4.10.4.1), so every kernel-range invalidation (`invlpg_global*`,
/// `unmap_kernel_pages`, `free_empty_pt`, and the untagged remote handler)
/// runs this after its INVLPGs.
pub unsafe fn x86_64::paging::flush_nonglobal_all_pcids_local();
/// The local half of a kernel-range invalidation, run by the sender and by
/// each receiver: the INVLPGs and the flush above, or for a range past the
/// ceiling everything this CPU caches, GLOBAL entries included (INVPCID type
/// 2, else a CR4.PGE toggle; Linux `__flush_tlb_all`).
pub unsafe fn x86_64::paging::flush_kernel_range_local(va_base: VirtAddr, pages: u64);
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
    ) -> Result<usize, AddressSpaceError>;

    /// Bulk form used by Linux migrate_pages(2); returns pages not moved. A page
    /// that a fork shares moves for all who have it with `all`, and else stays,
    /// which is no failure.
    pub unsafe fn migrate_pages_between(
        &self,
        old_nodes: u64,
        new_nodes: u64,
        all: bool,
    ) -> Result<usize, AddressSpaceError>;

    /// Migrate one private base page or complete huge leaf to the nearest
    /// strictly slower memory tier within the caller's allowed-node mask. A base
    /// page that others have too moves for all of them.
    pub unsafe fn demote_page(
        &self,
        va: VirtAddr,
        allowed_nodes: u64,
    ) -> Result<usize, AddressSpaceError>;

    /// Does any mapping, ordinary or hugetlb, reach into the range?
    pub fn range_any_mapped(&self, base: VirtAddr, len: u64) -> bool;

    /// Count the resident pages of a virtual range outside `keep_nodes`
    /// (`Conform::Audit`), only those that cannot be moved
    /// (`CountUnmovable`), or migrate them (`Move`) and count those left. The
    /// kernel's own, as of the vDSO, and the zero page of KSM do not count.
    pub unsafe fn conform_range_to_nodes(
        &self,
        start: VirtAddr,
        len: u64,
        keep_nodes: u64,
        conform: Conform<'_>,
    ) -> usize;
}

/// A page's first node and the mask to fall back on, from its address and, for
/// a hugetlb page, its index in the mapped file.
pub type PlacePage<'a> = dyn Fn(VirtAddr, Option<u64>) -> (usize, u64) + 'a;
/// Try the page of a shared mapping on a node: whether it is there now.
pub type MoveShared<'a> = dyn Fn(VirtAddr, usize) -> bool + 'a;
pub enum Conform<'a> {
    Audit,
    CountUnmovable,
    /// The flag is `all` of `migrate_pages_between`.
    Move(&'a PlacePage<'a>, &'a MoveShared<'a>, bool),
}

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

/// The same protocol for one externally owned base page and its contents
/// (NUMA migration): every alias is revoked on every CPU, the page is copied,
/// and the aliases are rebound to `new`. `references` is the owner's count of
/// the aliases of `old`; one that `spaces` does not hold, or a pin, refuses
/// `Pinned` before mutation, and 0 is `Unmapped`. An `mlock`'d alias moves.
/// The caller holds `with_shared_mapping_transaction` from before it reads
/// `references` until it has handed the owner's references on to `new`: no
/// owner hook runs. It frees `old` only after success. Each of `spaces` is
/// looked at under its own region lock, and only those that map `old` are
/// locked together.
pub unsafe fn address_space::migrate_shared_frame_locked(
    spaces: &[Arc<AddressSpace>],
    old: PhysAddr,
    new: PhysAddr,
    references: usize,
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

/// `kmem_cache_shrink` for the whole heap: flush this CPU's magazines, request
/// every other CPU flush its own at its next executor maintenance tick, and
/// return every empty tracked frame to the buddy. Sleepable, lock-free
/// context only; never from inside an allocator call.
pub fn slab::shrink() -> usize;
/// `drop_slab`: run all shrinkers until a pass frees nothing, then
/// `slab::shrink`. Backs `/proc/sys/vm/drop_caches`.
pub fn reclaim::drop_slab() -> usize;

/// Per-domain slab backing (#4165 slice 2), behind the `domain_slab` boot
/// flag (on by default, `domain_slab=off` opts out; runtime-toggleable via
/// `/sys/kernel/mm/domain_slab/enabled`). With it on, an allocation made
/// inside the scope of a domain other than FRAME and USERSPACE_K, where
/// system calls run (`has_own_slab`), is served from that domain's own slab
/// pages — one central list per (domain, class), no page ever shared
/// between domains — and charged against the domain's quota. Pages are
/// mapped in the per-domain slab window (L0/PML4 slot 280, 64 MiB
/// sub-window per domain) through the same keying as `domain_heap`:
/// the leaf carries the domain's PKS key on x86_64, the page is
/// `ATTR_TAGGED` with the domain's MTE tag and allocations return
/// tagged pointers on aarch64, and where no backend is live the
/// window page is ordinary segregated kernel memory. When that slab
/// refuses, `alloc_in_domain` and `slab::alloc` fail. For a driver domain
/// the global allocator then quarantines the allocation in the
/// domain's `domain_heap` window, charged to its usage over the
/// limit and counted in `quarantine_fallbacks`/`quarantine_bytes`,
/// because a null there panics the kernel; there is no shared-heap
/// fallback. Frees route by the owner recorded in the frame
/// descriptor, so cross-domain frees return home. FRAME stays open
/// (slice 4 gate); there is no (cpu, domain, class) magazine layer yet.
/// Bootstrap phases: pre-domain (bump/shared FRAME slab; domain allocation
/// refused, fail-closed) -> transition -> ready, opened by
/// `mark_domains_ready` once standard domains are installed, before driver
/// probe. Domain pages are lazy (unused domain = no pages) and empty pages
/// are reclaimed on watermark drain/quota pressure/shrink. Tight
/// small-machine defaults, root-raisable via sysfs: 2 MiB limit / 1 MiB
/// watermark per domain with its own slab, 16 MiB global footprint budget
/// (`total_limit_bytes`).
pub fn slab::domain::mark_domains_ready();
pub fn slab::domain::phase() -> BootstrapPhase;
pub fn slab::domain::set_enabled(on: bool);
pub fn slab::domain::enabled() -> bool;
pub fn slab::domain::has_own_slab(domain: DomainId) -> bool;
pub fn slab::domain::alloc_in_domain(layout: Layout, domain: DomainId)
    -> Result<NonNull<u8>, SlabError>;
pub fn slab::domain::owner(ptr: NonNull<u8>) -> Option<(DomainId, usize)>;
/// Shared (FRAME-keyed) allocation for kernel-global objects that
/// foreign domains lock or dereference (per-CPU timer/hrtimer bases,
/// workqueue pools/workqueues): served from the bootstrap bump arena
/// before slab promotion and the shared slab after it, whatever
/// domain is current, charging no domain quota and never falling
/// back to a domain window. A global-allocator allocation of such an
/// object inside a domain scope lands in that domain's keyed window
/// and faults for every other domain. `SharedAlloc` is the same seam
/// as an `Allocator` for buffers inside those objects.
pub fn alloc_shared(layout: Layout) -> *mut u8;
pub unsafe fn dealloc_shared(ptr: *mut u8, layout: Layout);
pub struct SharedAlloc; // impl Allocator
/// Whether every admitted scope reaches the allocation `object` starts,
/// and the check of a publish seam: a registry whose rows code of any
/// domain reads calls the second for what it takes in, so a publisher
/// that built the object in its own domain's memory stops at its own call.
/// For a value of no size they look at the header of its `Arc`.
pub fn is_shared<T: ?Sized>(object: &T) -> bool;
pub fn debug_assert_shared<T: ?Sized>(object: &T);
/// Closes the open `with_shared_alloc` windows of the task while it lives:
/// key material allocated on a path that a layer with shared objects calls
/// into stays behind its domain's key.
pub struct OwnAllocScope;
/// Hard per-domain cap on live usage and footprint (0 = unlimited) and
/// soft reclaim watermark (0 = disabled; must not exceed a nonzero
/// limit). Root-writable via `/sys/kernel/mm/domain_slab/domain<N>/`
/// `limit_bytes` / `watermark_bytes`; accounting (`usage_bytes`,
/// `footprint_bytes`, `peak_usage_bytes`, `live_objects`, `pages`,
/// `empty_pages`, `quota_rejects`, `quarantine_fallbacks`,
/// `quarantine_bytes`, `protected`, `cross_domain_frees`, ...) is
/// readable in the same directory. Lowering a limit evicts nothing live.
pub fn slab::domain::set_limit(domain: DomainId, bytes: usize)
    -> Result<(), DomainSlabError>;
pub fn slab::domain::set_watermark(domain: DomainId, bytes: usize)
    -> Result<(), DomainSlabError>;
pub fn slab::domain::stats(domain: DomainId) -> DomainSlabStats;
/// Parallel per-domain reclaim: claim distinct over-watermark domains on
/// distinct CPUs and run the installed hook (default: return that
/// domain's empty pages to the buddy).
pub fn slab::domain::reclaim_domain(domain: DomainId, target_pages: usize) -> usize;
pub fn slab::domain::claim_reclaim_work() -> Option<DomainId>;
pub fn slab::domain::finish_reclaim_claim(domain: DomainId);
pub fn slab::domain::install_reclaim_hook(hook: Option<DomainReclaimHook>);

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
    /// The kernel's own rights, whatever scope the caller runs in: what a
    /// task starts with.
    pub fn neutral() -> Self;
    /// With the caller's kernel stack reachable (PKS: its key admitted).
    pub fn on_this_stack(self) -> Self;
    /// Whether restoring either gives the CPU the same rights.
    pub fn same_rights(&self, other: &Self) -> bool;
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
  Every user leaf is built by `user_leaf_flags(perms, writable, phys)` from
  the frame it maps. In a special mapping (`memtype::region_may_request`),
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
  Growing the RAM memory-type registry can key fresh arena frames, so
  `RAM_TYPES` precedes `KEYED_LOCK`. A direct-map split reads its physical
  ceiling from the boot-time snapshot without taking the boot ranges lock.
  Only kernel drivers set the request (through `MmapBacking::memory_type`);
  no syscall lets userspace choose one.
- **Write-back is bit-identical.** `MemoryType::WriteBack` contributes no
  bits on either architecture, so a region that does not request a type
  encodes exactly as before memory types existed. Memory-type bits are
  disjoint from the PKS key field (59..=62), NX, USER, WRITABLE and the
  aarch64 AP/GP bits; a type never grants write or execute permission
  (aarch64 non-cacheable types force UXN|PXN like Linux arm64). Every aarch64
  user leaf carries PXN: EL1 never executes a user page. User leaves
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
  frame). A live block has an allocation head and tail words. The head records
  order and allocating node, or unknown provenance for pre-index allocations.
  This lets page-table accounting identify a hot-added frame without locking
  the registry that can be growing during a direct-map split. Only the listing
  zone or holding cache writes a free frame's word under its lock.
  Zones mirror their free lists into the words from slab
  promotion on, so finding and unlinking a block's buddy is one load and one
  swap-remove: a free costs O(orders) however many blocks are listed, and an
  exact-range removal costs O(blocks in the range × orders). A frame with no
  word (no section covers it) keeps the list-scanning path and is never
  cached. A free must claim a live head atomically. A second free is refused,
  counted (`double_frees_refused`), and leaves lists and free-page totals
  untouched.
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
- Memory-cgroup charging (feature `cgroup`) covers user memory, and that of the
  kernel for which someone asks. A
  `User`/`UserReserve` allocation, and a page-cache or shmem frame passed to
  `charge_frame_to_current`, is charged to the current task's memory cgroup
  before it is handed out; `Kernel` allocations (`alloc_frame`,
  `alloc_pages_on`, `alloc_pages_below`, the heap) are never charged, so no
  kernel allocation can fail on a cgroup limit. Some are charged afterwards by
  who made them (`kmem`): the kernel stack of a new task and a page of a pipe,
  which are refused at `memory.max` as a user page is, and the page tables of a
  program. A page fault past the limit is refused its page table
  (`MapError::TableRefused`), gives back what it has, waits and is tried again.
  Another call that makes page tables does so with locks held and gets them; it
  reclaims and waits before it returns (`make_up_for_tables`). The word of such a
  frame has the cgroup and what the frame holds, and its free gives the charge
  back like that of a user page. An object whose number or size a task chooses is
  charged by bytes, with a `KernelCharge` that lives as long as the object
  (Linux `SLAB_ACCOUNT`, `GFP_KERNEL_ACCOUNT`). All these charges go through a
  stock of each CPU, which has up to 64 pages for each of four cgroups and what
  their objects add to `memory.stat`, under a lock of that CPU alone. What is in
  it counts in `memory.current` and goes back at a limit, when the CPU serves a
  fifth cgroup, and when the cgroup is removed. Each CPU remembers the cgroup of
  the process that it charged for last, until any process moves
  (`tasks_moved`). An address space and each of its mappings are such objects
  (`VMA_BYTES`). The buffers of a socket are charged
  to the cgroup of the task that made it, with a `SockMemcg`. The charged `MemcgId` is
  recorded per frame (a 4-byte word per boot-managed frame beside the flat COW
  table, a sharded map for hot-plugged RAM; Linux `folio->memcg_data`) and the
  frame's final free — `free_pages_ctx`, the final-owner return of
  `free_frame`/batched frees, `free_movable_range` — takes the record and
  uncharges that cgroup. A frame on a buddy free list never carries a record.
  Page migration moves the record to the destination
  (`transfer_frame_memcg`, Linux `mem_cgroup_migrate`); migration destinations
  are not charged themselves. A refused user charge leaves a request for
  memory-cgroup reclaim (`memory/src/memcg.rs`) and returns `ReservePressure`;
  a copy-on-write break is force-charged.
- Memory-cgroup reclaim runs with no lock held: in the kswapd of the node, which
  works off a node's requests side by side (`memcg::take_requests`) before it
  completes the ticket of the refused charge (`memcg::ReclaimRounds`), or in a task that
  writes a limit (`memcg::reclaim_over_limit`) or `memory.reclaim`. A pass that may wait gives
  way to other tasks once in a tick. It takes pages from the lists of the cgroup being
  reclaimed and of those below it, by the balance that `memory.reclaim` or
  `vm.swappiness` says. The memcg OOM is
  queued only after several rounds in a row, some milliseconds apart, freed
  nothing, and does nothing when there is room by then. The last of these rounds
  also looks at every page of these lists.
  A fault retries at a cgroup's limit (`ReclaimTicket::memcg`) until there is
  room or its task is killed; `reclaim::retry_at_limit` does the same for pages
  that the kernel brings in without a fault. Such a wait asks the kswapd for a
  cycle without a page target, so that it costs other cgroups nothing. A cgroup refused a page-cache page first drops
  clean page cache of its own, without waiting, and is charged again.
- Every used swap slot records the memory cgroup charged for it (Linux
  `swap_cgroup`). The charge is made before the slot is allocated, against the
  cgroup the frame is charged to, and given back by the one place that frees a
  slot, `release_slots`; moving a page to another area moves the record. A page
  read back is charged to the recorded cgroup, or to the current task's when
  that one is offline. Pages read ahead with it stay swapped out when there is no
  room for them.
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
  refuses it even if already dropped (the committed leaf comes back and no
  frame is freed),
  lazy-free at mark, pin and discard time (no pinned page carries an
  unconsumed `LAZYFREE` mark), and migration of a page with several holders
  once each of them is marked, from when on none can take a pin until the page
  is in its new frame. The frame itself was already safe (the pin holds a
  reference); this invariant keeps the device's writes visible.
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
  after boot rebalance or frame-cache publication on a single-node machine
  without SRAT. It release-publishes the permanent descriptor array. Common
  lookup is one bounds check and an atomic word load. Node words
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
  allocated blocks with explicit page offsets. Exact-adjacent compatible VMAs
  with complete logical prefixes may coalesce; shorter-prefix VMAs remain
  separate. Merge preparation reserves by source block counts, and preserves
  every frame's page offset without allocating the gap. Reserve failure leaves
  the VMAs separate.
  A private page belongs where it was first, in every address space that has it
  since a fork. A backing remembers how far away from there it is
  (`RegionBacking::home_offset`, Linux `vma_start_anon_pgoff`): 0 until `mremap` moves
  the mapping with pages in it. A mapping that never had one belongs where it is
  after a move too (`copy_vma`), as does what comes to the source of
  `MREMAP_DONTUNMAP` afterwards (`dontunmap_complete`). Splits and forks keep the
  distance, neighbours are joined only if they have the same one, and a stack
  that was moved up does not grow to where a page would belong below address 0
  (`expand_downwards`). The mappings with a distance are in a table of their own in the
  address space (`moved_ranges`, for the interval tree of an `anon_vma`), by the logarithm of
  their length and by where they belong. One that moved nothing has no such table,
  only a null pointer. The memory cgroup is charged for a row with its mapping.
  File, shared, heap, stack, and special mappings never carry ordinary
  anonymous provenance. A region-wide COW marker is ignored only for
  compatibility and ORed into a complete-logical-prefix merge; virtual addresses, PTEs,
  backing order, per-page COW refcounts, and lock accounting are unchanged.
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
  the source translations on every CPU before it releases the region lock, and
  so before it frees a truncated tail, and leaves the source intact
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
- A stack (`STACK_SEGMENT`, `VM_GROWSDOWN`) is one mapping that is as large as the
  program has used it. An access to an address without a mapping, whose next mapping
  above is a stack, moves the start of that one down to the page accessed, as
  `expand_downwards` does: within RLIMIT_STACK, RLIMIT_AS and, for a locked one,
  RLIMIT_MEMLOCK of the task, if `vm.overcommit_memory` allows the pages, which then
  count in `vm_committed_as`, and no closer than `stack_guard_gap` (256 pages; the
  boot parameter of that name) to an accessible mapping below that is no stack. An
  address that the kernel chooses for a mapping keeps the same distance from a stack
  above it. The skipped pages stay lazy; an eagerly locked stack gets what it can of
  them. All of it is checked and done under the VMA transaction and the lock of the
  region table, after the limits were read with neither held, and nothing is changed
  before everything is known to succeed: the index node is reserved, the pages are
  committed, and no page of the interval may have a translation. The backing of the
  mapping keeps its slots in place (`RegionBacking::prepend`), so growth page by page
  costs the same however large the stack is. The page accessed is backed by the normal
  demand-page ticket transaction; if that finds no memory the stack has grown all the
  same, and the access is made again.
  VMA splits for locking or protection retain logical fragment lengths even
  when their physical-backing prefixes are shorter.
- An address space has at most `vm.max_map_count` mappings, give or take the one
  that `do_mmap`'s `>` lets through. Each Linux call that adds or splits a
  base-page region, and `Bootstrap`, asks under the VMA transaction, before it
  changes anything, and is refused whole with `MappingLimit`. Base-page and
  hugetlb regions count.
  Regions that Linux would have merged (compatible private anonymous neighbours,
  which are kept apart while they are sparse) are joined when the table reaches
  the limit, before anything is refused. A pass over the table stops joining once it has moved a bounded
  number of backing slots, and is then repeated, by the same call if it still
  lacks room and by the next. A pass that left nothing to join is repeated only
  after the table has changed by a sixty-fourth of its length, so a caller at the
  limit does not walk it at each call.
  LINUX-GAP: pieces of a file mapping that `mprotect` made alike again are not
  joined, and the mappings that exec makes are not held to the limits.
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
  ticket before a replacement can appear, and `MADV_GUARD_INSTALL` those of the
  pages it marks. A cancelled anonymous allocation
  remains owned by the fault path and returns to the frame allocator; a
  cancelled externally-owned file alias is released through its backing-owner
  hook; a cancelled plain `SHARED` file page remains owned by its VMA backing
  object; a cancelled private file page returns directly to the frame
  allocator.
- A shared region without `FILE_DEMAND` maps frames that its owner handed over
  when it was made (a SysV segment, a device buffer). It never gets another: a
  fault on a page without a frame, which only `mremap` growth leaves, is `Bus`.
- An anonymous demand fault refused by the protected user reserve reports
  the typed `FrameAllocError::ReservePressure` directly from the allocator;
  fallback policy walks preserve that result rather than collapsing it into
  ordinary exhaustion. The fault reports `ReclaimPressure` only after
  cancelling its exact page ticket and releasing the region and allocator
  locks. The error carries the exact node/request ticket published by the
  allocator. The frame fault path may then register the current stackful task
  in a fixed allocation-free waiter table, park, and retry only after the
  node's kswapd completes a cycle that consumed that ticket. A fault waits until
  there is memory or a signal ends it (any signal for an access from user mode,
  which is then made again, a fatal one otherwise); it never becomes a SIGSEGV.
  System calls that prepare user memory outside a fault wait as long, unless their
  task is killed; only below a memory cgroup's limit do they give up after sixteen
  completed cycles (Linux's `MAX_RECLAIM_RETRIES`). Completion of an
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
  The copy leaves the `min` reserve alone: refused, it reports `ReclaimPressure`
  with the shared page as it was, and the fault waits like a demand fault does
  (`get_user_pages` callers through `cow_split_waiting`). The copy that a fork
  makes of a pinned page cannot wait and may use the reserve.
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
- A user 4 KiB leaf and its reverse-map owner go together. Every leaf has its
  owner, recorded before the transaction that installed the leaf ends. An
  owner without a leaf names a page that its region still holds: behind
  `PROT_NONE`, sampled by a NUMA hint, copied by a write fault whose
  `remap_page` is still to come, or cleared by an `mprotect` that then found
  no memory for a page table (aarch64). So whatever takes a page out of a
  region, moves it to another address or frame, or ends the address space
  takes its owner along by the region's backing, whether there is a leaf or
  not. A page that fork left without a leaf has no owner either, and fork leaves all
  without one: `mprotect`
  (`rewrite_perms_pages`), `remap_page` and private relocation
  (`MREMAP_DONTUNMAP` included) record one with the leaf that they install;
  KSM, migration and `refresh_shared_page` leave such a page without both. The
  swap cache is no owner: a page that nobody else has is known by its mark, and
  migration and compaction look for that where they find no owner. No
  path installs such a leaf in a `PROT_NONE` region. When `mprotect` finds no
  memory for a page table, the leaves that were present have the new access
  all the same (x86_64), or are gone (aarch64), and the pages without one
  fault in.
- **No CPU keeps a translation past the region lock while its page stays in
  use.** An operation that takes a user 4 KiB leaf away, or points it at another
  frame, completes the invalidation on every CPU in the same hold of the region
  lock
  - when the page stays in the address space, at its address, at another one or
    in another frame: every move of `mremap`, `MREMAP_DONTUNMAP` and a move that
    is rolled back included, `mprotect`, a write fault's copy, KSM, NUMA hints,
    compaction and migration;
  - when the page stays in its object: munmap, MAP_FIXED, a truncate zap,
    `MADV_DONTNEED` and `MADV_GUARD_INSTALL` over SHARED mappings, and reclaim that
    takes a page of shared memory from a mapping (`unmap_shmem_page`);
  - when a fault may fill the address again and no VMA transaction is held:
    reclaim of `MADV_FREE` pages;
  - when a present leaf loses write access: fork, one that fails included,
    `clear_refs(SoftDirty)`, and on aarch64 `MADV_FREE`.

  So the next holder of the lock takes an absent leaf for one that no CPU
  caches, and a read-only one for one that no CPU writes through (fork does not
  invalidate those again). It has to invalidate a page only at the address where
  it finds it (Linux `move_ptes`, and `zap_pte_range` for the dirty pages of a file, flush
  before they drop the page-table lock). The wait cannot deadlock: on x86_64 a CPU
  that spins for an interrupt-safe lock answers shootdowns from its spin loop, and
  on aarch64 the helper that clears the leaf ends with the broadcast `TLBI`.
  Private pages that munmap or `MADV_DONTNEED` drop may be invalidated after
  the region lock: their frames are held back until then, `MADV_DONTNEED` keeps the
  VMA transaction meanwhile, and a parked munmap is drained by whoever publishes
  a mapping over its range. A swap-out batch works without the region lock and
  holds its pages by their `Evicting` records.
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
  before that backing can be reused. Teardown then removes the owner of every
  resident page of every region that is left, SHARED ones included, since an
  owner may exist without a present leaf. (`exit_mmap` has unmapped them one by
  one for a process that ended in the ordinary way, and `Drop` finds none.)
  Private regions acquire the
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
- Synchronous direct compaction, on both architectures, is permitted only for
  higher-order allocations made with no spinlock held, and on x86_64 with local
  interrupts enabled. An allocation reached while an IRQ-safe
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
  with the allocation-free `rmap::sole_owner`. A page that several mappings
  have moves for all of them (`isolate_migratepages_block` takes it on Linux
  too), after a fork, merged by KSM, or in a child that has not touched it and of
  which no owner is on record. What that needs is there before: each
  node has 64 KiB for the lists of one mover (`move_room`), enough for about a
  thousand holders, and 1024 `LateUser` keep their address spaces from exiting.
  `register_address_space_resolver` reserves both. A page can have as many holders as
  address spaces forked from one another, so the fork that takes their number past what
  there is memory for gets more: another block for every node, twice as large as the
  last, and a `LateUser`. It stays for good. Only a second mover on a node, and a page that KSM
  merged at more places than that, ask the heap, fallibly, and the page stays if it has
  nothing. A frame known to hold a private
  page counts as movable without an owner. One of a file or of shared memory that
  several mappings have does not. Up to half of the candidate blocks come from a walk
  over the frames of the node, 32768 at a time from where the last one stopped
  (`compact_cached_migrate_pfn`), which takes blocks with private pages that the reverse map
  does not name; the others come from the reverse map.
- **Panic reserve** (`panic_reserve::reserve(bytes) -> bool`). A panic hook
  that has to allocate sets memory aside when it is installed. While the kernel
  panics, `GlobalAlloc` on the panicking CPU serves requests from that memory
  without a lock and frees nothing to the backend, since a stopped CPU may hold
  the backend's locks. The reserve is a stack: freeing its newest block makes
  room again. A request that does not fit goes to the backend.
- `GlobalAlloc` invokes its selected backend exactly once. The pages behind it
  are waited for where the caller may sleep (`slowpath`). For any other caller a
  failure publishes a bounded per-node reclaim request, wakes kswapd, and returns
  null; with a spinlock held it never invokes a shrinker, sleeps, or retries.
- **A sleeping lock that reclaim, writeback or the exit of an OOM victim takes is
  not held in an allocation that could wait for one of them.** Whoever holds one
  is in a scope: `NO_FS` in the transactions of ext2 and btrfs, in the operations of
  FAT and exFAT and in calls to a 9P server, `NO_IO` below a block device and in the
  work of a loop device, `MEMALLOC` in the threads of nbd. The class of reclaim
  (`slowpath`) finds the others. The async `Mutex` is not in the classes: its guard
  belongs to a future, of which a stack may poll several and which may end on another
  one, and the list of held locks belongs to a stack.
- **GFP_ATOMIC equivalent (non-blocking allocation).** Flags are
  `context::Gfp` (= `AllocFlags`): `KERNEL` (sleepable, may reclaim),
  `NOFS`/`NOIO` (ambient `MemallocScope` restrictions), `ATOMIC`
  (never blocks), composable via `union`; `MemallocScope::atomic()`
  installs the atomic restriction for a synchronous section. A scope is its
  task's: when the task gives up the CPU or the timer takes it, the scheduler
  takes the scope off the CPU (`context::leave_scopes`) and puts it back where
  the task goes on, and so for tasks that are polled on top of it. Entry
  points: `slab::alloc_gfp` / `alloc_shared_gfp` (fallible),
  `slab::try_alloc_atomic` / `try_alloc_shared_atomic`,
  `frame::alloc_pages_gfp` / `try_alloc_pages_atomic[_zoned]`.
  Atomic guarantees: no sleeping, reclaim, compaction, writeback,
  deferred-drain waits, shootdown waits, or lock acquisition that
  spins on a holder the caller interrupted — per-CPU magazines,
  central/domain lists and the buddy, and pre-grown reserves, all
  bounded work. The locks on that path (a zone's, a size class's, a
  domain class's and those of the large reserves) are
  `alloc_lock::AllocLock`s. An atomic caller waits for one that another
  CPU holds, however long that CPU is kept from running, as Linux
  `rmqueue_buddy` and `get_from_partial_node` do: an allocation fails for
  want of memory, not because a lock was taken. The wait ends, since
  a holder has IRQs masked, takes no other of these locks but a zone's
  after a lower one's, allocates nothing and waits for no CPU. Each CPU
  counts the `AllocLock`s that it has or is about to take, so that
  `lock_atomic` never waits for its own CPU: on top of a holder (an NMI,
  an exception) it takes only a lock that is free, and a panicking CPU,
  whose peers may be stopped, looks 4096 times. A shared class
  whose central list is empty takes one page from the buddy, and a
  shared large request whose reserve is empty one block (Linux
  `GFP_ATOMIC`), so a lock holder is served before the first
  maintenance drain too. Pages come from the caller's own node first, then
  from the others, nearest first. A failed heap allocation that is reported
  names its CPU, mode, held spinlocks and domain (Linux `warn_alloc`), and
  why the last page allocation of the kernel failed. Reserves (sleepable allocations may not draw
  them; maintenance drain refills in sleepable context): one page per
  `(domain, class)` plus one pre-mapped large block per order 1..=3
  per own-slab domain (charged to that domain, carved/popped under
  owner rights; its pages must be mapped, so an atomic caller gets no
  more than these), one central page per shared size class, and shared
  large blocks orders 1..=4 counts [4,2,1,1]; frame allocations draw
  the atomic watermark headroom. Exhaustion is
  a fallible `None`/`NoMemory`; an infallible `Box`/`Vec` panics only
  on true reserve exhaustion. Backstop: the global allocator and
  `slab::alloc[_shared]` auto-route IRQ/spinlock-held (or explicit
  atomic-scope) callers onto the atomic form whether or not flags
  were spelled — no silent blocking anywhere in the tree. Atomic
  frees park in the magazine/reserve or queue on the freeing CPU's
  deferred-free ring, completed by
  the executor maintenance drain — never inline, where a large/domain
  free would unmap under `pt_lock`; `heap_backend::dealloc_shared`
  takes the same path. A burst that fills the ring goes on through the
  freed blocks themselves (Linux `defer_free`), so it needs no memory and
  loses nothing. A domain can write to a block it gave up, so each record is
  written and read with the owner's key and carries a keyed hash of its
  contents, its block and its place in the chain; a record that does not
  match ends the drain of its chain, counted, and frees nothing.
  The module heap (`domain_heap`) gives the blocks
  of a large free back at once but leaves its pages mapped for the
  domain's next allocation. DMA coherent allocation remains
  sleepable claim/install; `try_alloc_pages_atomic_zoned` is the
  bounded atomic building block under it.
- **Leaf locks (`leaf_lock::LeafLock`).** The allocators serve each other
  (the arena, the module heap and `valloc` take frames and page tables;
  the slabs take all of those), so a lock that covers only bookkeeping
  is a leaf: its holder reads and writes the guarded data and takes no
  other leaf lock, allocates and frees nothing, maps nothing and waits
  for no CPU. Under any other lock an allocator may still flush every
  CPU's TLB (the arena does when its ready chunk is used up), and a flush
  waits until every CPU has answered. So a wait for another CPU that has
  no end of its own answers flushes meanwhile, with
  `narf_lib::sync::service_masked_spin`; every lock of `narf_lib::sync`
  does. Leaf locks are the arena's, the deferred-free ring's, the
  VA maps of `valloc`, kernel stacks and module text, the module heap's
  pools, and the domain slab's window map, cross-domain free ring,
  large-block and quarantine tables. Debug and `kernel-test` kernels
  count them per CPU, and the global allocator, the frame allocator,
  every page-table lock, the all-CPU TLB flush and `drain()` panic when
  one is held, so a new nesting fails on one CPU the first time it runs
  instead of hanging two. A guard in the head of a `match` or `if let`
  is held through the arms (edition 2021); take the answer out first.
- Direct (inline) reclaim is context-gated
  (`context::inline_reclaim_unsafe`: IRQ context, a spinlock held — plain
  locks counted, since they leave IRQs on — or, on x86_64, IRQs masked;
  aarch64 system calls mask IRQs by entry design, so there the lock counts
  decide). Returning a domain slab page unmaps it under `pt_lock`, so
  reclaim entered under `pt_lock` deadlocks against itself
  (`pt_lock` → `alloc_frame` → reclaim → domain unmap → `pt_lock`); gated
  callers publish a bounded background reclaim request and return 0 instead.
  Inline domain reclaim on the allocation path is additionally bounded to
  one detach batch (64 pages), and one background-drain visit to 256 pages
  across claimed domains, with the remainder left flagged for the next
  tick. Slab grow does not mask IRQs across `alloc_frame`, so a lock-free
  heap grow still reclaims inline; only the bounded magazine/central
  sections run masked. Concurrent requests coalesce to the largest target.
  Kernel and user-backing frame allocations proactively wake local kswapd below
  the low watermark, and an explicit allocation-failure request is serviced
  even when aggregate free pages remain above that watermark. OOM policy runs
  only in schedulable kswapd context: a pending kill is considered only after
  an explicit requested pass makes no progress and the same reserve predicate
  still rejects an allocation; progress or a concurrent recovery defers killing
  until a later failed allocation requests another pass. Global victim selection
  is serialized across node workers and the chosen victim is reaped before a
  competing worker may select another. While a victim still has its memory,
  at a memory cgroup's limit too, no other process is selected, for at most two
  seconds. A cycle that frees nothing looks once more everywhere
  (`reclaim_last_try`), and as long as `could_reclaim_enough` holds a kill comes
  only after sixteen such cycles; it waits for dirty pages to be written in
  between. Where the waiters are kept to some nodes by a policy or a cpuset
  (`Constraint` in their tickets) and these are full, memory elsewhere does not
  count: the cycles are counted by whether pages of programs there were freed or
  those nodes have room at their end, the
  last look takes pages of programs there, and the victim is a task whose own
  `MPOL_BIND` policy, or whose cpuset, has one of the nodes (`constrained_alloc`,
  `oom_cpuset_eligible`). OOM authorization is
  packed into the same per-node atomic word as its matching reclaim target and
  monotonic completion sequence. User-fault OOM authority also carries a
  waiter-required bit: it expires if no live waiter owns a ticket consumed by
  that cycle, so a handled failure or exited stressor cannot make a late pass
  kill an unrelated process. A kernel allocation that takes a page below `min`,
  outside an interrupt, authorizes OOM without a waiter: the heap cannot wait for
  memory, and the kill is still subject to the reserve predicate. That predicate
  asks for the zone user memory comes from and for what Dma32 has to spare, not
  for the sum of all zones. Eager `mlock` population is an explicitly scoped non-fault OOM site:
  when reserve pressure ends the synchronous population with `EAGAIN`, it
  republishes the request without the fault-waiter requirement so the failed
  syscall cannot leave every memory hog resident while later kernel work drains
  the protected reserve. The overcommit mode has no part in this. Other
  explicitly scoped non-fault OOM policy likewise does not require a waiter.
  Eager `mlock`, `mlock2(flags=0)`, and MCL_CURRENT
  population also call the upper layer's O(1) fatal-signal predicate before
  each page fault, outside every address-space and allocator lock. Cancellation
  stops further allocation while retaining already-published LOCKED metadata,
  matching Linux GUP's `fatal_signal_pending(current)` escape. One
  compare-exchange transaction consumes the target/authorization/
  ticket while preserving the sequence base, so neither an existing ordinary
  request nor a failure arriving during a pass can mismatch completion with
  another cycle. Once a node enters the low band, kswapd keeps
  balancing against the live deficit to high rather than treating gross page
  eviction as net watermark progress; one pass without a page freed is
  retried before declaring no progress. A node has one kswapd (`kswapd_run`), which takes
  pages of its own node alone, from the lists of that node. A pass is for a zone: it
  leaves pages of higher zones on their lists, where they go to the new end, counted as
  `pgskip_normal`. For an allocation that has to lie below 4 GiB only those go that do.
  kswapd takes the highest zone that was asked for since its last cycle. An allocation that may use any node
  wakes the kswapd of each. A `brk` extension
  reserves virtual address space only; physical user frames are allocated
  lazily by the demand-fault path and inherit the same watermark policy.
- `vm.overcommit_memory` decides what may be promised (`commit`). A private
  writable mapping without `NORESERVE` is `RegionPerms::ACCOUNT` and holds its size
  of `vm_committed_as`, from `mmap`, `brk`, stack growth, `mremap`, or the
  `mprotect` that made it writable; a fork child holds as much as its parent.
  Shared anonymous and SysV memory holds its size, tmpfs and memfd each page they
  have. Hugetlb has its own reservations. A refusal is `ENOMEM` (`ENOSPC` for a
  page of tmpfs, SIGSEGV for the stack) and changes nothing but what the call has
  done before it asks: the earlier mappings of an `mprotect`, the destination that
  `MREMAP_FIXED` unmapped. The part of an address
  space is held by its region table and equals `account_bytes` whenever the region
  lock is free, so it goes with the mappings on every path. It is that of the new
  mapping already while one takes the place of others, and nothing for the
  program that an execve past its point of no return replaces
  (`AddressSpace::count_committed`), unless another process runs in its memory.
- OOM victim execution liveness is independent of allocation lifetime. Each
  scheduler slot increments its address space's atomic live-task count before
  publication, exec attaches the replacement before exposing it and detaches
  the old root afterwards, and final slot drop decrements only after the task
  cannot be polled again. The reaper requires an acquire observation of zero
  before taking the region lock and issuing a forced tag-wide shootdown. This
  admits passive strong owners (active-mm handoff, process metadata, `/proc`
  snapshots) without mistaking them for executable threads. A live victim is
  kept on the bounded queue without consuming retries and its one-to-zero
  transition wakes the boot-preallocated reaper, which runs on any CPU. Only a
  post-quiescence `try_lock` collision consumes the bounded retry budget. The queue is a
  pre-reserved `VecDeque`: front pop and back requeue are O(1), a serialized
  pass holds at most one victim outside it, and the reserved extra slot makes
  requeue allocation-free even if selection fills the logical backlog.
- PSS is a range-selection weight, never evidence that physical memory was
  released. Watermark progress advances only by conservative reverse-map
  `expected_free_pages`; locked, malformed, and zero-yield ranges are skipped.
  Candidate execution revalidates residency, eligibility, and ownership
  independently of who chose the page.
- A page whose word says that it is on a list stays there, and keeps the marks
  that name the list, unless the lock of the lists is held. Who frees a page takes
  its word away first, and then takes it off its list. So a frame number in a batch
  or in a cluster of a pass may be out of date: whoever uses it looks at the word,
  and the owner of the page checks by name that the page is still there. The lock of
  the lists is taken below those of the owners (reverse map, regions, swap, files,
  KSM); nothing is allocated and no other lock but that of the cgroup records is
  taken under it. The lists of a cgroup that is removed are locked before those of
  the one above it.
- Order-0 watermark reclaim does not trigger compaction. Higher-order allocator
  failure remains the compaction admission signal and invokes the bounded
  node-local direct-compaction path before giving up, matching Linux's
  separation between kswapd and order-aware kcompactd work.
- The zram backend owns one encoder scratch buffer under its existing pool
  lock and reuses it across a batch. Each successful page-out takes a place in a
  page of the pool (`memory/src/zspages.rs`), and a new page only when none has a
  free place of that size; the page is freed with its last place. Encoder scratch
  is never charged as persistent swap storage and an allocation failure leaves the
  batch resident.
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
- **A swap-out batch snapshots a victim only once no CPU can store to it.**
  It reserves one contiguous slot run, validates every same-root leaf before
  publishing any swap PTE, replaces each leaf with an atomic exchange that
  keeps every hardware A/D update in the recorded old leaf, and completes one
  TLB shootdown for the batch; only then does it perform its one backend
  vector write, and it frees a victim frame only after that write succeeded
  and the owner published (Linux `shrink_folio_list`: `try_to_unmap`,
  `try_to_unmap_flush_dirty`, `pageout`, free). A store that raced the unmap
  through a stale translation is therefore in the swapped copy. Failure
  before the commit leaves every mapping resident and releases the complete
  slot run; a failed backend write restores every victim's exact leaf (no
  frame was freed, so no store is lost) and releases the run. A victim its
  owner refuses at publication (a pin is held, or a pin or kernel write
  reached its frame through `Region::phys` while the batch held it) gets its
  exact leaf back under the root lock and only its slot is released; the
  rest of the batch completes. Every restore happens while the page's
  `Evicting` record makes mprotect, munmap, MADV_DONTNEED, mremap, fork,
  compaction and NUMA migration (`Pinned`, move_pages -EBUSY) refuse it, so
  the restored leaf's permissions are still the VMA's. Nothing else frees or
  remaps an in-flight victim's frame: the OOM reaper returns `Blocked` while
  any page is `Evicting`, and `remap_page` (NUMA-hint restore, COW break)
  never installs a leaf over a swap entry.
- A swap-in batch has the page of every requested slot in the swap cache, up to
  date, before it atomically replaces the same-root swap leaves. Failure leaves
  all PTEs and slots unchanged. Backend I/O runs without the global swap-device
  lock or a page-table mutation lock held. Its frames use the active userspace
  NUMA policy and protected-reserve admission. A reserve refusal
  returns the allocator's exact reclaim ticket;
  the fault path restores `Loading -> Swapped`, parks, and retries the batch
  only after that ticket's kswapd cycle completes.
- Live anonymous-private swap uses region-table transitions
  `Evicting -> Swapped -> Loading -> Resident`. Publication transfers the
  corresponding `Region::phys` ownership after the backend write and before
  any frame is freed; page-in republishes Region ownership before retiring
  slots. A fault on `Evicting` (its swap entry may be committed with the
  write still pending, so its slot is unreadable) or `Loading` neither reads
  a slot nor maps a page: it waits until the batch publishes or restores the
  leaf, and fails with `InSwap` where it may not sleep and the batch does not
  finish soon. A fault on `Swapped`
  maps the one page that is needed, and has pages around it read into the swap
  cache. Teardown atomically clears all stable swap leaves and discards their
  slots as one backend batch. Fork gives the child a reference to each slot.
  Locked pages stay resident. The private pages of a mapping of a file go to swap
  like those of anonymous memory, the ones too that nobody wrote to: each is a copy
  of the mapping's own, where Linux maps the page of the file until the first
  write, and drops that. Pages behind `PROT_NONE` go like others.
- **A page of shared memory is in its file or in swap, never in both** (`shmem`; Linux
  `shmem_writeout`, `shmem_swapin_folio`). The file has one reference to the page's frame,
  and so has each mapping, from the fault that gets it to the unmap. To write a page out,
  reclaim marks it under the file's lock; from then on nobody gets it to map it or to write
  to it. It unmaps the page from every address space that the reverse map names, with the
  translations retired on every CPU, and goes on only if the file and reclaim alone have a
  reference and there is no pin. So no mapping may have a page of shared memory without an
  owner (`shmem_on_demand`): a fork child gets none until it touches it, a mapping lets go of
  what is behind a guard marker, and `MREMAP_DONTUNMAP` leaves none at the source. Then it writes the frame, and puts the entry of the slot in
  the page's place, unless somebody asked for the page meanwhile, who then has it back. A
  store through any mapping is therefore in the frame before that is written. A mapping
  that has the page locked, a pin, and a use since the last look keep the page. Reading
  one back takes it out of the swap cache under the file's lock, if the file still has the
  entry, and frees the slot. A page that cannot be read, or whose slot is gone, is lost, an
  error for each access,
  and no obstacle to swapoff. No lock is held while a page is written, read or waited for.
  Pages of a file with `ShmemInfo::stays`, and all shared memory that is none of
  `ShmemPage`, are unevictable (`NodeItem::ShmemStays`); the others count on the anonymous
  lists, and a pass over anonymous memory takes as large a part of its target from them as
  they have of both.
- **A page that a fork shares leaves memory for all its holders or for none**
  (`SharedSwapOut`, `swap_shared`; Linux `folio_check_references` and
  `try_to_unmap` over every mapping). The reverse map names those with a leaf, and
  the fork family finds those without one. Each
  address space registers a swap batch and marks its page `Evicting`; a page
  that one of them has locked, pinned or used since the last look, or that has
  more references than holders, but for that of the swap cache, stays for all of
  them. With every holder's page marked the holders are settled: fork, mremap, munmap
  and mprotect wait, migration refuses the page, and a COW break of it or a first
  access to it is made again later.
  Then `swap_out_shared_owned` takes one slot with a
  reference for each holder, puts the same swap entry into every leaf there is, retires
  all translations, writes
  the frame once, and asks again whether a pin or a kernel write reached it: if
  so, every leaf is as it was. Each holder then lets go under its
  region lock, and
  the references to the frame are dropped after the last one. The slot counts
  once in the swap of the cgroup that the frame is charged to. A page goes this way too
  if one has it alone and has no leaf for it: behind `PROT_NONE`, or while it waits for a
  NUMA hint fault.
- **A page in swap without a leaf has its swap entry where its region had the frame**
  (`swap_leafless`, `RegionBacking::swap_entry`). A fork child that has touched nothing
  has no page table for the entry, where Linux built one in the fork, and there is no leaf
  behind `PROT_NONE`, where Linux has one. The slot of the frame is there in any case, as
  the page table entry is on Linux. So swap-out allocates nothing for such a holder,
  however many there are. The marker of an entry (`SWP_MARKER`) is a bit below the page
  offset, which no frame has in its address. Every reader of the record takes such a slot
  for an empty one, and a store into it is refused; only who asks for entries gets them:
  swap faults, swapoff, `madvise(MADV_WILLNEED)` and readahead, fork, `pagemap`, `smaps`,
  `VmSwap` and core dumps. The entry is copied, cut and moved with the record, so
  `mremap`, `mprotect` and a split need nothing for it, and whoever drops a part of a
  mapping drops the entries there first (`discard_swap_range`). A fork takes a reference to
  each slot in batches of 64, and gives the child no page table. Whoever needs the page
  puts the entry into the leaf first (`settle_entry`), under the region lock, with a
  `Swapped` record beside it, and builds the page tables then, for which the address space
  is charged. A page has such an entry or a record, never both.
- **A page that `MADV_FREE` gave up goes once nobody who has it wants it** (`given_up`;
  Linux `folio_mark_lazyfree` and `ttu_anon_lazyfree_folio`). The word of the frame says that
  it was given up, and puts it among the pages of files. The leaf of each holder says
  whether that one gave it up and has not written to it since. Where a holder has no leaf,
  after a fork or behind `PROT_NONE`, a bit beside the slot of the frame in its region says it
  (`RegionBacking::given_up`), so neither fork nor `madvise(MADV_FREE)` builds a page table
  for that. It is at one of the two places, never at both: whoever makes the first leaf takes
  the bit and makes the leaf with the mark, read-only on aarch64 and unused
  (`first_leaf_flags`), and `mprotect` to `PROT_NONE` puts back into the bit what the leaves
  say (`hide_given_up`). A store of another page into the slot clears the bit, and a page
  whose mark is lost is wanted, which costs swap and nothing else. `mprotect` between other
  protections, `mremap`, `MREMAP_DONTUNMAP` and a move to another frame keep the mark
  (`change_pte_range`, `move_ptes`, `remove_migration_pte`). `mremap` looks once more when it
  takes the old leaves away: what was written to through one until then is wanted. A pin and a
  write of the kernel take the mark away wherever it is (`want_page`). Reclaim marks the page
  `Evicting` for all
  holders, as for swap. If none of them wants it, reclaim takes the leaves there are
  away, has every CPU forget them, asks again for a pin or a kernel write, and then each
  holder lets go under its region lock and finds zeroes with its next access. If one wants
  it, every leaf is as it was, and the page is one of anonymous memory again
  (`folio_set_swapbacked`), which goes to swap. A page that KSM merged is never given up.
- **A page that several mappings have moves to another frame for all of them or for
  none** (`move_shared`; Linux `migrate_folio_unmap`, `__folio_migrate_mapping`,
  `remove_migration_ptes`). The holders are found as for swap-out, and must be as many
  as the references of the frame. Its frame is named in a table of 32 pages that move
  at one time. Each address space registers with its `vma_lock` as a swap batch does, and
  under its region lock marks all that it has of the page, in one word of the region
  table (`RegionTable::moving`), so that nothing is allocated for that. While a page is
  marked no mapping gets a reference to it or lets go of one: `claim_swap_in`,
  `demand_page_in`, a COW break, `remap_page`, a pin and a write by `access_remote` wait
  or report `InSwap`; fork, munmap, mremap, mprotect and mlock wait, and refuse the range
  if they cannot; swap-out, KSM, ageing, the discard of `MADV_FREE` pages and another
  move leave the page alone; the OOM reaper returns `Blocked`. If the references still
  match, every leaf is exchanged for an entry of a type that no swap area has, which keeps
  whether the page was written to and given up, all CPUs
  forget it under the same region lock, and the page is copied once. Then the new frame
  gets a reference for each holder, the list of owners as a whole (`rmap::move_all`, which
  allocates nothing), the charge and the slot in the swap cache, which cannot fail; and
  each holder gets the new frame and its leaf back, with its marks of use and of
  `MADV_FREE`, under its region lock. A failure before that puts the exact old leaves back.
  Meanwhile `pagemap` shows the page as an entry of swap with the type and the frame of a
  migration entry, `smaps` counts it as resident and maybe shared, and
  `clear_refs(SoftDirty)` reaches it through the entry. A truncate
  zap does not wait: it takes a marked page out of the
  mapping, entry included, and leaves the reference and the owner to the mover.
- **The holders of a private page are its owners in the reverse map and those of
  their fork family that have it without a leaf** (`fork_family`; Linux `anon_vma`
  and `rmap_walk_anon`). Fork makes no leaf and records no owner for a page of the
  child, so a page there has neither before its first access, nor
  behind `PROT_NONE` after a move. Address spaces
  that forked from one another are in one family from the first fork on until
  their last user ends; `execve` makes one in none. Rows are weak references under a
  leaf lock. Whoever needs all holders compares what the reverse map names with
  the references of the frame, and only if there are more asks the members of the
  family for the page, until there are none missing. The page itself tells the family
  and where it belongs (`lru::note_fork`, Linux `folio->mapping` and `index`), which is one
  place for all of them, however often and whoever moved it. So each is asked once: for its
  region's backing there, and at the same place in the mappings that it moved
  (`moved_ranges`), of which any number may have come from there. Those who are older than
  the first that left the page to a child are not asked, nor those whom the reverse map
  names. A page that nobody maps is found too, which stays on its list until it is freed.
  The search has no limit, as in Linux: a program that forks more often has the pass take
  longer for a page, and does not have the page stay. The list of a family is read 64 rows at
  a time and an address space goes through 64 moved mappings at a time, since these locks keep
  interrupts off, and others get the CPU between the parts of a family (`cond_resched`).
  Only those who have the page are kept, so what a search needs of memory goes by the holders of
  the page and not by the size of the family. A page that KSM
  merged is at unrelated addresses in unrelated
  families, so each family is asked at those that the page has there. Where nobody of a
  family has a leaf, ksmd knows the address, from when it last came by (`ksm::for_each_place`,
  Linux `rmap_walk_ksm`), also once the address space that it met the page in has ended:
  its record goes with ksmd's next scan (`__ksm_exit`), which finds the page in the others.
  `mremap` gives a merged page a copy, so it stays where ksmd met it. The answer is a hint:
  every holder is checked
  again under its region lock, and the references decide. A holder that is not in
  the family yet, or came or went meanwhile, does not fit them, and the page stays.
- **A page that KSM merged goes the same way**, also with one mapping left, and
  is locked meanwhile, so that ksmd maps it nowhere else. The slot remembers that
  its entries can be of areas that have nothing to do with each other. What is read
  back is no merged page: it belongs to the area that has it first and to the forks
  of that (`RegionBacking::anon_place`, Linux `folio->mapping` and `index`), and
  any other gets a copy (`ksm_might_need_to_copy`, `ksm_swpin_copy`). A page that
  is merged while the swap cache has it stays there and is mapped as it is, for nobody
  writable, unless it may have been written to since it was read: then it leaves the
  cache first (`swap_cache::before_sharing`). One that moves takes its slot, its node
  and the area it belongs to along.
- ksmd merges a page that a fork child has not touched, or that is behind
  `PROT_NONE`, without mapping it. The first keeps having no owner in the reverse
  map, so who asks whether anybody has a merged page goes by its references.
- A COW break removes a leaf that still maps the shared frame, and retires its
  translations, before it drops this owner's reference (`ptep_clear_flush`);
  `remap_page` or a fault then installs the private copy.

- **Soft-dirty tracking takes write access and nothing else.**
  `clear_refs(SoftDirty)` (x86_64 only, Linux `CONFIG_MEM_SOFT_DIRTY`) first
  sets the address space's `soft_dirty` flag, then write-protects each present
  leaf of a writable page and marks it `PtFlags::SOFT_CLEAN`. The translations
  of the leaves that were writable are flushed on every CPU, a leaf table's worth
  at a time, before the region lock goes. The store that faults then is
  resolved only if the region is logically writable, and gets a leaf without the
  mark; the region's `WRITE`, `COW` and write-notify rules come first and decide
  as they do without tracking. A page that moves to another frame keeps the mark. Nothing
  else that installs a leaf sets it, so a
  page that was swapped or copied for a fork child reads as written:
  an error only on that side.

## 5. Architecture notes

### x86_64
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
- `AddressSpace::activate` installs the address space's TTBR0 low-half root.
  Scheduler dispatch retains that root across an exact same-MM successor,
  switches directly for a different user MM, and restores the incoming TTBR0
  before a kernel task, maintenance, idle, or return. It keeps an
  `Arc<AddressSpace>` alive until after every hardware-root transition. Each
  process root that a CPU loads has an ASID of its own from the hardware-supported
  namespace after tags 1..=16, which remain reserved for domain roots. When all are
  given out, a new generation begins as in Linux: what CPUs run keeps its ASID, the
  others are free, and each CPU invalidates its TLB once before it loads the next
  process root (`aarch64::context`, `asid-pcid-isolation.md` §2.2). A switch does not
  flush otherwise.
- `TTBR1_EL1` and process roots in `TTBR0_EL1` are loaded with CnP if every CPU that is
  started at boot has it (`aarch64::cnp`, `asid-pcid-isolation.md` §2.4). Roots under ASID 0
  and domain roots never are.
- Final-owner teardown broadcasts `TLBI ASIDE1IS` for its ASID before releasing data
  backing or translation tables. It then clears all valid L0 descriptors under
  the root mutation shard, drops the shard, reports present L3 Page descriptors
  for rmap retirement, and returns translation-table frames in bounded
  allocator batches. No CPU can execute the retired root during the unlocked
  reclaim walk, and every reported data frame remains live until its callback
  returns.
- Page-table mutation invalidates by VA for every ASID across the
  inner-shareable domain (`VAAE1IS` / `VAALE1IS`). This is required because
  the mutated root need not be the TTBR0 context active on the issuing CPU.
  The last-level form drops leaf entries only: a table page that was detached
  is freed after a `VAAE1IS`, which also drops the walk-cache entries naming it.
  Operands carry VA[55:12] alone, so the FEAT_TTL level hint stays zero.
  Mutators take a 64-way root-physical lock; contiguous base-page teardown
  batches the required barrier sequence around the complete run rather than
  paying it once per leaf, while still issuing one last-level TLBI operand per
  page for CPUs that do not implement range TLBI. Permission changes obey
  break-before-make across the whole run: the invalidate barrier sequence
  completes before replacement descriptors are stored, and one publication
  barrier makes the replacement run visible.
- Every leaf of the low half is not global (nG): pages, 2 MiB and 1 GiB blocks, device
  mappings and the vDSO, however it is made or changed (`paging::leaf_for`, and
  `PageTableEntry::user_leaf` for a page that comes back from swap). So a
  translation is found only under the ASID it was made for, and `TLBI ASIDE1IS` retires
  all of an address space's. Kernel leaves are global.
- Before a leaf is written through which a program can run a page of RAM, all instruction
  caches are made to see what the page contains (`paging::sync_user_exec`, Linux
  `__sync_icache_dcache`). The frame's state word remembers it (`PG_dcache_clean`), so
  it is done once for the contents, not for each mapping. The mark goes when the frame
  is freed, when a huge page returns to the pool, and when the kernel writes to the page
  (`icache::flush_dcache_page`): `write(2)`, truncate and hole punching in the page cache
  and in tmpfs, what a driver wrote to a page of shared memory (`HeldPage::let_go`), and
  what a new program starts with. What the kernel writes to a page that
  can be run at that moment is seen by the instruction caches at once
  (`icache::flush_written`): a debugger's store into code, relocations at execve, a
  startup stack that can be run, and the zeroes of `MADV_DONTNEED` in a private huge page
  that can be run. A program that stores instructions itself does its own
  maintenance, which EL0 is allowed. A debugger's store into data is treated like the
  program's own.
- A swap entry is a leaf that is not valid, laid out as `__swp_entry` of Linux: the
  type in bits 10:6, the offset in bits 61:12, and bit 4 set, which Linux leaves
  free, so that no entry is zero. Bits 3:0 and 11 stay clear: 1:0 make it invalid,
  and the others are marks of Linux's (exclusive, userfaultfd, present-invalid).
  Swap-out exchanges the valid leaf for the entry atomically, then invalidates the
  page's address for every ASID on every CPU and waits for it, and only then reads the
  frame (`paging::forget_unmapped`): this is the break of break-before-make. By address,
  since a rollover can give the address space another ASID at any time. Swap-in stores a
  valid leaf over an invalid one, which no TLB caches, and publishes it with one
  `DSB ISHST` / `ISB`; if the page can be executed, `paging::sync_user_exec` comes first.
- The access flag is what ages a page (`ptep_test_and_clear_young`). A leaf is
  mapped with it set; reclaim and `clear_refs` clear it, and reclaim then sends a
  `TLBI VAALE1IS` without waiting for it (`__ptep_clear_flush_young`).
  The next use sets it again: the CPU does so itself where `TCR_EL1.HA` is on
  (`ID_AA64MMFR1_EL1.HAFDBS`), and elsewhere the access flag fault does, through
  `AddressSpace::serve_present_leaf`. A translation whose flag is clear is never
  cached, so setting it needs no invalidation. Pages that a fault maps beside its
  own have it clear if the CPU can set it (`arch_wants_old_prefaulted_pte`).
- There is no dirty bit in use: a leaf counts as written while it is writable.
  `MADV_FREE` therefore makes a leaf read-only with the `LAZYFREE` mark (bit 55,
  ignored by the hardware). The first store faults, and `serve_present_leaf` takes
  the mark away and gives the right to write back; more rights for the same frame
  need no break-before-make. Block leaves are neither aged nor swapped.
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
  `BOOTSTRAP_CAPACITY = 12 << 20`. The arena lies where the linker puts it, and
  its blocks are aligned by their address.
- `heap_backend.rs`, `frame.rs` — the slots of the heap and frame allocators. A
  shipped implementation is known by a method that no other crate can override
  (`sealed.rs`), never by the address of its static, which has no size and may
  share its address with another.
- `hugepage.rs` — boot-reserved, protected-range-aware, per-NUMA-node 2 MiB /
  1 GiB pools (cmdline `hugepages_2m=N` / `hugepages_1g=N`) with hstate
  accounting; `hugetlb.rs` resizes them at runtime (buddy-backed growth,
  surplus/overcommit, reservations, 1 GiB → 2 MiB demotion).
- `atomic_pool.rs` — driver-side `AtomicPool<T>` fixed-capacity
  pool for IRQ-critical paths that can't tolerate even
  `try_alloc_atomic` failure.
- `context.rs` — `is_sleepable()`, `irqs_enabled()`, `may_hold_spinlock()`
  (a counted plain lock, IRQs off, and on aarch64 a held IRQ-safe lock too),
  `inline_reclaim_unsafe()`,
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
